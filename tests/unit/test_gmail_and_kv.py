"""Unit & regression tests for Gmail read-only enforcement, matcher guardrails, and KV store."""

from __future__ import annotations

import asyncio
import base64
import stat
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import httpx
import pytest
import respx

from app.connectors.gmail.connector import (
    GMAIL_ACCOUNTS_NAMESPACE,
    GMAIL_READONLY_SCOPE,
    GOOGLE_TOKEN_URL,
    GmailConnectorError,
    GmailReadOnlyConnector,
    html_to_clean_text,
)
from app.domain.models import AuthState
from app.evidence.kv_store import EvidenceKVStore
from app.evidence.matcher import (
    EvidenceRateLimitError,
    EvidenceService,
    build_deterministic_gmail_query,
    format_amount_variants,
    parse_evidence_date,
    should_auto_match_evidence,
)
from app.security.vault import SecretVault


def test_amount_variants_and_anti_exfiltration_query_guardrails() -> None:
    """Regression tests (SEC-6): strict amount/platform anchoring, no arbitrary word OR-widening."""
    assert format_amount_variants(Decimal("-19.99")) == ["19,99", "19.99"]
    assert format_amount_variants(Decimal("-1234.56")) == [
        "1234,56",
        "1234.56",
        "1.234,56",
        "1,234.56",
    ]
    assert should_auto_match_evidence(
        amount=Decimal("-12.50"), merchant_text="AMZN Mktp DE", description="Order"
    )
    assert should_auto_match_evidence(
        amount=Decimal("-3.99"), merchant_text="Coffee Shop", description="Espresso"
    )
    assert should_auto_match_evidence(
        amount=Decimal("15.00"), merchant_text="Refund Co", description="Refund"
    )
    assert not should_auto_match_evidence(
        amount=Decimal("0.00"), merchant_text="Zero", description=""
    )

    # Curated split-shipment merchant (Amazon) retains "amazon" anchor; negation stripped & quoted
    q_neg = build_deterministic_gmail_query(
        booked_date=date(2026, 12, 20),
        amount=Decimal("-49.90"),
        merchant_text="AMZN Mktp DE*1234",
        extra_keywords=["-zzzznonmatch", "OR", "keyboard"],
    )
    assert "-zzzznonmatch" not in q_neg
    assert '"zzzznonmatch"' in q_neg
    assert '"keyboard"' in q_neg
    assert '"OR"' not in q_neg
    assert '"49,90"' in q_neg and '"amazon"' in q_neg

    # SEC-6: Generic / personal counterparty ("Own comdirect" / "Manuel Mustermann") MUST NOT
    # become an OR anchor that widens search beyond the transaction amount!
    q_personal = build_deterministic_gmail_query(
        booked_date=date(2026, 12, 20),
        amount=Decimal("-1000.00"),
        merchant_text="Own comdirect",
        description="Internal transfer Manuel",
        extra_keywords=["password", "salary"],
    )
    assert '"own"' not in q_personal
    assert '"manuel"' not in q_personal
    assert '"1000,00"' in q_personal and '"password"' in q_personal

    # Empty/punctuation-only extra_keywords must fall back to amount filter, never date-only
    q_empty = build_deterministic_gmail_query(
        booked_date=date(2026, 12, 20),
        amount=Decimal("-49.90"),
        merchant_text="AMZN Mktp DE",
        extra_keywords=["!!!", "   "],
    )
    assert '"49,90"' in q_empty and '"49.90"' in q_empty
    assert "-category:promotions -category:social" in q_empty

    # Merchant-first intake narrowing ANDs the brand token (strictly narrower, never OR)
    q_narrow = build_deterministic_gmail_query(
        booked_date=date(2026, 12, 20),
        amount=Decimal("-9.99"),
        merchant_text="CloudBox Plus",
        narrow_by_merchant=True,
    )
    assert '"9,99"' in q_narrow and '"cloudbox"' in q_narrow
    assert "-category:promotions -category:social" in q_narrow

    # Generic German/English corporate or stop words ("Vertrieb", "New") are skipped
    q_corp = build_deterministic_gmail_query(
        booked_date=date(2026, 12, 19),
        amount=Decimal("-32.00"),
        merchant_text="XY Vertrieb GmbH",
        narrow_by_merchant=True,
    )
    assert '"vertrieb"' not in q_corp and '"32,00"' in q_corp

    q_stop = build_deterministic_gmail_query(
        booked_date=date(2026, 12, 17),
        amount=Decimal("-4.50"),
        merchant_text="The New Bakery Co.",
        narrow_by_merchant=True,
    )
    assert '"new"' not in q_stop and '"bakery"' in q_stop

    assert parse_evidence_date({"date": "Wed, 09 Dec 2026 00:30:00 +0100"}) == date(2026, 12, 9)
    assert parse_evidence_date({"date": "2026-12-16T10:00:00Z"}) == date(2026, 12, 16)
    assert parse_evidence_date({"date": ""}) is None
    assert parse_evidence_date({"date": "not-a-date"}) is None


def test_html_extractor_handles_omitted_head_close_and_table_cells() -> None:
    html = (
        "<html><head><title>Receipt</title><style>body{color:red}</style>"
        "<body><script>alert(1)</script>"
        "<table><tr><td>USB-C Hub</td><td>35,00 EUR</td></tr></table></body></html>"
    )
    cleaned = html_to_clean_text(html)
    assert "USB-C Hub | 35,00 EUR" in cleaned
    assert "alert(1)" not in cleaned
    assert "color:red" not in cleaned


def test_gmail_stub_plain_text_falls_back_to_html_invoice() -> None:
    plain_b64 = base64.urlsafe_b64encode(b"Please view this email in HTML.").decode()
    html_b64 = base64.urlsafe_b64encode(
        b"<html><body><h1>Amazon.de Invoice</h1>"
        b"<p>Detergent 50,00 EUR</p><p>USB-C Hub 35,00 EUR</p></body></html>"
    ).decode()
    parsed = GmailReadOnlyConnector._parse_message(
        "personal",
        {
            "id": "m1",
            "payload": {
                "mimeType": "multipart/alternative",
                "headers": [{"name": "Subject", "value": "Order #1"}],
                "parts": [
                    {"mimeType": "text/plain", "body": {"data": plain_b64}},
                    {"mimeType": "text/html", "body": {"data": html_b64}},
                ],
            },
        },
    )
    assert "Detergent 50,00 EUR" in parsed["text_body"]
    assert "USB-C Hub 35,00 EUR" in parsed["text_body"]


@pytest.mark.asyncio
async def test_gmail_fails_closed_on_bad_alias_and_scope(tmp_path: Path) -> None:
    """Regression tests (SEC-9): reject delimiter-bearing aliases & non-readonly scopes."""
    vault = SecretVault(tmp_path / "vault")
    gmail = GmailReadOnlyConnector(vault)
    gmail.configure_oauth_client(
        client_id="cid", client_secret="csec", redirect_url="https://localhost/gmail"
    )

    with pytest.raises(GmailConnectorError, match="account_alias"):
        gmail.start_authorization(account_alias="bad:alias")

    for bad_scope in ("", f"{GMAIL_READONLY_SCOPE} https://www.googleapis.com/auth/gmail.send"):
        start = gmail.start_authorization(account_alias="personal")
        with respx.mock() as mock_api:
            mock_api.post(GOOGLE_TOKEN_URL).mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "access_token": "tok",
                        "refresh_token": "ref",
                        "expires_in": 3600,
                        "scope": bad_scope,
                    },
                )
            )
            with pytest.raises(GmailConnectorError, match="Refusing non-readonly or missing"):
                await gmail.complete_authorization(
                    f"https://localhost/gmail?code=abc&state={start['state']}"
                )


@pytest.mark.asyncio
async def test_gmail_multi_account_reauth_flag_rate_limit_and_kv_perms(tmp_path: Path) -> None:
    """Regression tests (SEC-6, SEC-10, PROD-11): per-account rate limit, needs_reauth, 0600 KV."""
    vault = SecretVault(tmp_path / "vault")
    gmail = GmailReadOnlyConnector(vault)
    gmail.configure_oauth_client(
        client_id="cid", client_secret="csec", redirect_url="https://localhost/gmail"
    )
    expired = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    vault.set_json(
        GMAIL_ACCOUNTS_NAMESPACE,
        {
            "broken": {
                "access_token": "old1",
                "refresh_token": "bad-ref",
                "expires_at": expired,
                "scope": GMAIL_READONLY_SCOPE,
            },
            "healthy": {
                "access_token": "old2",
                "refresh_token": "good-ref",
                "expires_at": expired,
                "scope": GMAIL_READONLY_SCOPE,
            },
        },
    )

    kv_path = tmp_path / "evidence_kv.sqlite"
    kv = EvidenceKVStore(kv_path)
    assert kv.get_many([]) == []
    assert stat.S_IMODE(kv_path.stat().st_mode) == 0o600

    # SEC-CORE-4: EvidenceService.get_evidence_items strictly filters to gmail: + gmail_receipt
    kv_iso = EvidenceKVStore(tmp_path / "iso_kv.sqlite")
    kv_iso.put(
        "pdf:trade_republic:abc",
        {"source_type": "trade_republic_pdf", "extracted_text": "Steuer-ID 12345678901"},
    )
    kv_iso.put(
        "gmail:personal:fake_pdf",
        {"source_type": "trade_republic_pdf", "extracted_text": "Should be filtered"},
    )
    kv_iso.put(
        "gmail:personal:ok_rcpt",
        {"source_type": "gmail_receipt", "subject": "Order", "text_body": "Safe"},
    )
    ev_filtered = EvidenceService(gmail, kv_iso).get_evidence_items(
        ["pdf:trade_republic:abc", "gmail:personal:fake_pdf", "gmail:personal:ok_rcpt"]
    )
    assert len(ev_filtered) == 1 and ev_filtered[0]["text_body"] == "Safe"
    for suffix in ("-wal", "-shm"):
        sidecar = Path(f"{kv_path}{suffix}")
        if sidecar.is_file():
            assert stat.S_IMODE(sidecar.stat().st_mode) == 0o600

    body_b64 = base64.urlsafe_b64encode(b"Amazon.de Order: Mechanical Keyboard 49,90 EUR").decode()

    with respx.mock() as mock_api:

        def _token_handler(request: httpx.Request) -> httpx.Response:
            body = request.content.decode()
            if "bad-ref" in body:
                return httpx.Response(400, json={"error": "invalid_grant"})
            return httpx.Response(
                200,
                json={
                    "access_token": "fresh-tok",
                    "refresh_token": "rotated-ref",
                    "expires_in": 3600,
                    "scope": GMAIL_READONLY_SCOPE,
                },
            )

        mock_api.post(GOOGLE_TOKEN_URL).mock(side_effect=_token_handler)
        mock_api.get("https://gmail.googleapis.com/gmail/v1/users/me/messages").mock(
            return_value=httpx.Response(200, json={"messages": [{"id": "msg-42"}]})
        )
        mock_api.get("https://gmail.googleapis.com/gmail/v1/users/me/messages/msg-42").mock(
            return_value=httpx.Response(
                200,
                json={
                    "id": "msg-42",
                    "payload": {
                        "mimeType": "text/plain",
                        "headers": [{"name": "Subject", "value": "Amazon.de #123"}],
                        "body": {"data": body_b64},
                    },
                },
            )
        )

        # Concurrent refresh must preserve both accounts and save rotated refresh_token
        await asyncio.gather(
            gmail._get_access_token("healthy"),
            gmail._get_access_token("healthy"),
        )
        stored = vault.get_json(GMAIL_ACCOUNTS_NAMESPACE) or {}
        assert "broken" in stored and "healthy" in stored
        assert stored["healthy"]["refresh_token"] == "rotated-ref"

        # SEC-6: global budget = 3, with 2 connected accounts -> 1st call consumes 2 units,
        # 2nd call on a DIFFERENT tx needs 2 more (2+2 > 3) and must be rate-limited!
        svc = EvidenceService(
            gmail, kv, max_window_days=14, max_searches_per_tx_hour=4, max_searches_global_hour=3
        )
        matches = await svc.match_for_transaction(
            booked_at=date(2026, 12, 20),
            amount=Decimal("-49.90"),
            merchant_text="AMZN Mktp DE",
            rate_limit_tx_key="tx-1",
        )
        assert len(matches) == 1
        assert matches[0]["evidence_key"] == "gmail:healthy:msg-42"
        assert kv.count() == 1

        # PROD-11: 'broken' hit 400 invalid_grant -> auth_status reports AUTH_REQUIRED for broken
        statuses = {s.account_label: s.state for s in await gmail.auth_status()}
        assert statuses["broken"] == AuthState.AUTH_REQUIRED
        assert statuses["healthy"] == AuthState.OK

        # 2nd search on a different tx exceeds multi-account global budget
        with pytest.raises(EvidenceRateLimitError, match="Global hourly"):
            await svc.match_for_transaction(
                booked_at=date(2026, 12, 20),
                amount=Decimal("-49.90"),
                merchant_text="AMZN Mktp DE",
                rate_limit_tx_key="tx-2",
            )

    # Summary hides tokens & disconnect removes only the requested alias
    summary = gmail.list_accounts_summary()
    assert len(summary) == 2 and "rotated-ref" not in str(summary)
    assert await gmail.disconnect_account("broken") is True
    assert await gmail.disconnect_account("broken") is False
    assert gmail.list_account_aliases() == ["healthy"]


@pytest.mark.asyncio
async def test_gmail_extracts_pdf_invoice_attachments_and_fails_closed(tmp_path: Path) -> None:
    """Gmail extracts text from attached PDF invoices and ignores corrupt/oversized PDFs."""
    vault = SecretVault(tmp_path / "vault")
    gmail = GmailReadOnlyConnector(vault)
    gmail.configure_oauth_client(
        client_id="cid", client_secret="csec", redirect_url="https://localhost/gmail"
    )
    vault.set_json(
        GMAIL_ACCOUNTS_NAMESPACE,
        {
            "personal": {
                "access_token": "tok-pdf",
                "refresh_token": "ref-pdf",
                "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                "scope": GMAIL_READONLY_SCOPE,
            }
        },
    )
    stream = b"BT\n/F1 10 Tf\n40 760 Td\n(Rechnung: DSL Anschluss 39,99 EUR) Tj\nET\n"
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [5 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
        + stream
        + b"endstream\nendobj\n",
        b"5 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >> "
        b"/MediaBox [0 0 595 842] /Contents 4 0 R >>\nendobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offs = [0]
    for obj in objs:
        offs.append(len(out))
        out.extend(obj)
    xref = len(out)
    out.extend(f"xref\n0 {len(offs)}\n0000000000 65535 f \n".encode("ascii"))
    for o in offs[1:]:
        out.extend(f"{o:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer\n<< /Size {len(offs)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())

    pdf_b64 = base64.urlsafe_b64encode(bytes(out)).decode()
    bad_b64 = base64.urlsafe_b64encode(b"not-a-pdf").decode()
    body_b64 = base64.urlsafe_b64encode(b"Anbei Ihre Rechnung.").decode()

    with respx.mock() as mock_api:
        mock_api.get("https://gmail.googleapis.com/gmail/v1/users/me/messages").mock(
            return_value=httpx.Response(200, json={"messages": [{"id": "msg-pdf-1"}]})
        )
        mock_api.get("https://gmail.googleapis.com/gmail/v1/users/me/messages/msg-pdf-1").mock(
            return_value=httpx.Response(
                200,
                json={
                    "id": "msg-pdf-1",
                    "payload": {
                        "mimeType": "multipart/mixed",
                        "headers": [{"name": "Subject", "value": "Ihre Rechnung"}],
                        "parts": [
                            {"mimeType": "text/plain", "body": {"data": body_b64}},
                            {
                                "mimeType": "application/pdf",
                                "filename": "../Rechnung_2026.pdf",
                                "body": {"attachmentId": "att-good", "size": len(out)},
                            },
                            {
                                "mimeType": "application/pdf",
                                "filename": "corrupt.pdf",
                                "body": {"attachmentId": "att-bad", "size": 9},
                            },
                            {
                                "mimeType": "application/pdf",
                                "filename": "huge.pdf",
                                "body": {"attachmentId": "att-huge", "size": 9_999_999},
                            },
                        ],
                    },
                },
            )
        )
        mock_api.get(
            "https://gmail.googleapis.com/gmail/v1/users/me/messages/msg-pdf-1/attachments/att-good"
        ).mock(return_value=httpx.Response(200, json={"data": pdf_b64}))
        mock_api.get(
            "https://gmail.googleapis.com/gmail/v1/users/me/messages/msg-pdf-1/attachments/att-bad"
        ).mock(return_value=httpx.Response(200, json={"data": bad_b64}))

        msgs = await gmail.search_and_fetch(account_alias="personal", query="Rechnung")

    assert len(msgs) == 1
    assert "Anbei Ihre Rechnung." in msgs[0]["text_body"]
    assert "--- Attachment: Rechnung_2026.pdf ---" in msgs[0]["text_body"]
    assert "DSL Anschluss 39,99 EUR" in msgs[0]["text_body"]
    assert "../" not in msgs[0]["text_body"]
    assert "corrupt.pdf" not in msgs[0]["text_body"]


@pytest.mark.asyncio
async def test_evidence_service_two_tier_merchant_narrowing_and_fallback(tmp_path: Path) -> None:
    """Two-tier matching prefers merchant-narrowed hits and falls back to amount-only on 0 hits."""
    vault = SecretVault(tmp_path / "vault")
    gmail = GmailReadOnlyConnector(vault)
    gmail.configure_oauth_client(
        client_id="cid", client_secret="csec", redirect_url="https://localhost/gmail"
    )
    vault.set_json(
        GMAIL_ACCOUNTS_NAMESPACE,
        {
            "personal": {
                "access_token": "tok-tier",
                "refresh_token": "ref-tier",
                "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                "scope": GMAIL_READONLY_SCOPE,
            }
        },
    )
    svc = EvidenceService(gmail, EvidenceKVStore(tmp_path / "tier_kv.sqlite"))
    seen_queries: list[str] = []

    def _list_handler(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("q", "")
        seen_queries.append(q)
        if '"cloudbox"' in q:
            return httpx.Response(200, json={"messages": [{"id": "m-cloud"}]})
        if '"acme"' in q:
            return httpx.Response(200, json={"messages": []})
        return httpx.Response(200, json={"messages": [{"id": "m-fallback"}]})

    def _msg_resp(mid: str, subj: str) -> httpx.Response:
        body_b64 = base64.urlsafe_b64encode(f"Receipt {subj}".encode()).decode()
        return httpx.Response(
            200,
            json={
                "id": mid,
                "payload": {
                    "mimeType": "text/plain",
                    "headers": [{"name": "Subject", "value": subj}],
                    "body": {"data": body_b64},
                },
            },
        )

    with respx.mock() as mock_api:
        mock_api.get("https://gmail.googleapis.com/gmail/v1/users/me/messages").mock(
            side_effect=_list_handler
        )
        mock_api.get("https://gmail.googleapis.com/gmail/v1/users/me/messages/m-cloud").mock(
            return_value=_msg_resp("m-cloud", "CloudBox Plus Receipt")
        )
        mock_api.get("https://gmail.googleapis.com/gmail/v1/users/me/messages/m-fallback").mock(
            return_value=_msg_resp("m-fallback", "Parent Brand Receipt")
        )

        # Tier 1 hit: stops after merchant-narrowed query, never runs broad query
        m1 = await svc.match_for_transaction(
            booked_at=date(2026, 12, 20),
            amount=Decimal("-9.99"),
            merchant_text="CloudBox Plus",
        )
        assert [m["evidence_key"] for m in m1] == ["gmail:personal:m-cloud"]
        assert len(seen_queries) == 1 and '"cloudbox"' in seen_queries[0]

        # Tier 1 miss -> Tier 2 fallback runs amount-only query
        seen_queries.clear()
        m2 = await svc.match_for_transaction(
            booked_at=date(2026, 12, 20),
            amount=Decimal("-14.50"),
            merchant_text="Acme Holdings GmbH",
        )
        assert [m["evidence_key"] for m in m2] == ["gmail:personal:m-fallback"]
        assert len(seen_queries) == 2
        assert '"acme"' in seen_queries[0] and '"acme"' not in seen_queries[1]
