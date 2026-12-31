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


@pytest.mark.asyncio
async def test_continuous_gmail_backfill_local_merchant_bulk_and_backwards(tmp_path: Path) -> None:
    """Verify POS filter, local KV rematch, 1-query merchant bulk sweep, and backwards cursor."""
    from uuid import uuid4

    from app.evidence.matcher import (
        extract_bulk_merchant_key,
        is_likely_offline_pos,
        match_cached_emails_to_txs,
    )

    assert is_likely_offline_pos("REWE Markt 1234", "Kartenzahlung") is True
    assert is_likely_offline_pos("Geldautomat Sparkasse", "Bargeldauszahlung") is True
    assert is_likely_offline_pos("HelloFresh Deutschland SE", "Meal kit") is False
    assert is_likely_offline_pos("PayPal Europe", "PP.1234.PP . Takeaway.com") is False

    mk_pp = extract_bulk_merchant_key(
        {
            "counterparty_name": "PayPal Europe S.a.r.l.",
            "description": "PP.1234.PP . Takeaway.com Payments B.V., Ihr Einkauf",
        }
    )
    assert mk_pp == ("takeaway", "takeaway")

    # Amount boundary check: '9,99' must NOT false-match '19,99'
    tx_999 = {
        "id": str(uuid4()),
        "booked_at": date(2026, 3, 10),
        "amount": Decimal("-9.99"),
        "counterparty_name": "Netflix.com",
        "description": "Netflix",
    }
    cached_1999 = [
        {
            "evidence_key": "gmail:personal:m-1999",
            "account_alias": "personal",
            "date": "2026-03-09",
            "from": "billing@netflix.com",
            "subject": "Netflix Rechnung",
            "text_body": "Gesamtbetrag: 19,99 EUR",
        }
    ]
    assert match_cached_emails_to_txs([tx_999], cached_1999) == []

    # End-to-end continuous backfill step: 1 local KV hit + 3 recurring HelloFresh in 1 bulk query
    vault = SecretVault(tmp_path / "vault_bf")
    gmail = GmailReadOnlyConnector(vault)
    gmail.configure_oauth_client(
        client_id="cid", client_secret="csec", redirect_url="https://localhost/gmail"
    )
    vault.set_json(
        GMAIL_ACCOUNTS_NAMESPACE,
        {
            "personal": {
                "access_token": "tok-bf",
                "refresh_token": "ref-bf",
                "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                "scope": GMAIL_READONLY_SCOPE,
            }
        },
    )
    kv = EvidenceKVStore(tmp_path / "bf_kv.sqlite")
    kv.put(
        "gmail:personal:m-cached-spot",
        {
            "evidence_key": "gmail:personal:m-cached-spot",
            "source_type": "gmail_receipt",
            "account_alias": "personal",
            "date": "2026-04-01",
            "from": "no-reply@spotify.com",
            "subject": "Spotify Receipt",
            "text_body": "Total charged: 10,99 EUR",
        },
    )
    svc = EvidenceService(gmail, kv)

    tx_spot = str(uuid4())
    tx_hf1, tx_hf2, tx_hf3 = str(uuid4()), str(uuid4()), str(uuid4())
    tx_rewe = str(uuid4())
    tx_oneoff = str(uuid4())
    unlinked = [
        {
            "id": tx_spot,
            "booked_at": date(2026, 4, 2),
            "amount": Decimal("-10.99"),
            "counterparty_name": "Spotify AB",
            "description": "Spotify",
        },
        {
            "id": tx_hf1,
            "booked_at": date(2026, 3, 20),
            "amount": Decimal("-49.99"),
            "counterparty_name": "HelloFresh SE",
            "description": "Box 1",
        },
        {
            "id": tx_hf2,
            "booked_at": date(2026, 2, 20),
            "amount": Decimal("-54.99"),
            "counterparty_name": "HelloFresh SE",
            "description": "Box 2",
        },
        {
            "id": tx_hf3,
            "booked_at": date(2026, 1, 20),
            "amount": Decimal("-44.99"),
            "counterparty_name": "HelloFresh SE",
            "description": "Box 3",
        },
        {
            "id": tx_rewe,
            "booked_at": date(2026, 3, 18),
            "amount": Decimal("-62.10"),
            "counterparty_name": "REWE Markt",
            "description": "Kartenzahlung",
        },
        {
            "id": tx_oneoff,
            "booked_at": date(2025, 11, 5),
            "amount": Decimal("-189.00"),
            "counterparty_name": "Alpine Hotel GmbH",
            "description": "Booking 123",
        },
    ]

    queries: list[str] = []

    def _list_cb(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("q", "")
        queries.append(q)
        if '"hellofresh"' in q:
            return httpx.Response(
                200,
                json={"messages": [{"id": "m-hf1"}, {"id": "m-hf2"}, {"id": "m-hf3"}]},
            )
        if '"alpine"' in q:
            return httpx.Response(200, json={"messages": [{"id": "m-hotel"}]})
        return httpx.Response(200, json={"messages": []})

    def _mk_msg(mid: str, dt: str, subj: str, body: str) -> httpx.Response:
        b64 = base64.urlsafe_b64encode(body.encode()).decode()
        return httpx.Response(
            200,
            json={
                "id": mid,
                "payload": {
                    "mimeType": "text/plain",
                    "headers": [
                        {"name": "Date", "value": dt},
                        {"name": "Subject", "value": subj},
                    ],
                    "body": {"data": b64},
                },
            },
        )

    persisted: list[tuple[str, str]] = []

    async def _on_links(links: list[tuple[object, str, str, date | None]]) -> None:
        for tid, key, _, _ in links:
            persisted.append((str(tid), key))

    done_merchants: set[str] = set()
    with respx.mock() as mock_api:
        mock_api.get("https://gmail.googleapis.com/gmail/v1/users/me/messages").mock(
            side_effect=_list_cb
        )
        mock_api.get("https://gmail.googleapis.com/gmail/v1/users/me/messages/m-hf1").mock(
            return_value=_mk_msg("m-hf1", "2026-03-19", "HelloFresh", "Summe: 49,99 EUR")
        )
        mock_api.get("https://gmail.googleapis.com/gmail/v1/users/me/messages/m-hf2").mock(
            return_value=_mk_msg("m-hf2", "2026-02-19", "HelloFresh", "Summe: 54,99 EUR")
        )
        mock_api.get("https://gmail.googleapis.com/gmail/v1/users/me/messages/m-hf3").mock(
            return_value=_mk_msg("m-hf3", "2026-01-19", "HelloFresh", "Summe: 44,99 EUR")
        )
        mock_api.get("https://gmail.googleapis.com/gmail/v1/users/me/messages/m-hotel").mock(
            return_value=_mk_msg("m-hotel", "2025-11-04", "Alpine Hotel", "Invoice 189.00 EUR")
        )

        res = await svc.run_continuous_backfill_step(
            unlinked,
            done_merchants=done_merchants,
            max_merchants=4,
            min_merchant_txs=3,
            max_single_txs=10,
            pause_seconds=0.0,
            per_msg_pause=0.0,
            on_links=_on_links,
        )

    assert res["local_links"] == 1  # Spotify matched locally with 0 Gmail queries!
    assert res["merchant_links"] == 3  # All 3 HelloFresh txs matched via ONE bulk query!
    assert res["single_txs_checked"] == 1  # Alpine Hotel swept in Phase 2; REWE skipped!
    assert res["single_links"] == 1
    assert res["phase"] == "completed"
    assert "hellofresh:2026" in done_merchants
    assert len(queries) == 2  # Only 1 query for 3 HelloFresh txs + 1 for Alpine Hotel!
    assert (tx_spot, "gmail:personal:m-cached-spot") in persisted
    assert (tx_hf1, "gmail:personal:m-hf1") in persisted
    assert (tx_hf2, "gmail:personal:m-hf2") in persisted
    assert (tx_hf3, "gmail:personal:m-hf3") in persisted
    assert (tx_oneoff, "gmail:personal:m-hotel") in persisted
    assert tx_rewe not in kv.get_checked_tx_ids()


def test_bulk_merchant_stopwords_offline_pos_and_receipt_cues() -> None:
    """Exclude generic words, offline POS/pharmacies, and fees; add cues to unknown brands."""
    from app.evidence.matcher import (
        build_merchant_bulk_gmail_query,
        extract_bulk_merchant_key,
        is_likely_offline_pos,
    )

    # Offline POS, dotted DM, pharmacies, fast food, parking, and bank fees are skipped
    assert is_likely_offline_pos("DM.DROGERIE.SAGT.DANKE/Muenchen", "") is True
    assert is_likely_offline_pos("Sonnen-Apotheke", "Kartenzahlung") is True
    assert is_likely_offline_pos("DocMorris NV", "Online pharmacy") is False
    assert is_likely_offline_pos("Kontoführungse ntgelt", "") is True
    assert is_likely_offline_pos("Starbucks Airport", "") is True

    # Generic non-brand words / banking terms produce no bulk merchant key
    for cp in (
        "Game Store",
        "Airport Park",
        "Zinsen",
        "Lastschrift",
        "Visa-Kartenabrechnung",
        "Kontoführungse ntgelt",
        "Your Plan Service",
    ):
        assert extract_bulk_merchant_key({"counterparty_name": cp, "description": ""}) is None

    # Curated brands work cleanly (including dotted PayPal descriptors)
    assert extract_bulk_merchant_key(
        {"counterparty_name": "PAYPAL..NABU.CASA/4029357733", "description": ""}
    ) == ("nabu casa", "nabu casa")
    assert extract_bulk_merchant_key(
        {"counterparty_name": "buecher.de GmbH & Co. KG", "description": ""}
    ) == ("buecher.de", "buecher.de")

    # Curated specific brands stay concise; broad & uncurated brands get receipt keyword cues
    q_hf = build_merchant_bulk_gmail_query(
        "hellofresh", min_date=date(2025, 1, 1), max_date=date(2025, 12, 31)
    )
    assert '"hellofresh"' in q_hf and "rechnung" not in q_hf

    q_google = build_merchant_bulk_gmail_query(
        "google", min_date=date(2025, 1, 1), max_date=date(2025, 12, 31)
    )
    assert '"google"' in q_google and "rechnung" in q_google

    q_custom = build_merchant_bulk_gmail_query(
        "acmewidgets", min_date=date(2025, 1, 1), max_date=date(2025, 12, 31)
    )
    assert '"acmewidgets"' in q_custom and "rechnung" in q_custom


@pytest.mark.asyncio
async def test_continuous_backfill_finishes_newest_year_before_older_bulk(tmp_path: Path) -> None:
    """Newest year one-offs complete before sweeping older-year recurring bulk shards."""
    from uuid import uuid4

    vault = SecretVault(tmp_path / "vault")
    gmail = GmailReadOnlyConnector(vault)
    gmail.configure_oauth_client(
        client_id="cid", client_secret="csec", redirect_url="https://localhost/gmail"
    )
    vault.set_json(
        GMAIL_ACCOUNTS_NAMESPACE,
        {
            "personal": {
                "access_token": "tok-yr",
                "refresh_token": "ref-yr",
                "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                "scope": GMAIL_READONLY_SCOPE,
            }
        },
    )
    kv = EvidenceKVStore(tmp_path / "kv.sqlite")
    svc = EvidenceService(gmail, kv)

    tx_2026_oneoff = str(uuid4())
    tx_2025_a, tx_2025_b, tx_2025_c = str(uuid4()), str(uuid4()), str(uuid4())
    unlinked = [
        {
            "id": tx_2026_oneoff,
            "booked_at": date(2026, 4, 10),
            "amount": Decimal("-79.00"),
            "counterparty_name": "Nordic Spa",
            "description": "Booking",
        },
        {
            "id": tx_2025_a,
            "booked_at": date(2025, 10, 1),
            "amount": Decimal("-19.99"),
            "counterparty_name": "HelloFresh",
            "description": "Box",
        },
        {
            "id": tx_2025_b,
            "booked_at": date(2025, 9, 1),
            "amount": Decimal("-19.99"),
            "counterparty_name": "HelloFresh",
            "description": "Box",
        },
        {
            "id": tx_2025_c,
            "booked_at": date(2025, 8, 1),
            "amount": Decimal("-19.99"),
            "counterparty_name": "HelloFresh",
            "description": "Box",
        },
    ]

    queries: list[str] = []

    def _list_cb(request: httpx.Request) -> httpx.Response:
        queries.append(request.url.params.get("q", ""))
        return httpx.Response(200, json={"messages": []})

    done_merchants: set[str] = set()
    with respx.mock() as mock_api:
        mock_api.get("https://gmail.googleapis.com/gmail/v1/users/me/messages").mock(
            side_effect=_list_cb
        )
        # Step 1: 2026 has no bulk shards -> runs Phase 2 on 2026 one-off first!
        res1 = await svc.run_continuous_backfill_step(
            unlinked,
            done_merchants=done_merchants,
            max_merchants=4,
            max_single_txs=10,
            concurrency=5,
            skip_local_rematch=True,
        )
        assert res1["single_txs_checked"] == 1
        assert res1["merchants_swept"] == []
        assert res1["phase"] == "merchant_bulk"
        assert tx_2026_oneoff in kv.get_checked_tx_ids()

        # Step 2: Now 2025 is the newest active year -> sweeps hellofresh:2025 bulk shard!
        res2 = await svc.run_continuous_backfill_step(
            unlinked,
            done_merchants=done_merchants,
            max_merchants=4,
            max_single_txs=10,
            concurrency=5,
            skip_local_rematch=True,
        )
        assert "hellofresh:2025" in done_merchants
        assert res2["phase"] == "completed"


def test_foreign_currency_amount_extraction_query_and_matching() -> None:
    """Foreign card amounts (USD/GBP/JPY) expand Gmail queries and match cached receipts."""
    from uuid import uuid4

    from app.evidence.matcher import (
        collect_tx_amount_variants,
        extract_foreign_amounts,
        match_cached_emails_to_txs,
    )

    assert extract_foreign_amounts("LOEWS HOTELS Betrag: -986,63 USD Kurs: 1,1039") == [
        (Decimal("986.63"), "USD")
    ]
    assert extract_foreign_amounts(
        "VISA Debitkartenumsatz vom 20.09.2026 / Ursprungsbetrag in Fremdwährung 331,50 GBP"
    ) == [(Decimal("331.50"), "GBP")]
    assert extract_foreign_amounts("BETRAG USD        18.167,25KURS EUR/USD 1,17") == [
        (Decimal("18167.25"), "USD")
    ]
    assert extract_foreign_amounts("BKG BOOKING.COM HOTEL Betrag: -446199,00 JPY Kurs: 164,59") == [
        (Decimal("446199.00"), "JPY")
    ]

    jpy_vars = collect_tx_amount_variants(
        Decimal("-2710.97"),
        merchant_text="BKG BOOKING.COM HOTEL",
        description="Betrag: -446199,00 JPY Kurs: 164,59",
    )
    assert "446199" in jpy_vars and "446,199" in jpy_vars and "2710,97" in jpy_vars

    q_usd = build_deterministic_gmail_query(
        booked_date=date(2026, 10, 26),
        amount=Decimal("-893.77"),
        merchant_text="LOEWS HOTELS Betrag: -986,63 USD Kurs: 1,1039",
        description="LOEWS HOTELS Betrag: -986,63 USD Kurs: 1,1039",
    )
    assert '"893,77"' in q_usd and '"986.63"' in q_usd and '"986,63"' in q_usd

    # End-to-end cached receipt matching across EUR card charge -> USD & JPY receipts
    tx_usd_id = uuid4()
    tx_jpy_id = uuid4()
    txs = [
        {
            "id": str(tx_usd_id),
            "booked_at": date(2026, 10, 26),
            "amount": Decimal("-893.77"),
            "counterparty_name": "LOEWS HOTELS Betrag: -986,63 USD Kurs: 1,1039",
            "description": "LOEWS HOTELS Betrag: -986,63 USD Kurs: 1,1039",
        },
        {
            "id": str(tx_jpy_id),
            "booked_at": date(2024, 4, 22),
            "amount": Decimal("-2710.97"),
            "counterparty_name": "BKG BOOKING.COM HOTEL",
            "description": "Betrag: -446199,00 JPY Kurs: 164,5900",
        },
    ]
    cached = [
        {
            "evidence_key": "gmail:personal:loews-usd",
            "account_alias": "personal",
            "date": "2026-10-24",
            "from": "reservations@loewshotels.com",
            "subject": "Loews Hotel Folio",
            "text_body": "Total Charged: $986.63 USD",
        },
        {
            "evidence_key": "gmail:personal:bkg-jpy",
            "account_alias": "personal",
            "date": "2024-04-20",
            "from": "noreply@booking.com",
            "subject": "Booking.com Tokyo Stay",
            "text_body": "Total price: JPY 446,199",
        },
    ]
    links = match_cached_emails_to_txs(txs, cached, require_merchant_overlap=True)
    linked_pairs = {(tid, key) for tid, key, _, _ in links}
    assert (tx_usd_id, "gmail:personal:loews-usd") in linked_pairs
    assert (tx_jpy_id, "gmail:personal:bkg-jpy") in linked_pairs


def test_sepa_invoice_number_skonto_and_wider_window_matching() -> None:
    """Invoice IDs, pre-Skonto Betrag, line-wrap healing, and 30d SEPA windows all match."""
    from uuid import uuid4

    from app.evidence.matcher import (
        collect_tx_amount_variants,
        extract_invoice_numbers,
        extract_pre_skonto_amounts,
        is_sepa_or_invoice_tx,
        match_cached_emails_to_txs,
    )

    # Line-wrap healing + RNR + pre-Skonto Betrag across counterparty_name/description split
    cp = "Alarm Guard GmbH Fibu Nr. 10001 RNR 26-000204689 Be"
    desc = "trag 53,85 Sk. 1,08 End-to-End-Ref.: 2606011000 CORE / Mandatsref.: 10001"
    assert extract_invoice_numbers(cp, desc) == ["26-000204689"]
    assert extract_pre_skonto_amounts(cp, desc) == [Decimal("53.85")]
    assert is_sepa_or_invoice_tx(cp, desc) is True

    variants = collect_tx_amount_variants(Decimal("-52.77"), merchant_text=cp, description=desc)
    assert "52,77" in variants and "53,85" in variants and "53.85" in variants

    # Comdirect "; " line wrap inside "Re; chnung" and invoice digits
    assert extract_invoice_numbers("Telecom Co", "Kundennummer 123 Re; chnung 7702101342") == [
        "7702101342"
    ]
    assert extract_invoice_numbers("Energy Co", "Endabrechnung R26001572; 43 Lastschrift") == [
        "R2600157243"
    ]
    # Non-invoice words / HypoVereinsbank must NOT trigger false positives
    assert extract_invoice_numbers("", "HypoVereinsbank//City/DE 2026-12-23") == []

    q_inv = build_deterministic_gmail_query(
        booked_date=date(2026, 6, 3),
        amount=Decimal("-52.77"),
        merchant_text=cp,
        description=desc,
        days_before=30,
    )
    assert '"26-000204689"' in q_inv and '"53,85"' in q_inv and "after:2026/05/04" in q_inv

    # Local matcher links via invoice ID even when debit amount differs due to Skonto
    # and links a 21-day-old SEPA invoice email via wider 35-day window!
    tx_skonto_id = uuid4()
    tx_old_inv_id = uuid4()
    txs = [
        {
            "id": str(tx_skonto_id),
            "booked_at": date(2026, 6, 3),
            "amount": Decimal("-52.77"),
            "counterparty_name": cp,
            "description": desc,
        },
        {
            "id": str(tx_old_inv_id),
            "booked_at": date(2026, 8, 10),
            "amount": Decimal("-295.80"),
            "counterparty_name": "MedBilling GmbH",
            "description": "Rg. 26-80689-01954 v. 20.07.2026 Lastschrift",
        },
    ]
    cached = [
        {
            "evidence_key": "gmail:personal:skonto-inv",
            "account_alias": "personal",
            "date": "2026-06-01",
            "from": "billing@alarmguard.example",
            "subject": "Rechnung: 26-000204689",
            "text_body": "Anbei erhalten Sie Ihre Rechnung 26-000204689 über 53,85 EUR.",
        },
        {
            "evidence_key": "gmail:personal:old-sepa-inv",
            "account_alias": "personal",
            "date": "2026-07-20",
            "from": "noreply@medbilling.example",
            "subject": "Ihre Rechnung vom 20.07.2026",
            "text_body": "MedBilling GmbH Rechnungsbetrag 295,80 EUR",
        },
    ]
    links = match_cached_emails_to_txs(txs, cached, require_merchant_overlap=True)
    pairs = {(tid, key) for tid, key, _, _ in links}
    assert (tx_skonto_id, "gmail:personal:skonto-inv") in pairs
    assert (tx_old_inv_id, "gmail:personal:old-sepa-inv") in pairs


def test_travel_reference_extraction_and_split_charge_matching() -> None:
    """Expedia itinerary IDs, IATA 13-digit e-tickets, and airline PNRs match split charges."""
    from uuid import uuid4

    from app.evidence.matcher import extract_travel_references, match_cached_emails_to_txs

    assert extract_travel_references("EXPEDIA 70000000000001", "") == ["70000000000001"]
    assert extract_travel_references("LUFTHANSA 2200000000001", "") == [
        "2200000000001",
        "220-0000000001",
    ]
    assert extract_travel_references("AIR FRANCE 0570000000001", "") == [
        "0570000000001",
        "057-0000000001",
    ]
    assert extract_travel_references("LUFTHANSA 99ABC1", "") == ["99ABC1"]
    assert extract_travel_references("LUFTHANSA...XY12Z9/PAYPAL.COM", "") == ["XY12Z9"]
    assert extract_travel_references("LUFTHANSA.RETAIL.INMOT/CITY", "") == []
    assert extract_travel_references("AIRBNB HMA1B2C3D4", "") == ["HMA1B2C3D4"]

    q_exp = build_deterministic_gmail_query(
        booked_date=date(2026, 1, 12),
        amount=Decimal("-1126.03"),
        merchant_text="EXPEDIA 70000000000001",
        description="EXPEDIA 70000000000001",
    )
    assert '"70000000000001"' in q_exp and '"1126,03"' in q_exp

    tx_exp = uuid4()
    tx_lh = uuid4()
    txs = [
        {
            "id": str(tx_exp),
            "booked_at": date(2026, 1, 12),
            "amount": Decimal("-1126.03"),
            "counterparty_name": "EXPEDIA 70000000000001",
            "description": "EXPEDIA 70000000000001",
        },
        {
            "id": str(tx_lh),
            "booked_at": date(2026, 1, 12),
            "amount": Decimal("-348.79"),
            "counterparty_name": "LUFTHANSA 2200000000001",
            "description": "LUFTHANSA 2200000000001",
        },
    ]
    cached = [
        {
            "evidence_key": "gmail:personal:expedia-split",
            "account_alias": "personal",
            "date": "2026-01-12",
            "from": "expedia@eg.expedia.com",
            "subject": "Expedia-Reisebestätigung – Reiseplannr. 70000000000001",
            "text_body": "Gesamtbetrag 2.203,55 EUR",
        },
        {
            "evidence_key": "gmail:personal:lh-family",
            "account_alias": "personal",
            "date": "2026-01-12",
            "from": "booking@lufthansa.com",
            "subject": "Booking Confirmation",
            "text_body": "Ticket number: 220-0000000001 Total: 987,52 EUR",
        },
    ]
    links = match_cached_emails_to_txs(txs, cached, require_merchant_overlap=True)
    pairs = {(tid, key) for tid, key, _, _ in links}
    assert (tx_exp, "gmail:personal:expedia-split") in pairs
    assert (tx_lh, "gmail:personal:lh-family") in pairs


def test_split_travel_bundle_exact_cent_matching() -> None:
    """Split OTA+airline and multi-passenger airline charges match exact-cent email totals."""
    from uuid import uuid4

    from app.evidence.matcher import match_split_travel_bundles

    acct = str(uuid4())
    # Case 1: Already-linked Expedia anchor + 3 unlinked Lufthansa tickets == 2,113.55 EUR
    tx_ota = uuid4()
    tx_lh1, tx_lh2, tx_lh3 = uuid4(), uuid4(), uuid4()
    anchors = [
        {
            "id": str(tx_ota),
            "account_id": acct,
            "booked_at": date(2026, 1, 12),
            "amount": Decimal("-1126.03"),
            "currency": "EUR",
            "counterparty_name": "EXPEDIA 70000000000001",
            "description": "EXPEDIA 70000000000001",
        }
    ]
    # Case 2: 3 unlinked Air France tickets == 933.50 EUR (no separate OTA charge)
    tx_af1, tx_af2, tx_af3 = uuid4(), uuid4(), uuid4()
    # Case 3 (negative): 1 cent off must NOT match
    tx_bad1, tx_bad2 = uuid4(), uuid4()
    unlinked = [
        {
            "id": str(tx_lh1),
            "account_id": acct,
            "booked_at": date(2026, 1, 12),
            "amount": Decimal("-348.79"),
            "currency": "EUR",
            "counterparty_name": "LUFTHANSA 2200000000001",
            "description": "",
        },
        {
            "id": str(tx_lh2),
            "account_id": acct,
            "booked_at": date(2026, 1, 12),
            "amount": Decimal("-348.79"),
            "currency": "EUR",
            "counterparty_name": "LUFTHANSA 2200000000002",
            "description": "",
        },
        {
            "id": str(tx_lh3),
            "account_id": acct,
            "booked_at": date(2026, 1, 12),
            "amount": Decimal("-289.94"),
            "currency": "EUR",
            "counterparty_name": "LUFTHANSA 2200000000003",
            "description": "",
        },
        {
            "id": str(tx_af1),
            "account_id": acct,
            "booked_at": date(2025, 7, 24),
            "amount": Decimal("-326.50"),
            "currency": "EUR",
            "counterparty_name": "AIR FRANCE 0570000000001",
            "description": "",
        },
        {
            "id": str(tx_af2),
            "account_id": acct,
            "booked_at": date(2025, 7, 24),
            "amount": Decimal("-326.50"),
            "currency": "EUR",
            "counterparty_name": "AIR FRANCE 0570000000002",
            "description": "",
        },
        {
            "id": str(tx_af3),
            "account_id": acct,
            "booked_at": date(2025, 7, 24),
            "amount": Decimal("-280.50"),
            "currency": "EUR",
            "counterparty_name": "AIR FRANCE 0570000000003",
            "description": "",
        },
        {
            "id": str(tx_bad1),
            "account_id": acct,
            "booked_at": date(2025, 5, 1),
            "amount": Decimal("-100.00"),
            "currency": "EUR",
            "counterparty_name": "EUROWINGS 1000000000001",
            "description": "",
        },
        {
            "id": str(tx_bad2),
            "account_id": acct,
            "booked_at": date(2025, 5, 1),
            "amount": Decimal("-100.01"),
            "currency": "EUR",
            "counterparty_name": "EUROWINGS 1000000000002",
            "description": "",
        },
    ]
    cached = [
        {
            "evidence_key": "gmail:personal:expedia-pkg",
            "account_alias": "personal",
            "date": "2026-01-12",
            "from": "expedia@eg.expedia.com",
            "subject": "Expedia-Reisebestätigung",
            "text_body": "Flug mit Lufthansa. Gesamtbetrag 2.113,55 €",
        },
        {
            "evidence_key": "gmail:personal:expedia-af",
            "account_alias": "personal",
            "date": "2025-07-24",
            "from": "expedia@eg.expedia.com",
            "subject": "Expedia Flugbuchung",
            "text_body": "Air France Flug. Summe 933,50 €",
        },
        {
            "evidence_key": "gmail:personal:ew-off-by-cent",
            "account_alias": "personal",
            "date": "2025-05-01",
            "from": "booking@eurowings.com",
            "subject": "Eurowings Confirmation",
            "text_body": "Eurowings Total 200,00 €",
        },
    ]

    links = match_split_travel_bundles(unlinked, cached, anchor_txs=anchors)
    pairs = {(tid, key) for tid, key, _, _ in links}
    assert (tx_lh1, "gmail:personal:expedia-pkg") in pairs
    assert (tx_lh2, "gmail:personal:expedia-pkg") in pairs
    assert (tx_lh3, "gmail:personal:expedia-pkg") in pairs
    assert (tx_af1, "gmail:personal:expedia-af") in pairs
    assert (tx_af2, "gmail:personal:expedia-af") in pairs
    assert (tx_af3, "gmail:personal:expedia-af") in pairs
    assert all(tid not in {tx_ota, tx_bad1, tx_bad2} for tid, _ in pairs)
