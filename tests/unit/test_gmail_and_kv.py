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

from app.connectors.gmail import (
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
