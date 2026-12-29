"""Unit tests for the strictly read-only Trade Republic connector, PDF parser, and routes."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi import FastAPI
from jinja2 import Environment, FileSystemLoader
from websockets.datastructures import Headers as WSHeaders
from websockets.exceptions import InvalidStatus
from websockets.http11 import Response as WSResponse

from app.api.ingress_ui import install_reauth_error_handlers
from app.connectors.base import (
    BrokerageConnector,
    FinancialConnector,
    WriteMethodBlockedError,
    readonly_http_client,
)
from app.connectors.trade_republic import (
    TradeRepublicAuthRequiredError,
    TradeRepublicConnector,
    TradeRepublicError,
    build_trade_republic_plugin,
)
from app.connectors.trade_republic.connector import (
    ALLOWED_READONLY_TR_TOPICS,
    TR_CASH_ACCOUNT_ID,
    TR_CONFIG_NAMESPACE,
    TR_DEPOT_ACCOUNT_ID,
    TR_DOCUMENT_HOSTS,
    TR_PENDING_2FA_NAMESPACE,
    _build_tr_http_client,
    _NoRedirectWSConnect,
    _parse_tr_timestamp,
    _validate_ws_frame,
    _validate_ws_url,
)
from app.connectors.trade_republic.pdf_parser import (
    combine_trade_republic_pdf_events,
    parse_german_decimal,
    parse_trade_republic_pdf,
)
from app.domain.models import (
    AccountType,
    AuthState,
    BrokerageEventType,
    BrokerageTaxType,
)
from app.security.doc_vault import DocumentVault
from app.security.vault import SecretVault


def _make_minimal_pdf(lines: list[str], *, page_count: int = 1) -> bytes:
    """Build a valid PDF 1.4 with WinAnsiEncoding so pypdf extracts German umlauts."""

    def _pdf_escape(text: str) -> bytes:
        raw = text.encode("cp1252")
        out = bytearray()
        for b in raw:
            if b in (ord("\\"), ord("("), ord(")")):
                out.append(ord("\\"))
            out.append(b)
        return bytes(out)

    stream_parts = [b"BT\n/F1 10 Tf\n40 760 Td\n14 TL\n"]
    for idx, line in enumerate(lines):
        prefix = b"" if idx == 0 else b"T* "
        stream_parts.append(prefix + b"(" + _pdf_escape(line) + b") Tj\n")
    stream_parts.append(b"ET\n")
    stream = b"".join(stream_parts)

    kids = " ".join(f"{5 + i} 0 R" for i in range(page_count)).encode("ascii")
    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids ["
        + kids
        + f"] /Count {page_count} >>\nendobj\n".encode("ascii"),
        (
            b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
            b"/Encoding /WinAnsiEncoding >>\nendobj\n"
        ),
        (
            f"4 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
            + stream
            + b"endstream\nendobj\n"
        ),
    ]
    for i in range(page_count):
        objects.append(
            f"{5 + i} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents 4 0 R >>\nendobj\n".encode("ascii")
        )

    buf = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(buf)


class _FakeWS:
    """In-memory mock Trade Republic WebSocket responder."""

    def __init__(self, handler: Callable[[str], str | None]) -> None:
        self._handler = handler
        self.sent: list[str] = []
        self._inbox: list[str] = []

    async def __aenter__(self) -> _FakeWS:
        return self

    async def __aexit__(self, *args: object) -> None:
        return None

    async def send(self, frame: str) -> None:
        self.sent.append(frame)
        reply = self._handler(frame)
        if reply is not None:
            self._inbox.append(reply)

    async def recv(self) -> str:
        assert self._inbox, f"No queued reply after frames: {self.sent}"
        return self._inbox.pop(0)


# ---------------------------------------------------------------------------
# 1. Wire-Enforced Strictly Read-Only Guards (HTTP + WebSocket)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "topic",
    [
        "createOrder",
        "cancelOrder",
        "payout",
        "savingsPlan",
        "createSavingsPlan",
        "changeSavingsPlan",
        "transfer",
        "orders",
        "instrument",
    ],
)
def test_ws_guard_blocks_mutating_and_unused_topics(topic: str) -> None:
    frame = f'sub 1 {{"type":"{topic}","isin":"IE00B4L5Y983"}}'
    with pytest.raises(WriteMethodBlockedError):
        _validate_ws_frame(frame)


def test_ws_guard_allows_readonly_topics_and_blocks_bad_urls() -> None:
    assert _validate_ws_url("wss://api.traderepublic.com") == "wss://api.traderepublic.com"
    for bad_url in (
        "ws://api.traderepublic.com",
        "wss://evil.example.com",
        "wss://api.traderepublic.com/orders",
        "https://api.traderepublic.com",
    ):
        with pytest.raises(WriteMethodBlockedError):
            _validate_ws_url(bad_url)

    assert _validate_ws_frame('connect 31 {"locale": "de"}') == 'connect 31 {"locale":"de"}'
    assert _validate_ws_frame("unsub 1") == "unsub 1"
    for topic in ALLOWED_READONLY_TR_TOPICS:
        assert _validate_ws_frame(f'sub 1 {{"type": "{topic}"}}') == f'sub 1 {{"type":"{topic}"}}'

    for bad_frame in (
        "sub 1 not-json",
        "order 1 {}",
        "echo 12345",
        'sub 1 {"type":"cash","type":"createOrder"}',  # duplicate JSON key smuggling
        'sub 1 {"type":"cash","extra":"x"}',  # extra key blocked
        'sub 1 {"type":"cash"}\r\n',  # CRLF injection
        'sub 1 {"type":"cash"}\n',  # LF injection
        'sub 1 {"type":"timelineDetailV2","id":"abc\\nxyz"}',  # decoded control char
        'sub 1 {"type":"timelineDetailV2","id":123}',  # non-string value
        f'sub 1 {{"type":"timelineDetailV2","id":"{"a" * 257}"}}',  # >256 value
        'sub  1 {"type":"cash"}',  # double space
        'sub ١ {"type":"cash"}',  # Arabic-Indic Unicode digit
        "unsub ١",  # Arabic-Indic Unicode digit
    ):
        with pytest.raises(WriteMethodBlockedError):
            _validate_ws_frame(bad_frame)


def test_ws_no_redirect_connect_blocks_redirects() -> None:
    conn = _NoRedirectWSConnect("wss://api.traderepublic.com")
    resp = WSResponse(302, "Found", WSHeaders([("Location", "wss://evil.example.com/")]))
    exc = InvalidStatus(resp)
    assert conn.process_redirect(exc) is exc


async def test_http_guard_blocks_non_allowlisted_posts_and_methods() -> None:
    async with _build_tr_http_client() as client:
        for method, path in [
            ("POST", "/api/v1/orders"),
            ("POST", "/api/v1/payout"),
            ("POST", "/api/v1/auth/web/login"),  # Legacy v1 removed
            ("POST", "/api/v1/auth/web/session"),  # Dead endpoint removed from allowlist
            ("POST", "/api/v2/auth/web/login/processes/proc123/authenticator-verification"),
            ("POST", "/api/v2/auth/web/login/../../orders"),
            ("POST", "https://evil.example.com/api/v2/auth/web/login"),
            ("PUT", "/api/v2/auth/web/login"),
            ("DELETE", "/api/v2/auth/web/login"),
        ]:
            with pytest.raises(WriteMethodBlockedError):
                await client.request(method, path)

    for bad_2fa_path in (
        "/api/v1/orders",
        "/api/v2/auth/web/login/processes/proc123/wrong",
        "/api/v2/auth/web/login/processes/../orders/authenticator-verification",
    ):
        with pytest.raises(WriteMethodBlockedError):
            _build_tr_http_client(extra_2fa_path=bad_2fa_path)


# ---------------------------------------------------------------------------
# 2. v2 Push Login, Cookie Extraction, PIN Never Persisted, Disconnect, AuthStatus
# ---------------------------------------------------------------------------


async def test_login_2fa_disconnect_and_pin_never_persisted(tmp_path: Path) -> None:
    vault = SecretVault(tmp_path / "vault")
    secret_pin = "7391"
    seen_requests: list[tuple[str, str]] = []
    poll_count = 0

    def _mock_transport(request: httpx.Request) -> httpx.Response:
        nonlocal poll_count
        seen_requests.append((request.method, request.url.path))
        if request.method == "POST" and request.url.path == "/api/v2/auth/web/login":
            assert request.headers.get("x-tr-platform") == "web-pro"
            assert request.headers.get("x-tr-app-version")
            return httpx.Response(
                200,
                headers=[("set-cookie", "JSESSIONID=hand1; Path=/; HttpOnly")],
                json={"processId": "proc-abc-123", "countdownInSeconds": 120},
            )
        if (
            request.method == "GET"
            and request.url.path == "/api/v2/auth/web/login/processes/proc-abc-123"
        ):
            poll_count += 1
            if poll_count == 1:
                return httpx.Response(
                    200, json={"status": "PENDING", "requiredAction": "APP_CONFIRMATION"}
                )
            return httpx.Response(
                200,
                headers=[
                    ("set-cookie", "tr_session=sess_tok_xyz; Path=/; HttpOnly; Secure"),
                    ("set-cookie", "tr_refresh=ref_tok_abc; Path=/; HttpOnly; Secure"),
                ],
                json={"status": "CONFIRMED"},
            )
        return httpx.Response(404)

    def _factory(*, extra_2fa_path: str | None = None) -> httpx.AsyncClient:
        client = _build_tr_http_client(extra_2fa_path=extra_2fa_path)
        client._transport = httpx.MockTransport(_mock_transport)
        return client

    tr = TradeRepublicConnector(vault, http_client_factory=_factory)
    assert isinstance(tr, FinancialConnector)
    assert isinstance(tr, BrokerageConnector)
    assert TradeRepublicConnector.VAULT_NAMESPACES == (
        TR_CONFIG_NAMESPACE,
        TR_PENDING_2FA_NAMESPACE,
    )

    # Initial state: NOT_CONFIGURED
    st0 = await tr.auth_status()
    assert len(st0) == 1 and st0[0].state == AuthState.NOT_CONFIGURED
    assert await tr.fetch_accounts() == []

    # Step 1: v2 login triggers push approval; PIN never persisted anywhere in vault
    login_res = await tr.configure_and_start_login("+491701234567", secret_pin)
    assert login_res == {
        "status": "approval_required",
        "process_id": "proc-abc-123",
        "required_action": "APP_CONFIRMATION",
        "countdown_in_seconds": 120,
    }
    cfg_after_start = vault.get_json(TR_CONFIG_NAMESPACE)
    assert cfg_after_start is not None and secret_pin not in str(cfg_after_start)
    pending_raw = vault.get_json(TR_PENDING_2FA_NAMESPACE)
    assert pending_raw is not None and secret_pin not in str(pending_raw)

    st1 = await tr.auth_status()
    assert st1[0].state == AuthState.AUTH_REQUIRED
    ui1 = tr.get_ui_status()
    assert secret_pin not in str(ui1)
    assert ui1["pending_2fa"] is not None
    assert ui1["pending_2fa"]["needs_authenticator"] is False

    # Step 2: Confirm push approval extracts tr_session only (no PIN, no tr_refresh persisted)
    res_2fa = await tr.complete_2fa(poll_timeout_seconds=1.0, poll_interval_seconds=0.01)
    assert res_2fa == {"status": "connected", "lookback_days": None}
    cfg = vault.get_json(TR_CONFIG_NAMESPACE)
    assert cfg is not None
    assert "pin" not in cfg and "tr_refresh" not in cfg
    assert cfg["tr_session"] == "sess_tok_xyz"
    assert (await tr.auth_status())[0].state == AuthState.OK

    # Accounts returned when connected
    accounts = await tr.fetch_accounts()
    assert len(accounts) == 2
    by_id = {a.external_id: a for a in accounts}
    assert by_id[TR_CASH_ACCOUNT_ID].account_type == AccountType.CHECKING
    assert by_id[TR_DEPOT_ACCOUNT_ID].account_type == AccountType.BROKERAGE
    assert all(a.institution_name == "Trade Republic" and a.currency == "EUR" for a in accounts)

    ui2 = tr.get_ui_status()
    assert ui2["connected"] is True
    assert "sess_tok_xyz" not in str(ui2)
    assert secret_pin not in str(ui2)

    # Clear ephemeral session after sync keeps phone/device_id and avoids HA re-auth spam
    tr.clear_ephemeral_session(synced_ok=True)
    assert (await tr.auth_status())[0].state == AuthState.NOT_CONFIGURED
    assert tr.get_ui_status()["last_synced_at"] != ""
    assert tr.get_ui_status()["has_phone"] is True

    # Step 3: Disconnect clears everything
    assert await tr.disconnect() is True
    assert await tr.disconnect() is False
    assert (await tr.auth_status())[0].state == AuthState.NOT_CONFIGURED
    assert seen_requests == [
        ("POST", "/api/v2/auth/web/login"),
        ("GET", "/api/v2/auth/web/login/processes/proc-abc-123"),
        ("GET", "/api/v2/auth/web/login/processes/proc-abc-123"),
    ]


async def test_failed_relogin_preserves_existing_session_and_rejects_unicode_digits(
    tmp_path: Path,
) -> None:
    vault = _seed_connected_vault(tmp_path)

    def _factory(*, extra_2fa_path: str | None = None) -> httpx.AsyncClient:
        client = _build_tr_http_client(extra_2fa_path=extra_2fa_path)
        client._transport = httpx.MockTransport(lambda _req: httpx.Response(401, text="bad pin"))
        return client

    tr = TradeRepublicConnector(vault, http_client_factory=_factory)

    # Unicode digits rejected locally before any HTTP call
    with pytest.raises(TradeRepublicError, match="4 digits"):
        await tr.configure_and_start_login("+491701234567", "١٢٣٤")
    with pytest.raises(TradeRepublicError, match="E.164"):
        await tr.configure_and_start_login("+٤٩١٧٠١٢٣٤٥٦٧", "1234")
    with pytest.raises(TradeRepublicError, match="No active"):
        await tr.complete_2fa("1234")

    # Failed step 1 login does not wipe active session
    with pytest.raises(TradeRepublicError, match="401"):
        await tr.configure_and_start_login("+491701234567", "9999")
    cfg = vault.get_json(TR_CONFIG_NAMESPACE)
    assert cfg is not None and cfg["tr_session"] == "valid_session_token"
    assert (await tr.auth_status())[0].state == AuthState.OK


@pytest.mark.parametrize("status_code", [401, 426, 429])
async def test_login_errors_never_leak_pin(tmp_path: Path, status_code: int) -> None:
    vault = SecretVault(tmp_path / "vault")
    secret_pin = "8429"

    def _factory(*, extra_2fa_path: str | None = None) -> httpx.AsyncClient:
        client = _build_tr_http_client(extra_2fa_path=extra_2fa_path)
        client._transport = httpx.MockTransport(
            lambda _req: httpx.Response(status_code, text=f"Rejected pin={secret_pin}")
        )
        return client

    tr = TradeRepublicConnector(vault, http_client_factory=_factory)
    with pytest.raises(TradeRepublicError) as exc_info:
        await tr.configure_and_start_login("+491701234567", secret_pin)
    assert secret_pin not in str(exc_info.value)


# ---------------------------------------------------------------------------
# 3. WebSocket Mock Tests (Balances, Positions, Transactions, Brokerage, 401)
# ---------------------------------------------------------------------------


def _seed_connected_vault(tmp_path: Path) -> SecretVault:
    vault = SecretVault(tmp_path / "vault")
    vault.set_json(
        TR_CONFIG_NAMESPACE,
        {
            "phone_number": "+491701234567",
            "tr_session": "valid_session_token",
            "needs_reauth": False,
        },
    )
    return vault


async def test_ws_fetch_balances_positions_transactions_and_brokerage_events(
    tmp_path: Path,
) -> None:
    vault = _seed_connected_vault(tmp_path)
    sent_all: list[str] = []

    def _handler(frame: str) -> str | None:
        sent_all.append(frame)
        if frame.startswith("connect "):
            return "connected"
        if frame.startswith("unsub "):
            return None
        parts = frame.split(" ", 2)
        sub_id, payload = parts[1], parts[2]
        if '"type":"cash"' in payload:
            return f'{sub_id} A [{{"currencyId":"EUR","amount":2540.75,"availableCash":2500.00}}]'
        if '"type":"accountPairs"' in payload:
            return f'{sub_id} A {{"accounts":[{{"securitiesAccountNumber":"9900001234"}}]}}'
        if '"type":"compactPortfolioByType"' in payload:
            assert '"secAccNo":"9900001234"' in payload
            return (
                f"{sub_id} A "
                '{"categories":[{"categoryType":"etfs","positions":['
                '{"instrumentId":"IE00B4L5Y983","name":"iShares Core MSCI World",'
                '"netSize":"12.5","averageBuyIn":"80.00","currencyId":"EUR"},'
                '{"isin":"IE00BK5BQT80","name":"Vanguard FTSE All-World",'
                '"netSize":"12.345678","averageBuyIn":"84.1234","currencyId":"EUR"}'
                "]}]}"
            )
        if '"type":"timelineTransactions"' in payload and '"after"' not in payload:
            return (
                f"{sub_id} A "
                '{"items":['
                '{"id":"tx-buy-1","timestamp":"2026-02-10T10:00:00+0000",'
                '"title":"iShares Core MSCI World","subtitle":"Sparplan ausgeführt",'
                '"eventType":"SAVINGS_PLAN_EXECUTED","status":"EXECUTED",'
                '"amount":{"currency":"EUR","value":-101.00},"iban":"DE89370400440532013000"},'
                '{"id":"tx-pending","timestamp":"2026-02-11T10:00:00+0000",'
                '"title":"Pending Card","status":"PENDING",'
                '"amount":{"currency":"EUR","value":-15.00}},'
                '{"id":"tx-card-1","timestamp":"2026-02-09T12:00:00+0000",'
                '"title":"REWE","subtitle":"Kartenzahlung","eventType":"CARD_SUCCESSFUL_TRANSACTION",'
                '"status":"EXECUTED","amount":{"currency":"EUR","value":-24.50},'
                '"address":"Secret St 1"}'
                '],"cursors":{"after":"cursor-page-2"}}'
            )
        if '"type":"timelineTransactions"' in payload and '"after":"cursor-page-2"' in payload:
            return (
                f"{sub_id} A "
                '{"items":['
                '{"id":"tx-div-1","timestamp":"2026-02-05T08:00:00+0000",'
                '"title":"Apple Inc.","subtitle":"Dividende","eventType":"CREDIT",'
                '"status":"EXECUTED","amount":{"currency":"EUR","value":18.45}},'
                '{"id":"tx-too-old","timestamp":"2025-12-01T08:00:00+0000",'
                '"title":"Old Tx","status":"EXECUTED","amount":{"currency":"EUR","value":-10.00}}'
                '],"cursors":{"after":"cursor-page-3"}}'
            )
        if '"type":"timelineDetailV2"' in payload and '"id":"tx-buy-1"' in payload:
            return (
                f"{sub_id} A "
                '{"id":"tx-buy-1","isin":"IE00B4L5Y983","taxId":"12345678901","sections":[{"data":['
                '{"title":"Anteile","detail":{"text":"1,25"}},'
                '{"title":"Anteilspreis","detail":{"text":"80,00 EUR"}},'
                '{"title":"Gebühr","detail":{"text":"1,00 EUR"}}'
                "]}]}"
            )
        if '"type":"timelineDetailV2"' in payload and '"id":"tx-div-1"' in payload:
            return (
                f"{sub_id} A "
                '{"id":"tx-div-1","isin":"US0378331005","sections":[{"data":['
                '{"title":"Quellensteuer","detail":{"text":"-3,75 EUR"}},'
                '{"title":"Kapitalertragsteuer","detail":{"text":"-2,50 EUR"}},'
                '{"title":"Solidaritätszuschlag","detail":{"text":"-0,14 EUR"}}'
                "]}]}"
            )
        return f"{sub_id} C"

    def _ws_connect(url: str, **kwargs: Any) -> _FakeWS:
        assert url == "wss://api.traderepublic.com"
        assert kwargs["proxy"] is None
        assert kwargs["additional_headers"]["Cookie"] == "tr_session=valid_session_token"
        return _FakeWS(_handler)

    tr = TradeRepublicConnector(vault, ws_connect=_ws_connect)

    bals = await tr.fetch_balances()
    assert len(bals) == 1
    assert bals[0].account_external_id == TR_CASH_ACCOUNT_ID
    assert bals[0].balance == Decimal("2540.7500")
    assert bals[0].available_balance == Decimal("2500.0000")

    positions = await tr.fetch_positions()
    assert len(positions) == 2
    assert positions[0].account_external_id == TR_DEPOT_ACCOUNT_ID
    assert positions[0].security_key == "IE00B4L5Y983"
    assert positions[0].quantity == Decimal("12.50000000")
    assert positions[0].cost_basis == Decimal("1000.0000")
    # Fractional ETF share * avgBuyIn (10 decimal places) rounds cleanly instead of ValueError
    assert positions[1].security_key == "IE00BK5BQT80"
    assert positions[1].cost_basis == Decimal("1038.5604")

    txs = await tr.fetch_transactions(
        account_external_id=TR_CASH_ACCOUNT_ID,
        date_from=date(2026, 2, 1),
        date_to=date(2026, 2, 28),
    )
    assert [t.raw_external_id for t in txs] == ["tx-buy-1", "tx-card-1", "tx-div-1"]
    assert all("iban" not in t.raw_payload and "address" not in t.raw_payload for t in txs)
    assert (
        await tr.fetch_transactions(
            account_external_id=TR_DEPOT_ACCOUNT_ID,
            date_from=date(2026, 2, 1),
            date_to=date(2026, 2, 28),
        )
        == []
    )

    events = await tr.fetch_brokerage_events(
        account_external_id=TR_DEPOT_ACCOUNT_ID,
        date_from=date(2026, 2, 1),
        date_to=date(2026, 2, 28),
    )
    assert len(events) == 2
    assert events[0].event_type == BrokerageEventType.BUY
    assert events[0].isin == "IE00B4L5Y983"
    assert events[0].quantity == Decimal("1.25")
    assert events[0].fees == Decimal("1.0000")
    assert "taxId" not in str(events[0].raw_payload) and "iban" not in str(events[0].raw_payload)
    assert events[1].event_type == BrokerageEventType.DIVIDEND
    assert events[1].isin == "US0378331005"
    assert {tl.tax_type for tl in events[1].tax_lines} == {
        BrokerageTaxType.WITHHOLDING_TAX,
        BrokerageTaxType.CAPITAL_GAINS_TAX,
        BrokerageTaxType.SOLIDARITY_SURCHARGE,
    }
    assert (
        await tr.fetch_brokerage_events(
            account_external_id=TR_CASH_ACCOUNT_ID,
            date_from=date(2026, 2, 1),
            date_to=date(2026, 2, 28),
        )
        == []
    )


async def test_ws_positions_falls_back_to_compact_portfolio(tmp_path: Path) -> None:
    vault = _seed_connected_vault(tmp_path)

    def _handler(frame: str) -> str | None:
        if frame.startswith("connect "):
            return "connected"
        if frame.startswith("unsub "):
            return None
        _, sub_id, payload = frame.split(" ", 2)
        if '"type":"compactPortfolioByType"' in payload:
            return f'{sub_id} E {{"errors":[{{"errorCode":"UNKNOWN_TOPIC"}}]}}'
        if '"type":"compactPortfolio"' in payload:
            return (
                f"{sub_id} A "
                '{"positions":[{"instrumentId":"US0378331005","netSize":"4","averageBuyIn":"150.25"}]}'
            )
        return f"{sub_id} C"

    tr = TradeRepublicConnector(vault, ws_connect=lambda url, **kw: _FakeWS(_handler))
    positions = await tr.fetch_positions()
    assert len(positions) == 1
    assert positions[0].isin == "US0378331005"
    assert positions[0].cost_basis == Decimal("601.0000")


async def test_ws_401_marks_needs_reauth(tmp_path: Path) -> None:
    vault = _seed_connected_vault(tmp_path)

    def _handler(frame: str) -> str | None:
        if frame.startswith("connect "):
            return "connected"
        if frame.startswith("unsub "):
            return None
        sub_id = frame.split(" ", 2)[1]
        return f'{sub_id} E {{"errors":[{{"errorCode":"AUTHENTICATION_ERROR"}}]}}'

    tr = TradeRepublicConnector(vault, ws_connect=lambda url, **kw: _FakeWS(_handler))
    with pytest.raises(TradeRepublicAuthRequiredError):
        await tr.fetch_balances()

    cfg = vault.get_json(TR_CONFIG_NAMESPACE)
    assert cfg is not None and cfg["needs_reauth"] is True
    assert (await tr.auth_status())[0].state == AuthState.AUTH_REQUIRED


def test_parse_tr_timestamp_edge_cases() -> None:
    assert _parse_tr_timestamp(True) is None
    assert _parse_tr_timestamp(False) is None
    assert _parse_tr_timestamp(float("inf")) is None
    assert _parse_tr_timestamp(10**30) is None
    assert _parse_tr_timestamp("2026-02-10T10:00:00Z") is not None
    assert _parse_tr_timestamp("2026-02-10T10:00:00+0000") is not None


# ---------------------------------------------------------------------------
# 4. Deterministic German Trade Republic PDF Parser Tests
# ---------------------------------------------------------------------------


def test_parse_german_decimal() -> None:
    assert parse_german_decimal("1.234,56") == Decimal("1234.56")
    assert parse_german_decimal("-12,34 EUR") == Decimal("-12.34")
    assert parse_german_decimal("0,4231") == Decimal("0.4231")


def test_parse_trade_republic_pdf_buy_sparplan() -> None:
    pdf_bytes = _make_minimal_pdf(
        [
            "TRADE REPUBLIC BANK GMBH",
            "WERTPAPIERABRECHNUNG",
            "Sparplanausführung am 02.03.2026",
            "iShares Core MSCI World UCITS ETF",
            "ISIN: IE00B4L5Y983",
            "Anzahl: 10,5000 Stk.",
            "Ausführungskurs: 100,00 EUR",
            "Kurswert: 1.050,00 EUR",
            "Fremdkostenzuschlag: 1,00 EUR",
            "Valuta: 04.03.2026",
            "Gesamt: -1.051,00 EUR",
        ]
    )
    ev = parse_trade_republic_pdf(pdf_bytes)
    digest = hashlib.sha256(pdf_bytes).hexdigest()[:24]

    assert ev.event_type == BrokerageEventType.BUY
    assert ev.isin == "IE00B4L5Y983"
    assert ev.name == "iShares Core MSCI World UCITS ETF"
    assert ev.quantity == Decimal("10.5000")
    assert ev.unit_price == Decimal("100.00")
    assert ev.gross_amount == Decimal("1050.00")
    assert ev.fees == Decimal("1.00")
    assert ev.net_amount == Decimal("-1051.00")
    assert ev.trade_date == date(2026, 3, 2)
    assert ev.settlement_date == date(2026, 3, 4)
    assert ev.tax_year == 2026
    assert ev.dedup_key == f"tr:pdf:{digest}"
    assert ev.source_doc_key is None


def test_parse_trade_republic_pdf_dividend_with_german_and_us_taxes() -> None:
    pdf_bytes = _make_minimal_pdf(
        [
            "TRADE REPUBLIC BANK GMBH",
            "DIVIDENDE",
            "Datum: 15.05.2026",
            "Apple Inc.",
            "ISIN: US0378331005",
            "Anzahl: 40 Stk.",
            "Bruttobetrag: 100,00 EUR",
            "Quellensteuer (US): -15,00 EUR",
            "Kapitalertragsteuer: -10,00 EUR",
            "Solidaritätszuschlag: -0,55 EUR",
            "Ausmachender Betrag: 74,45 EUR",
        ]
    )
    ev = parse_trade_republic_pdf(pdf_bytes)

    assert ev.event_type == BrokerageEventType.DIVIDEND
    assert ev.isin == "US0378331005"
    assert ev.gross_amount == Decimal("100.00")
    assert ev.net_amount == Decimal("74.45")
    assert ev.trade_date == date(2026, 5, 15)
    assert len(ev.tax_lines) == 3

    by_type = {tl.tax_type: tl for tl in ev.tax_lines}
    assert by_type[BrokerageTaxType.WITHHOLDING_TAX].jurisdiction == "US"
    assert by_type[BrokerageTaxType.WITHHOLDING_TAX].amount == Decimal("15.00")
    assert by_type[BrokerageTaxType.CAPITAL_GAINS_TAX].jurisdiction == "DE"
    assert by_type[BrokerageTaxType.CAPITAL_GAINS_TAX].amount == Decimal("10.00")
    assert by_type[BrokerageTaxType.SOLIDARITY_SURCHARGE].jurisdiction == "DE"
    assert by_type[BrokerageTaxType.SOLIDARITY_SURCHARGE].amount == Decimal("0.55")


def test_parse_trade_republic_pdf_vorabpauschale() -> None:
    pdf_bytes = _make_minimal_pdf(
        [
            "TRADE REPUBLIC BANK GMBH",
            "STEUERABRECHNUNG VORABPAUSCHALE",
            "Datum: 02.01.2026",
            "Vanguard FTSE All-World UCITS ETF",
            "ISIN: IE00BK5BQT80",
            "Steuer auf Vorabpauschale: -18,46 EUR",
            "Ausmachender Betrag: -18,46 EUR",
        ]
    )
    ev = parse_trade_republic_pdf(pdf_bytes)

    assert ev.event_type == BrokerageEventType.VORABPAUSCHALE
    assert ev.isin == "IE00BK5BQT80"
    assert ev.net_amount == Decimal("-18.46")
    assert len(ev.tax_lines) == 1
    assert ev.tax_lines[0].tax_type == BrokerageTaxType.VORABPAUSCHALE_TAX
    assert ev.tax_lines[0].jurisdiction == "DE"
    assert ev.tax_lines[0].amount == Decimal("18.46")


def test_parse_trade_republic_pdf_fail_closed_security_guards() -> None:
    corrupt_dividend = _make_minimal_pdf(
        [
            "DIVIDENDE",
            "Datum: 15.05.2026",
            "ISIN: US0378331005",
            "Bruttobetrag: 100,00 EUR",
            "Kapitalertragsteuer: -25,00 EUR",
            "Ausmachender Betrag: 90,00 EUR",
        ]
    )
    with pytest.raises(ValueError, match="math mismatch"):
        parse_trade_republic_pdf(corrupt_dividend)

    with pytest.raises(ValueError, match="%PDF-"):
        parse_trade_republic_pdf(b"not a pdf at all")

    # Missing net_amount fails closed
    missing_net = _make_minimal_pdf(
        ["DIVIDENDE", "Datum: 15.05.2026", "ISIN: US0378331005", "Bruttobetrag: 100,00 EUR"]
    )
    with pytest.raises(ValueError, match="missing required reconciliation amounts"):
        parse_trade_republic_pdf(missing_net)

    # Missing both gross_amount and tax_lines fails closed
    missing_gross_and_tax = _make_minimal_pdf(
        ["DIVIDENDE", "Datum: 15.05.2026", "ISIN: US0378331005", "Ausmachender Betrag: 50,00 EUR"]
    )
    with pytest.raises(ValueError, match="missing required reconciliation amounts"):
        parse_trade_republic_pdf(missing_gross_and_tax)

    # >25 pages fails closed
    too_many_pages = _make_minimal_pdf(["DIVIDENDE", "Datum: 15.05.2026"], page_count=26)
    with pytest.raises(ValueError, match="page count"):
        parse_trade_republic_pdf(too_many_pages)

    # Non-quadratic ReDoS check on ISIN / Anzahl / Kurs regexes
    redos_pdf = _make_minimal_pdf(
        [
            "DIVIDENDE",
            "Datum: 15.05.2026",
            "ISIN" + (" " * 40_000) + "!",
            "Anzahl" + (" " * 40_000) + "!",
            "Kurs" + (" " * 40_000) + "!",
            "Gebühr" + (" " * 40_000) + "!",
            "Bruttobetrag: 10,00 EUR",
            "Ausmachender Betrag: 10,00 EUR",
        ]
    )
    t0 = time.monotonic()
    ev = parse_trade_republic_pdf(redos_pdf)
    assert time.monotonic() - t0 < 1.0
    assert ev.net_amount == Decimal("10.00")


# ---------------------------------------------------------------------------
# 5. Automatic API PDF Download + Ingress Route Smoke Tests
# ---------------------------------------------------------------------------


async def test_fetch_brokerage_events_auto_downloads_and_parses_api_pdfs(tmp_path: Path) -> None:
    """timelineDetailV2 PDFs download from allowlisted TR S3 hosts and parse deterministically."""
    vault = SecretVault(tmp_path / "vault")
    vault.set_json(
        TR_CONFIG_NAMESPACE,
        {"phone_number": "+491701234567", "tr_session": "sess_pdf", "needs_reauth": False},
    )

    div_pdf = _make_minimal_pdf(
        [
            "DIVIDENDE",
            "Datum: 15.05.2026",
            "Apple Inc. ISIN: US0378331005",
            "Bruttobetrag: 100,00 EUR",
            "Quellensteuer USA: -15,00 EUR",
            "Kapitalertragsteuer: -10,00 EUR",
            "Solidaritätszuschlag: -0,55 EUR",
            "Ausmachender Betrag: 74,45 EUR",
        ]
    )
    good_s3_url = (
        "https://traderepublic-data-production.s3.eu-central-1.amazonaws.com"
        "/postbox/div-1.pdf?X-Amz-Signature=ok"
    )
    seen_doc_urls: list[str] = []

    def _doc_transport(request: httpx.Request) -> httpx.Response:
        # Session cookies must never be sent to S3 presigned URLs
        assert "cookie" not in {k.lower() for k in request.headers}
        seen_doc_urls.append(str(request.url))
        if str(request.url) == good_s3_url:
            return httpx.Response(200, content=div_pdf)
        return httpx.Response(404)

    def _doc_factory() -> httpx.AsyncClient:
        client = readonly_http_client(allowed_hosts=TR_DOCUMENT_HOSTS, timeout=30.0)
        client._transport = httpx.MockTransport(_doc_transport)
        return client

    def _ws_handler(frame: str) -> str | None:
        if frame.startswith("connect "):
            return "connected"
        if '"timelineTransactions"' in frame:
            return (
                '1 A {"items":[{"id":"ev-div-pdf","timestamp":"2026-05-15T10:00:00Z",'
                '"title":"Apple","subtitle":"Dividende","eventType":"DIVIDEND",'
                '"status":"EXECUTED","amount":{"value":74.45,"currency":"EUR"}}]}'
            )
        if '"timelineDetailV2"' in frame:
            cost_url = (
                "https://traderepublic-data-production.s3.eu-central-1.amazonaws.com/cost.pdf"
            )
            return (
                '2 A {"sections":[{"type":"documents","title":"Dokumente","data":['
                f'{{"title":"Kosteninformation",'
                f'"action":{{"type":"browserModal","payload":"{cost_url}"}}}},'
                '{"title":"Abrechnung",'
                '"action":{"type":"browserModal","payload":"https://evil.example/ssrf.pdf"}},'
                '{"title":"Dividende Abrechnung",'
                f'"action":{{"type":"browserModal","payload":"{good_s3_url}"}}}}'
                "]}]}"
            )
        return None

    tr = TradeRepublicConnector(
        vault,
        doc_http_client_factory=_doc_factory,
        ws_connect=lambda url, **kw: _FakeWS(_ws_handler),
    )
    events = await tr.fetch_brokerage_events(
        account_external_id=TR_DEPOT_ACCOUNT_ID,
        date_from=date(2026, 5, 1),
        date_to=date(2026, 5, 31),
    )
    assert "api.traderepublic.com" not in TR_DOCUMENT_HOSTS
    assert seen_doc_urls == [good_s3_url]
    assert len(events) == 1
    ev = events[0]
    assert ev.dedup_key == "tr:ws:ev-div-pdf"
    assert ev.name == "Apple"
    assert ev.event_type == BrokerageEventType.DIVIDEND
    assert ev.isin == "US0378331005"
    assert ev.gross_amount == Decimal("100.00")
    assert ev.net_amount == Decimal("74.45")
    assert len(ev.tax_lines) == 3
    assert ev.raw_payload["source"] == "trade_republic_api_pdf"


async def test_trade_republic_routes_smoke_and_template(tmp_path: Path) -> None:
    vault = SecretVault(tmp_path / "vault")
    polls = 0

    def _mock_transport(request: httpx.Request) -> httpx.Response:
        nonlocal polls
        if request.method == "POST" and request.url.path == "/api/v2/auth/web/login":
            return httpx.Response(
                200, json={"processId": "proc-route-1", "countdownInSeconds": 120}
            )
        if (
            request.method == "GET"
            and request.url.path == "/api/v2/auth/web/login/processes/proc-route-1"
        ):
            polls += 1
            if polls == 1:
                return httpx.Response(
                    200, json={"status": "PENDING", "requiredAction": "APP_CONFIRMATION"}
                )
            return httpx.Response(
                200,
                headers=[("set-cookie", "tr_session=route_sess_1; Path=/; HttpOnly")],
                json={"status": "CONFIRMED"},
            )
        return httpx.Response(404)

    def _factory(*, extra_2fa_path: str | None = None) -> httpx.AsyncClient:
        client = _build_tr_http_client(extra_2fa_path=extra_2fa_path)
        client._transport = httpx.MockTransport(_mock_transport)
        return client

    tr = TradeRepublicConnector(vault, http_client_factory=_factory)
    plugin = build_trade_republic_plugin(tr)

    app = FastAPI()
    install_reauth_error_handlers(app)
    app.include_router(plugin.router)

    # Verify Jinja2 template renders cleanly without manual PDF upload or DevTools cookie paste
    connectors_dir = Path(__file__).resolve().parents[2] / "ha-finance" / "app" / "connectors"
    env = Environment(loader=FileSystemLoader(connectors_dir), autoescape=True)
    tmpl = env.get_template(plugin.card_template)
    rendered = tmpl.render(base="", plugins={plugin.provider_name: plugin.card_context()})
    assert "upload-pdf" not in rendered
    assert "DevTools" not in rendered
    assert "downloads &amp; parses statement PDFs" in rendered
    assert "never stored" in rendered

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Manual upload endpoint does not exist
        assert (await client.post("/reauth/trade-republic/upload-pdf")).status_code == 404

        # 2. Login error handled centrally by install_reauth_error_handlers
        r_bad_login = await client.post(
            "/reauth/trade-republic/login",
            data={"phone_number": "bad-phone", "pin": "1234", "next_path": "/"},
        )
        assert r_bad_login.status_code == 303
        assert "E.164" in parse_qs(urlparse(r_bad_login.headers["location"]).query)["err"][0]

        # 3. v2 Push Login -> Confirm (redirecting back to /) -> Disconnect
        r_login = await client.post(
            "/reauth/trade-republic/login",
            data={"phone_number": "+491701234567", "pin": "1234", "next_path": "/"},
        )
        assert r_login.status_code == 303
        assert urlparse(r_login.headers["location"]).path == "/"
        assert "Push approval" in parse_qs(urlparse(r_login.headers["location"]).query)["msg"][0]

        r_2fa = await client.post("/reauth/trade-republic/2fa", data={"next_path": "/"})
        assert r_2fa.status_code == 303
        assert urlparse(r_2fa.headers["location"]).path == "/"
        assert (
            "Connected Trade Republic"
            in parse_qs(urlparse(r_2fa.headers["location"]).query)["msg"][0]
        )
        assert (await tr.auth_status())[0].state == AuthState.OK

        r_disc = await client.post("/reauth/trade-republic/disconnect")
        assert r_disc.status_code == 303
        assert "Disconnected" in parse_qs(urlparse(r_disc.headers["location"]).query)["msg"][0]
        assert (await tr.auth_status())[0].state == AuthState.NOT_CONFIGURED


@pytest.mark.asyncio
async def test_trade_republic_archives_api_pdf_in_doc_vault(tmp_path: Path) -> None:
    vault = SecretVault(tmp_path / "vault")
    doc_vault = DocumentVault(tmp_path / "doc_vault", vault)
    pdf_bytes = _make_minimal_pdf(
        [
            "TRADE REPUBLIC BANK GMBH",
            "DIVIDENDE",
            "Datum: 15.05.2026",
            "Apple Inc.",
            "ISIN: US0378331005",
            "Anzahl: 10 Stk.",
            "Bruttobetrag: 50,00 EUR",
            "Kapitalertragsteuer: -5,00 EUR",
            "Ausmachender Betrag: 45,00 EUR",
        ]
    )
    pdf_url = (
        "https://traderepublic-data-production.s3.eu-central-1.amazonaws.com/docs/div_2026.pdf"
    )

    def _doc_client_factory() -> httpx.AsyncClient:
        client = readonly_http_client(allowed_hosts=TR_DOCUMENT_HOSTS)
        client._transport = httpx.MockTransport(
            lambda req: httpx.Response(
                200, content=pdf_bytes, headers={"content-type": "application/pdf"}
            )
        )
        return client

    skipped_hosts: set[str] = set()
    tr = TradeRepublicConnector(
        vault, doc_vault=doc_vault, doc_http_client_factory=_doc_client_factory
    )
    async with _doc_client_factory() as client:
        ev, used, doc_key = await tr._download_and_parse_detail_pdf(
            client,
            {
                "sections": [
                    {
                        "title": "Dokumente",
                        "data": [
                            {
                                "title": "Abrechnung",
                                "action": {"type": "browserModal", "payload": pdf_url},
                            },
                            {
                                "title": "External",
                                "action": {
                                    "type": "browserModal",
                                    "payload": "https://untrusted.example.com/a.pdf",
                                },
                            },
                        ],
                    }
                ]
            },
            timeline_item_id="tl-div-1",
            title="Apple Inc.",
            event_date=date(2026, 5, 15),
            skipped_hosts=skipped_hosts,
        )

    assert used == 1
    assert ev is not None
    assert skipped_hosts == {"untrusted.example.com"}
    assert doc_key is not None and doc_key.startswith("doc:trade_republic:")
    stored = doc_vault.get(doc_key)
    assert stored is not None
    assert stored[0] == pdf_bytes
    assert stored[1]["filename"].startswith("2026-05-15_Abrechnung_Apple Inc")
    assert stored[1]["filename"].endswith(".pdf")
    assert stored[1]["metadata"]["timeline_item_id"] == "tl-div-1"
    assert stored[1]["metadata"]["title"] == "Apple Inc."
    assert "timelineActivityLog" in ALLOWED_READONLY_TR_TOPICS


def test_parse_trade_republic_real_layouts_and_multi_pdf_combine() -> None:
    # 1. Real TR Buy with Market-OrderKauf, POSITION ANZAHL PREIS BETRAG, Abwicklungspauschale
    buy1 = _make_minimal_pdf(
        [
            "DATUM 10.02.2026",
            "WERTPAPIERABRECHNUNG",
            "ÜBERSICHT",
            "Market-OrderKauf am 10.02.2026, um 10:00 Uhr (Europe/Berlin).",
            "POSITION ANZAHL PREIS BETRAG",
            "Global ETF USD (Acc)",
            "ISIN: IE00B4L5Y983",
            "2,0000 Stk. 100,00 EUR 200,00 EUR",
            "GESAMT 200,00 EUR",
            "ABRECHNUNG",
            "POSITION BETRAG",
            "Abwicklungspauschale -1,00 EUR",
            "GESAMT -201,00 EUR",
            "BUCHUNG",
            "DE89370400440532013000 12.02.2026 -201,00 EUR",
        ]
    )
    buy2 = _make_minimal_pdf(
        [
            "DATUM 10.02.2026",
            "WERTPAPIERABRECHNUNG",
            "ÜBERSICHT",
            "Market-Order Kauf am 10.02.2026, um 10:00 Uhr (Europe/Berlin).",
            "POSITION ANZAHL PREIS BETRAG",
            "Global ETF USD (Acc)",
            "ISIN: IE00B4L5Y983",
            "0,5000 Stk. 102,00 EUR 51,00 EUR",
            "GESAMT 51,00 EUR",
            "BUCHUNG",
            "DE89370400440532013000 12.02.2026 -51,00 EUR",
        ]
    )
    ev1, ev2 = parse_trade_republic_pdf(buy1), parse_trade_republic_pdf(buy2)
    assert ev1.event_type == BrokerageEventType.BUY and ev1.fees == Decimal("1.00")
    assert ev1.net_amount == Decimal("-201.00") and ev1.quantity == Decimal("2.0000")
    assert ev2.net_amount == Decimal("-51.00") and ev2.fees is None

    combined_buy = combine_trade_republic_pdf_events([ev1, ev2])
    assert combined_buy.quantity == Decimal("2.5000")
    assert combined_buy.gross_amount == Decimal("251.00")
    assert combined_buy.fees == Decimal("1.00")
    assert combined_buy.net_amount == Decimal("-252.00")
    assert combined_buy.unit_price == Decimal("100.400000")

    # 2. Sell + Tax Optimization (Abrechnung 2) combines cleanly
    sell1 = _make_minimal_pdf(
        [
            "DATUM 15.04.2024",
            "Market-Order Verkauf am 15.04.2024",
            "POSITION ANZAHL PREIS BETRAG",
            "Sample ETF",
            "ISIN: DE0000000001",
            "10 Stk. 50,00 EUR 500,00 EUR",
            "GESAMT 500,00 EUR",
            "ABRECHNUNG",
            "POSITION BETRAG",
            "Fremdkostenzuschlag -1,00 EUR",
            "Kapitalertragsteuer -20,00 EUR",
            "Solidaritätszuschlag -1,10 EUR",
            "GESAMT 477,90 EUR",
        ]
    )
    sell2_opt = _make_minimal_pdf(
        [
            "DATUM 15.04.2024",
            "Market-Order Verkauf am 15.04.2024",
            "POSITION ANZAHL PREIS BETRAG",
            "Sample ETF",
            "ISIN: DE0000000001",
            "10 Stk. 50,00 EUR 0",
            "GESAMT 0",
            "ABRECHNUNG",
            "POSITION BETRAG",
            "Kapitalertragsteuer Optimierung 20,00 EUR",
            "Solidaritätszuschlag Optimierung 1,10 EUR",
            "GESAMT 21,10 EUR",
        ]
    )
    ev_s1, ev_s2 = parse_trade_republic_pdf(sell1), parse_trade_republic_pdf(sell2_opt)
    assert ev_s1.event_type == BrokerageEventType.SELL and ev_s1.net_amount == Decimal("477.90")
    assert ev_s2.event_type == BrokerageEventType.TAX_ADJUSTMENT
    assert ev_s2.net_amount == Decimal("21.10")
    comb_sell = combine_trade_republic_pdf_events([ev_s1, ev_s2])
    assert comb_sell.event_type == BrokerageEventType.SELL
    assert comb_sell.net_amount == Decimal("499.00")
    assert comb_sell.gross_amount == Decimal("500.00")
    assert len(comb_sell.tax_lines) == 4

    # 3. Zero-tax Vorabpauschale (ignores Quellensteuertopf inside STEUERLICHE VERRECHNUNG)
    vorab_zero = _make_minimal_pdf(
        [
            "DATUM 05.01.2025",
            "Besteuerung der Vorabpauschale gem. § 18 InvStG.",
            "ISIN: IE00B4L5Y983",
            "Steuerpflichtige Vorabpauschale 42,50 EUR",
            "STEUERLICHE VERRECHNUNG",
            "Freistellungsauftrag (eingereicht: 1000,00 EUR) 1000,00 EUR 957,50 EUR",
            "Quellensteuertopf 0,00 EUR 0,00 EUR",
        ]
    )
    ev_vz = parse_trade_republic_pdf(vorab_zero)
    assert ev_vz.event_type == BrokerageEventType.VORABPAUSCHALE
    assert ev_vz.gross_amount == Decimal("42.50")
    assert ev_vz.net_amount == Decimal("0.00")
    assert ev_vz.tax_lines == []

    # 4. Bond buy (POSITION NOMINALE PREIS BETRAG with German thousands) & par redemption
    bond_buy = _make_minimal_pdf(
        [
            "DATUM 26.08.2025",
            "Market-Order BUY am 26.08.2025",
            "POSITION NOMINALE PREIS BETRAG",
            "Anleihe Okt. 2025",
            "ISIN: DE0001141828",
            "10.000 EUR 99,50 % 9.950,00 EUR",
            "GESAMT 9.950,00 EUR",
            "ABRECHNUNG",
            "POSITION BETRAG",
            "Fremdkostenzuschlag -1,00 EUR",
            "GESAMT -9.951,00 EUR",
        ]
    )
    ev_bb = parse_trade_republic_pdf(bond_buy)
    assert ev_bb.event_type == BrokerageEventType.BUY
    assert ev_bb.quantity == Decimal("10000")
    assert ev_bb.unit_price == Decimal("0.995000")
    assert ev_bb.gross_amount == Decimal("9950.00")
    assert ev_bb.fees == Decimal("1.00")
    assert ev_bb.net_amount == Decimal("-9951.00")

    bond_redeem = _make_minimal_pdf(
        [
            "DATUM 13.10.2025",
            "NR. BUCHUNG WERTPAPIER BETRAG",
            "1 Ausbuchung Anleihe Okt. 2025",
            "DE0001141828 10.000,00 EUR",
            "ABRECHNUNG",
            "Zwischensumme 10.000,00 EUR",
            "BUCHUNG",
            "DE89370400440532013000 13.10.2025 10.000,00 EUR",
        ]
    )
    ev_br = parse_trade_republic_pdf(bond_redeem)
    assert ev_br.event_type == BrokerageEventType.SELL
    assert ev_br.quantity == Decimal("10000.00")
    assert ev_br.unit_price == Decimal("1.000000")
    assert ev_br.net_amount == Decimal("10000.00")

    # 5. Non-transaction documents fail closed (archived only)
    for doc_lines in (
        ["DATUM 01.03.2024", "Jahressteuerbescheinigung für das Jahr 2023", "Vorabpauschale"],
        ["DATUM 01.03.2024", "DEPOTAUSZUG", "Verkauf"],
        ["DATUM 01.03.2024", "Auftragsbestätigung Limit-Order Kauf"],
    ):
        with pytest.raises(ValueError, match="Non-transaction"):
            parse_trade_republic_pdf(_make_minimal_pdf(doc_lines))


@pytest.mark.asyncio
async def test_trade_republic_authenticated_browser_modal_strips_cookie_on_s3_redirect(
    tmp_path: Path,
) -> None:
    vault = SecretVault(tmp_path / "vault")
    vault.set_json(TR_CONFIG_NAMESPACE, {"tr_session": "secret-session-tok"})
    doc_vault = DocumentVault(tmp_path / "doc_vault", vault)
    pdf_bytes = _make_minimal_pdf(
        [
            "DATUM 01.02.2026",
            "Zinsabrechnung",
            "Bruttobetrag: 10,00 EUR",
            "Ausmachender Betrag: 10,00 EUR",
        ]
    )
    seen_cookies: dict[str, str | None] = {}

    def _handler(req: httpx.Request) -> httpx.Response:
        seen_cookies[req.url.host] = req.headers.get("cookie")
        if req.url.host == "api.traderepublic.com":
            return httpx.Response(
                302,
                headers={
                    "location": (
                        "https://taxes-sftp-production.s3.eu-central-1.amazonaws.com/tax_2025.pdf"
                    )
                },
            )
        return httpx.Response(200, content=pdf_bytes)

    def _doc_factory() -> httpx.AsyncClient:
        client = readonly_http_client(allowed_hosts=TR_DOCUMENT_HOSTS | {"api.traderepublic.com"})
        client._transport = httpx.MockTransport(_handler)
        return client

    tr = TradeRepublicConnector(vault, doc_vault=doc_vault, doc_http_client_factory=_doc_factory)
    async with _doc_factory() as client:
        ev, used, doc_key = await tr._download_and_parse_detail_pdf(
            client,
            {
                "sections": [
                    {
                        "title": "Dokumente",
                        "data": [
                            {
                                "title": "Abrechnung",
                                "action": {
                                    "type": "authenticatedBrowserModal",
                                    "payload": "https://api.traderepublic.com/api/v1/docs/123",
                                },
                            }
                        ],
                    }
                ]
            },
            timeline_item_id="tl-int-2026",
            event_date=date(2026, 2, 1),
        )

    assert used == 1 and ev is not None and doc_key is not None
    assert seen_cookies["api.traderepublic.com"] == "tr_session=secret-session-tok"
    assert seen_cookies["taxes-sftp-production.s3.eu-central-1.amazonaws.com"] is None


def test_tr_pdf_parser_joins_wrapped_multiline_security_names() -> None:
    """Wrapped TR ETF/bond names above 'Inhaber-Anteile' / 'ISIN:' must be preserved cleanly."""
    from app.connectors.trade_republic.pdf_parser import _extract_isin_and_name

    lines = [
        "Ausschüttung mit dem Ex-Tag 15.11.2022.",
        "POSITION ANZAHL Ertrag BETRAG",
        "iS.eb.r.G.G.5.5-10.5y U.ETF DE",
        "Inhaber-Anteile",
        "ISIN: DE0006289499",
    ]
    isin, name = _extract_isin_and_name(lines, "\n".join(lines))
    assert isin == "DE0006289499"
    assert name == "iS.eb.r.G.G.5.5-10.5y U.ETF DE"

    lines_redemption = [
        "NR. BUCHUNG WERTPAPIER BETRAG",
        "1 Ausbuchung Anleihe Okt. 2025",
        "DE0001030716 10.000,00 EUR",
    ]
    isin2, name2 = _extract_isin_and_name(lines_redemption, "\n".join(lines_redemption))
    assert isin2 == "DE0001030716"
    assert name2 == "Anleihe Okt. 2025"


def test_tr_ipo_subscription_allocation_classified_as_buy() -> None:
    """IPO_SUBSCRIPTION_ALLOCATION / 'IPO Zuteilung' timeline & PDF events classify as BUY."""
    from app.connectors.trade_republic.connector import _classify_timeline_brokerage_event
    from app.connectors.trade_republic.pdf_parser import _detect_event_type

    item = {
        "id": "ipo-test-1",
        "title": "Example Tech Corp",
        "subtitle": "IPO Zuteilung",
        "eventType": "IPO_SUBSCRIPTION_ALLOCATION",
        "status": "EXECUTED",
        "amount": {"value": -300.0, "currency": "EUR"},
    }
    assert _classify_timeline_brokerage_event(item) == BrokerageEventType.BUY

    pdf_text = """
    TRADE REPUBLIC BANK GMBH
    WERTPAPIERABRECHNUNG
    ÜBERSICHT
    Ausführung der Zeichnungsorder am 19.11.2026 um 08:50 am Primärmarkt.
    DATUM 19.11.2026
    Example Tech Corp
    ISIN: US0000000001
    4 Stk. 75,00 EUR 300,00 EUR
    Abwicklungskostenpauschale -1,00 EUR
    GESAMT -301,00 EUR
    """
    assert _detect_event_type(pdf_text) == BrokerageEventType.BUY
