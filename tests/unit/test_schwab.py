"""Unit tests for the strictly read-only Charles Schwab brokerage & cash connector."""

from __future__ import annotations

import base64
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
import respx
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from jinja2 import Environment, FileSystemLoader

from app.api.ingress_ui import install_reauth_error_handlers
from app.connectors.base import (
    BrokerageConnector,
    ConnectorAuthRequiredError,
    FinancialConnector,
    WriteMethodBlockedError,
)
from app.connectors.schwab import SchwabConnector, SchwabConnectorError, build_schwab_plugin
from app.connectors.schwab.connector import (
    SCHWAB_API_BASE,
    SCHWAB_DEFAULT_REDIRECT_URL,
    SCHWAB_PENDING_NAMESPACE,
    SCHWAB_SESSION_NAMESPACE,
    SCHWAB_TOKEN_PATH,
)
from app.domain.models import (
    AccountType,
    AuthState,
    BrokerageEventType,
    BrokerageTaxType,
    TransactionStatus,
)
from app.security.vault import SecretVault

_TOKEN_URL = f"{SCHWAB_API_BASE}{SCHWAB_TOKEN_PATH}"


def _make_configured_connector(tmp_path: Path) -> tuple[SecretVault, SchwabConnector]:
    vault = SecretVault(tmp_path / "vault")
    conn = SchwabConnector(vault)
    conn.configure_oauth_client(
        app_key="schwab-app-key",
        app_secret="schwab-app-secret",
        redirect_url=SCHWAB_DEFAULT_REDIRECT_URL,
    )
    return vault, conn


def _seed_session(
    vault: SecretVault,
    *,
    access_tok: str | None = None,
    refresh_tok: str | None = None,
    access_delta: timedelta = timedelta(minutes=25),
    refresh_delta: timedelta = timedelta(days=6),
    needs_reauth: bool = False,
    reauth_reason: str | None = None,
) -> None:
    now = datetime.now(UTC)
    vault.set_json(
        SCHWAB_SESSION_NAMESPACE,
        {
            "access_token": access_tok or "valid-access",
            "refresh_token": refresh_tok or "valid-refresh",
            "expires_at": (now + access_delta).isoformat(),
            "refresh_expires_at": (now + refresh_delta).isoformat(),
            "connected_at": now.isoformat(),
            "needs_reauth": needs_reauth,
            "reauth_reason": reauth_reason,
        },
    )


@pytest.mark.asyncio
async def test_schwab_protocols_and_readonly_order_blocking(tmp_path: Path) -> None:
    """SchwabConnector implements FinancialConnector & BrokerageConnector and blocks orders."""
    _, conn = _make_configured_connector(tmp_path)
    assert isinstance(conn, FinancialConnector)
    assert isinstance(conn, BrokerageConnector)
    assert conn.provider_name == "schwab"
    assert set(SchwabConnector.VAULT_NAMESPACES) == {
        "schwab_oauth_client",
        SCHWAB_SESSION_NAMESPACE,
        SCHWAB_PENDING_NAMESPACE,
    }

    async with conn._http() as client:
        with pytest.raises(WriteMethodBlockedError):
            await client.post("/trader/v1/accounts/HASH123/orders", json={"symbol": "AAPL"})
        with pytest.raises(WriteMethodBlockedError):
            await client.put("/trader/v1/accounts/HASH123/orders/1", json={})
        with pytest.raises(WriteMethodBlockedError):
            await client.delete("/trader/v1/accounts/HASH123/orders/1")


@pytest.mark.asyncio
async def test_schwab_oauth_flow_basic_auth_state_and_7day_lifecycle(tmp_path: Path) -> None:
    """OAuth start/complete uses HTTP Basic Auth, validates state & callback URL, tracks 7d TTL."""
    vault = SecretVault(tmp_path / "vault")
    conn = SchwabConnector(vault)

    # Unconfigured
    assert (await conn.auth_status())[0].state == AuthState.NOT_CONFIGURED

    # Credential & redirect URL validation (SEC-CONN-3)
    with pytest.raises(SchwabConnectorError, match="https://"):
        conn.configure_oauth_client(
            app_key="k", app_secret="s", redirect_url="http://127.0.0.1/callback"
        )
    with pytest.raises(SchwabConnectorError, match="App Key"):
        conn.configure_oauth_client(app_key="bad:key", app_secret="s")
    with pytest.raises(SchwabConnectorError, match="App Key"):
        conn.configure_oauth_client(app_key="bad key", app_secret="s")
    with pytest.raises(SchwabConnectorError, match="App Secret"):
        conn.configure_oauth_client(app_key="ok-key", app_secret="bad\nsecret")
    for bad_redir in (
        "https://user:pass@127.0.0.1/cb",
        "https://127.0.0.1/cb?foo=1",
        "https://127.0.0.1/cb#frag",
        "https:///no-host",
    ):
        with pytest.raises(SchwabConnectorError, match="redirect URL"):
            conn.configure_oauth_client(app_key="k", app_secret="s", redirect_url=bad_redir)

    conn.configure_oauth_client(app_key="my-key", app_secret="my-secret")
    assert (await conn.auth_status())[0].state == AuthState.AUTH_REQUIRED

    start = conn.start_authorization()
    assert conn.get_pending_auth() == start["url"]
    parsed = urlparse(start["url"])
    params = parse_qs(parsed.query)
    assert parsed.scheme == "https" and parsed.netloc == "api.schwabapi.com"
    assert params["client_id"] == ["my-key"]
    assert params["redirect_uri"] == [SCHWAB_DEFAULT_REDIRECT_URL]
    assert params["response_type"] == ["code"]
    assert params["state"] == [start["state"]]

    # Raw-code paste, mismatched callback URL, missing state, and state mismatch must fail closed
    with pytest.raises(SchwabConnectorError, match="raw authorization codes"):
        await conn.complete_authorization("raw-auth-code-without-state")
    with pytest.raises(SchwabConnectorError, match="does not match configured redirect URL"):
        await conn.complete_authorization(
            f"https://evil.example/schwab-callback?code=abc&state={start['state']}"
        )
    with pytest.raises(SchwabConnectorError, match="does not match configured redirect URL"):
        await conn.complete_authorization(
            f"https://127.0.0.1/wrong-path?code=abc&state={start['state']}"
        )
    with pytest.raises(SchwabConnectorError, match="state mismatch"):
        await conn.complete_authorization(f"{SCHWAB_DEFAULT_REDIRECT_URL}?code=abc&state=wrong")
    with pytest.raises(SchwabConnectorError, match="missing required 'state'"):
        await conn.complete_authorization(f"{SCHWAB_DEFAULT_REDIRECT_URL}?code=abc")

    expected_basic = "Basic " + base64.b64encode(b"my-key:my-secret").decode("ascii")
    captured_auth: list[str] = []
    captured_body: list[str] = []

    with respx.mock() as mock_api:

        def _handle_token(request: httpx.Request) -> httpx.Response:
            captured_auth.append(request.headers.get("Authorization", ""))
            captured_body.append(request.content.decode())
            return httpx.Response(
                200,
                json={
                    "access_token": "tok-access-1",
                    "refresh_token": "tok-refresh-1",
                    "expires_in": 1800,
                },
            )

        mock_api.post(_TOKEN_URL).mock(side_effect=_handle_token)
        res = await conn.complete_authorization(
            f"{SCHWAB_DEFAULT_REDIRECT_URL}?code=auth-code-123&state={start['state']}"
        )
        assert res["refresh_expires_at"]
        assert conn.get_pending_auth() is None
        assert captured_auth == [expected_basic]
        assert "grant_type=authorization_code" in captured_body[0]
        assert "code=auth-code-123" in captured_body[0]

    # Immediately after connect -> OK with 7 days remaining
    st_ok = (await conn.auth_status())[0]
    assert st_ok.state == AuthState.OK
    assert st_ok.days_remaining == 7

    # <= 2 days remaining -> EXPIRING_SOON
    _seed_session(vault, refresh_delta=timedelta(days=1, hours=12))
    st_soon = (await conn.auth_status())[0]
    assert st_soon.state == AuthState.EXPIRING_SOON
    assert st_soon.days_remaining == 2

    # 12 hours remaining -> still EXPIRING_SOON (1 day ceil), not prematurely expired
    _seed_session(vault, refresh_delta=timedelta(hours=12))
    st_hours = (await conn.auth_status())[0]
    assert st_hours.state == AuthState.EXPIRING_SOON
    assert st_hours.days_remaining == 1

    # Expired (<= 0) -> AUTH_REQUIRED
    _seed_session(vault, refresh_delta=timedelta(minutes=-5))
    st_exp = (await conn.auth_status())[0]
    assert st_exp.state == AuthState.AUTH_REQUIRED
    assert st_exp.days_remaining == 0


@pytest.mark.asyncio
async def test_schwab_refresh_permanent_vs_transient_and_fail_closed_http(tmp_path: Path) -> None:
    """Permanent 400/401/403 sets needs_reauth; 503/3xx/network/bad-envelope fail closed."""
    vault, conn = _make_configured_connector(tmp_path)
    _seed_session(vault, access_delta=timedelta(minutes=-5), refresh_delta=timedelta(days=5))

    # Transient 503 should NOT persist needs_reauth=True
    with respx.mock() as mock_api:
        mock_api.post(_TOKEN_URL).mock(return_value=httpx.Response(503, text="Upstream busy"))
        with pytest.raises(SchwabConnectorError, match="503"):
            await conn._get_access_token()
    session_after_503 = vault.get_json(SCHWAB_SESSION_NAMESPACE) or {}
    assert session_after_503.get("needs_reauth") is False
    assert (await conn.auth_status())[0].state == AuthState.OK

    # Permanent 400 invalid_grant MUST persist needs_reauth=True
    with respx.mock() as mock_api:
        mock_api.post(_TOKEN_URL).mock(
            return_value=httpx.Response(400, json={"error": "invalid_grant"})
        )
        with pytest.raises(ConnectorAuthRequiredError, match="400"):
            await conn._get_access_token()
    session_after_400 = vault.get_json(SCHWAB_SESSION_NAMESPACE) or {}
    assert session_after_400.get("needs_reauth") is True
    assert (await conn.auth_status())[0].state == AuthState.AUTH_REQUIRED

    # Successful refresh rotates access_token without extending refresh_expires_at or connected_at
    _seed_session(vault, access_delta=timedelta(minutes=-5), refresh_delta=timedelta(days=4))
    orig = vault.get_json(SCHWAB_SESSION_NAMESPACE) or {}
    expected_basic = "Basic " + base64.b64encode(b"schwab-app-key:schwab-app-secret").decode()
    with respx.mock() as mock_api:
        route = mock_api.post(_TOKEN_URL).mock(
            return_value=httpx.Response(
                200,
                json={"access_token": "refreshed-tok", "expires_in": "1800"},
            )
        )
        assert await conn._get_access_token() == "refreshed-tok"
        assert route.calls[0].request.headers["Authorization"] == expected_basic
        assert "grant_type=refresh_token" in route.calls[0].request.content.decode()
    updated = vault.get_json(SCHWAB_SESSION_NAMESPACE) or {}
    assert updated["refresh_expires_at"] == orig["refresh_expires_at"]
    assert updated["connected_at"] == orig["connected_at"]

    # 401 and 403 on trader API both persist needs_reauth=True
    for code in (401, 403):
        _seed_session(vault, access_delta=timedelta(minutes=20), refresh_delta=timedelta(days=5))
        with respx.mock() as mock_api:
            mock_api.get(f"{SCHWAB_API_BASE}/trader/v1/accounts/accountNumbers").mock(
                return_value=httpx.Response(code, json={"message": "Denied"})
            )
            with pytest.raises(ConnectorAuthRequiredError, match=str(code)):
                await conn.fetch_accounts()
        assert (await conn.auth_status())[0].state == AuthState.AUTH_REQUIRED

    # HTTP 3xx redirect, non-list envelope, and network errors fail closed without leaking path
    _seed_session(vault, access_delta=timedelta(minutes=20), refresh_delta=timedelta(days=5))
    with respx.mock() as mock_api:
        mock_api.get(f"{SCHWAB_API_BASE}/trader/v1/accounts/accountNumbers").mock(
            return_value=httpx.Response(302, headers={"Location": "https://evil.example/"})
        )
        with pytest.raises(SchwabConnectorError, match="302") as exc_info:
            await conn.fetch_accounts()
        assert "/trader/v1" not in str(exc_info.value)

    with respx.mock() as mock_api:
        mock_api.get(f"{SCHWAB_API_BASE}/trader/v1/accounts/accountNumbers").mock(
            return_value=httpx.Response(200, json={"error": "not-a-list"})
        )
        with pytest.raises(SchwabConnectorError, match="accountNumbers"):
            await conn.fetch_accounts()

    with respx.mock() as mock_api:
        mock_api.get(f"{SCHWAB_API_BASE}/trader/v1/accounts/accountNumbers").mock(
            side_effect=httpx.ConnectTimeout("timed out")
        )
        with pytest.raises(SchwabConnectorError, match="ConnectTimeout"):
            await conn.fetch_accounts()

    # Path injection / invalid account external IDs must be rejected before HTTP call
    for bad_id in ("schwab:.", "schwab:../orders", "schwab:a/b", "fints:HASH123", "schwab:"):
        with pytest.raises(SchwabConnectorError, match="Invalid Schwab account"):
            await conn.fetch_transactions(
                account_external_id=bad_id,
                date_from=date(2026, 1, 1),
                date_to=date(2026, 1, 5),
            )


@pytest.mark.asyncio
async def test_schwab_accounts_pii_masking_balances_and_positions(tmp_path: Path) -> None:
    """Account numbers are masked in aliases/external_id; balances & positions parse accurately."""
    vault, conn = _make_configured_connector(tmp_path)
    _seed_session(vault)

    raw_acct_num = "987654321"
    acct_hash = "HASH_ABC_XYZ_999"
    accounts_payload = [
        {
            "securitiesAccount": {
                "type": "INDIVIDUAL",
                "accountNumber": raw_acct_num,
                "currentBalances": {
                    "cashBalance": 4250.75,
                    "availableFunds": 4100.25,
                },
                "positions": [
                    {
                        "longQuantity": 10.0,
                        "shortQuantity": 0.0,
                        "averagePrice": 150.25,
                        "marketValue": 1850.00,
                        "instrument": {
                            "assetType": "EQUITY",
                            "cusip": "037833100",
                            "symbol": "AAPL",
                            "description": "APPLE INC",
                        },
                    },
                    {
                        "longQuantity": 0.0,
                        "shortQuantity": 2.0,
                        "averagePrice": 400.00,
                        "marketValue": -820.00,
                        "instrument": {
                            "assetType": "EQUITY",
                            "symbol": "MSFT",
                            "description": "MICROSOFT CORP",
                        },
                    },
                ],
            }
        }
    ]

    with respx.mock() as mock_api:
        mock_api.get(f"{SCHWAB_API_BASE}/trader/v1/accounts/accountNumbers").mock(
            return_value=httpx.Response(
                200, json=[{"accountNumber": raw_acct_num, "hashValue": acct_hash}]
            )
        )
        # fetch_accounts/fetch_balances omit ?fields=positions; fetch_positions passes it.
        accts_with_pos = mock_api.get(
            f"{SCHWAB_API_BASE}/trader/v1/accounts", params={"fields": "positions"}
        ).mock(return_value=httpx.Response(200, json=accounts_payload))
        accts_no_pos = mock_api.get(f"{SCHWAB_API_BASE}/trader/v1/accounts", params__eq={}).mock(
            return_value=httpx.Response(200, json=accounts_payload)
        )

        accounts = await conn.fetch_accounts()
        assert len(accounts) == 1
        acct = accounts[0]
        assert acct.provider == "schwab"
        assert acct.institution_name == "Charles Schwab"
        assert acct.institution_country == "US"
        assert acct.account_type == AccountType.BROKERAGE
        assert acct.currency == "USD"
        assert acct.external_id == f"schwab:{acct_hash}"
        assert acct.alias == "Schwab Individual (4321)"
        assert raw_acct_num not in acct.alias
        assert raw_acct_num not in acct.external_id
        assert raw_acct_num not in str(acct.metadata)

        balances = await conn.fetch_balances()
        assert len(balances) == 1
        assert balances[0].account_external_id == f"schwab:{acct_hash}"
        assert balances[0].balance == Decimal("4250.75")
        assert balances[0].available_balance == Decimal("4100.25")
        assert balances[0].currency == "USD"

        positions = await conn.fetch_positions()
        assert len(positions) == 2
        aapl, msft = positions[0], positions[1]
        assert aapl.security_key == "037833100"
        assert aapl.ticker == "AAPL"
        assert aapl.name == "APPLE INC"
        assert aapl.quantity == Decimal("10.0")
        assert aapl.unit_price == Decimal("185.0000")
        assert aapl.market_value == Decimal("1850.00")
        assert aapl.cost_basis == Decimal("1502.5000")
        assert aapl.currency == "USD"

        assert msft.security_key == "MSFT"
        assert msft.quantity == Decimal("-2.0")
        assert msft.unit_price == Decimal("410.0000")
        assert msft.cost_basis == Decimal("-800.0000")
        assert accts_no_pos.call_count == 2
        assert accts_with_pos.call_count == 1


@pytest.mark.asyncio
async def test_schwab_60day_chunking_transactions_and_brokerage_events_with_us_tax(
    tmp_path: Path,
) -> None:
    """Transactions chunk across <=60d windows; trades, dividends, tax, PII & date skips work."""
    vault, conn = _make_configured_connector(tmp_path)
    _seed_session(vault)

    acct_hash = "HASH_TX_001"
    ext_id = f"schwab:{acct_hash}"
    seen_windows: list[tuple[str, str]] = []

    tx_trade = {
        "activityId": 10001,
        "time": "2026-01-15T15:00:00+0000",
        "accountNumber": "987654321",
        "user": {"cdDomainId": "secret-user-pii", "login": "alice@example.com"},
        "type": "TRADE",
        "status": "VALID",
        "tradeDate": "2026-01-15T15:00:00+0000",
        "settlementDate": "2026-01-16T00:00:00+0000",
        "netAmount": -1502.50,
        "description": "BUY TRADE",
        "transferItems": [
            {
                "instrument": {
                    "assetType": "EQUITY",
                    "cusip": "037833100",
                    "symbol": "AAPL",
                    "description": "APPLE INC",
                },
                "amount": 10.0,
                "cost": -1500.0,
                "price": 150.0,
            },
            {
                "instrument": {"assetType": "CURRENCY", "symbol": "CURRENCY_USD"},
                "amount": -2.00,
                "feeType": "COMMISSION",
            },
            {
                "instrument": {"assetType": "CURRENCY", "symbol": "CURRENCY_USD"},
                "amount": -0.50,
                "feeType": "SEC_FEE",
            },
        ],
    }
    tx_dividend = {
        "activityId": 10002,
        "time": "2026-03-20T12:00:00+0000",
        "accountNumber": "987654321",
        "type": "DIVIDEND_OR_INTEREST",
        "status": "VALID",
        "tradeDate": "2026-03-20T12:00:00+0000",
        "settlementDate": "2026-03-20T12:00:00+0000",
        "netAmount": 85.00,
        "description": "QUALIFIED DIVIDEND",
        "transferItems": [
            {
                "instrument": {
                    "assetType": "EQUITY",
                    "cusip": "037833100",
                    "symbol": "AAPL",
                    "description": "APPLE INC",
                },
                "amount": 100.00,
                "cost": 100.00,
            },
            {
                "instrument": {"assetType": "CURRENCY", "symbol": "CURRENCY_USD"},
                "amount": -15.00,
                "feeType": "FOREIGN_TAX_WITHHELD",
            },
        ],
    }
    tx_div_withholding_desc = {
        "activityId": 10008,
        "time": "2026-03-21T12:00:00+0000",
        "accountNumber": "987654321",
        "user": {"login": "pii-should-be-stripped"},
        "type": "DIVIDEND_OR_INTEREST",
        "status": "VALID",
        "tradeDate": "2026-03-21T12:00:00+0000",
        "netAmount": 50.00,
        "description": "QUALIFIED DIVIDEND SUBJECT TO WITHHOLDING",
        "transferItems": [
            {
                "instrument": {
                    "assetType": "EQUITY",
                    "symbol": "MSFT",
                    "description": "MICROSOFT CORP",
                },
                "amount": 50.00,
                "cost": 50.00,
            }
        ],
    }
    tx_missing_date = {
        "activityId": 10009,
        "type": "TRADE",
        "status": "VALID",
        "netAmount": -100.00,
        "description": "DATELESS ROW MUST BE SKIPPED",
        "transferItems": [],
    }
    tx_eft = {
        "activityId": 10003,
        "time": "2026-04-10T09:00:00+0000",
        "accountNumber": "987654321",
        "type": "ELECTRONIC_FUND",
        "status": "VALID",
        "tradeDate": "2026-04-10T09:00:00+0000",
        "netAmount": 2000.00,
        "description": "ACH DEPOSIT",
        "transferItems": [],
    }
    tx_fee = {
        "activityId": 10004,
        "time": "2026-05-05T10:00:00+0000",
        "type": "FEE",
        "status": "PENDING",
        "tradeDate": "2026-05-05T10:00:00+0000",
        "netAmount": -5.00,
        "description": "WIRE FEE",
        "transferItems": [
            {
                "instrument": {"assetType": "CURRENCY", "symbol": "CURRENCY_USD"},
                "amount": -5.00,
                "feeType": "MISC_FEE",
            }
        ],
    }
    tx_sell = {
        "activityId": 10005,
        "time": "2026-05-06T16:00:00+0000",
        "type": "TRADE",
        "status": "VALID",
        "tradeDate": "2026-05-06T16:00:00+0000",
        "netAmount": 920.00,
        "description": "SELL TRADE",
        "transferItems": [
            {
                "instrument": {"assetType": "EQUITY", "symbol": "AAPL", "description": "APPLE INC"},
                "amount": -5.0,
                "cost": 925.0,
                "price": 185.0,
            },
            {
                "instrument": {"assetType": "CURRENCY", "symbol": "CURRENCY_USD"},
                "amount": -5.0,
                "feeType": "OPT_REG_FEE",
            },
        ],
    }
    tx_interest = {
        "activityId": 10006,
        "time": "2026-05-07T08:00:00+0000",
        "type": "DIVIDEND_OR_INTEREST",
        "status": "VALID",
        "tradeDate": "2026-05-07T08:00:00+0000",
        "netAmount": 12.34,
        "description": "CREDIT INTEREST",
        "transferItems": [],
    }
    tx_journal_tax = {
        "activityId": 10007,
        "time": "2026-05-08T08:00:00+0000",
        "type": "JOURNAL",
        "status": "VALID",
        "tradeDate": "2026-05-08T08:00:00+0000",
        "netAmount": -3.21,
        "description": "US BACKUP WITHHOLDING",
        "transferItems": [
            {
                "instrument": {"assetType": "CURRENCY", "symbol": "CURRENCY_USD"},
                "amount": -3.21,
                "feeType": "BACKUP_WITHHOLDING",
            }
        ],
    }

    with respx.mock() as mock_api:

        def _tx_handler(request: httpx.Request) -> httpx.Response:
            sd = request.url.params["startDate"]
            ed = request.url.params["endDate"]
            seen_windows.append((sd, ed))
            d_start = date.fromisoformat(sd[:10])
            d_end = date.fromisoformat(ed[:10])
            assert (d_end - d_start).days < 60
            if sd.startswith("2026-01-01"):
                return httpx.Response(200, json=[tx_trade, tx_missing_date])
            if sd.startswith("2026-03-02"):
                return httpx.Response(200, json=[tx_dividend, tx_div_withholding_desc, tx_eft])
            return httpx.Response(200, json=[tx_fee, tx_sell, tx_interest, tx_journal_tax])

        mock_api.get(f"{SCHWAB_API_BASE}/trader/v1/accounts/{acct_hash}/transactions").mock(
            side_effect=_tx_handler
        )

        # 130-day range -> 3 windows; tx_missing_date is skipped -> 8 transactions
        txs = await conn.fetch_transactions(
            account_external_id=ext_id, date_from=date(2026, 1, 1), date_to=date(2026, 5, 10)
        )
        assert len(seen_windows) == 3

        # 10-year backfill request is clamped to Schwab's 1-year API limit (max 7 windows, not 61)
        seen_windows.clear()
        await conn.fetch_transactions(
            account_external_id=ext_id, date_from=date(2016, 5, 10), date_to=date(2026, 5, 10)
        )
        assert len(seen_windows) == 7
        assert seen_windows[0][0].startswith("2025-05-11")
        assert len(txs) == 8
        assert all(tx.raw_external_id != "10009" for tx in txs)
        assert txs[0].dedup_key == "schwab:id:10001"
        assert txs[0].amount == Decimal("-1502.50")
        assert txs[0].currency == "USD"
        # Strict PII allowlist check (SEC-CONN-8)
        assert "accountNumber" not in txs[0].raw_payload
        assert "user" not in txs[0].raw_payload
        assert "transferItems" not in txs[0].raw_payload
        assert set(txs[0].raw_payload) <= {
            "activityId",
            "time",
            "type",
            "status",
            "tradeDate",
            "settlementDate",
            "netAmount",
            "description",
        }
        assert txs[4].status == TransactionStatus.PENDING

        seen_windows.clear()
        events = await conn.fetch_brokerage_events(
            account_external_id=ext_id, date_from=date(2026, 1, 1), date_to=date(2026, 5, 10)
        )
        # tx_missing_date and ELECTRONIC_FUND skipped -> 7 brokerage events
        assert len(events) == 7
        assert all(ev.raw_external_id != "10009" for ev in events)

        buy_ev = events[0]
        assert buy_ev.event_type == BrokerageEventType.BUY
        assert buy_ev.dedup_key == "schwab:ev:10001"
        assert buy_ev.ticker == "AAPL"
        assert buy_ev.quantity == Decimal("10.0")
        assert buy_ev.unit_price == Decimal("150.0")
        assert buy_ev.gross_amount == Decimal("1500.0")
        assert buy_ev.fees == Decimal("2.50")
        assert buy_ev.net_amount == Decimal("-1502.50")
        assert buy_ev.tax_year == 2026
        assert "accountNumber" not in buy_ev.raw_payload
        assert "user" not in buy_ev.raw_payload

        div_ev = events[1]
        assert div_ev.event_type == BrokerageEventType.DIVIDEND
        assert div_ev.dedup_key == "schwab:ev:10002"
        assert div_ev.ticker == "AAPL"
        assert div_ev.gross_amount == Decimal("100.00")
        assert div_ev.net_amount == Decimal("85.00")
        assert len(div_ev.tax_lines) == 1
        assert div_ev.tax_lines[0].tax_type == BrokerageTaxType.WITHHOLDING_TAX
        assert div_ev.tax_lines[0].jurisdiction == "US"
        assert div_ev.tax_lines[0].amount == Decimal("15.00")
        assert div_ev.tax_lines[0].currency == "USD"

        # Dividend mentioning "WITHHOLDING" in description must NOT fabricate a tax line = net
        div_no_fake_tax = events[2]
        assert div_no_fake_tax.event_type == BrokerageEventType.DIVIDEND
        assert div_no_fake_tax.ticker == "MSFT"
        assert div_no_fake_tax.tax_lines == []
        assert "user" not in div_no_fake_tax.raw_payload

        fee_ev = events[3]
        assert fee_ev.event_type == BrokerageEventType.FEE
        assert fee_ev.fees == Decimal("5.00")

        sell_ev = events[4]
        assert sell_ev.event_type == BrokerageEventType.SELL
        assert sell_ev.quantity == Decimal("5.0")
        assert sell_ev.fees == Decimal("5.0")

        int_ev = events[5]
        assert int_ev.event_type == BrokerageEventType.INTEREST
        assert int_ev.gross_amount == Decimal("12.34")

        tax_ev = events[6]
        assert tax_ev.event_type == BrokerageEventType.TAX_ADJUSTMENT
        assert tax_ev.tax_lines[0].tax_type == BrokerageTaxType.WITHHOLDING_TAX
        assert tax_ev.tax_lines[0].jurisdiction == "US"
        assert tax_ev.tax_lines[0].amount == Decimal("3.21")

    # Disconnect clears both session and pending auth cleanly
    conn.start_authorization()
    assert await conn.disconnect() is True
    assert await conn.disconnect() is False
    assert (vault.get_json(SCHWAB_SESSION_NAMESPACE) or {}) == {}
    assert (vault.get_json(SCHWAB_PENDING_NAMESPACE) or {}) == {}
    assert (await conn.auth_status())[0].state == AuthState.AUTH_REQUIRED


@pytest.mark.asyncio
async def test_schwab_reauth_plugin_routes_and_template(tmp_path: Path) -> None:
    """Smoke-test /reauth/schwab/{config,start,complete,disconnect} PRG routes and Jinja card."""
    vault = SecretVault(tmp_path / "vault")
    conn = SchwabConnector(vault)
    app = FastAPI()
    install_reauth_error_handlers(app)

    connectors_dir = Path(__file__).resolve().parents[2] / "ha-finance" / "app" / "connectors"
    jinja_env = Environment(loader=FileSystemLoader(connectors_dir), autoescape=True)

    plugin = build_schwab_plugin(conn)
    assert plugin.provider_name == "schwab"
    assert plugin.card_template == "schwab/reauth_card.html"
    app.include_router(plugin.router)

    @app.get("/reauth", response_class=HTMLResponse)
    async def _reauth_page() -> HTMLResponse:
        html = jinja_env.get_template(plugin.card_template).render(
            {"base": "", "plugins": {plugin.provider_name: plugin.card_context()}}
        )
        return HTMLResponse(html)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Invalid config redirects via centralized ConnectorError handler
        r_bad = await client.post(
            "/reauth/schwab/config",
            data={
                "app_key": "bad:key",
                "app_secret": "route-secret",
                "redirect_url": SCHWAB_DEFAULT_REDIRECT_URL,
            },
        )
        assert r_bad.status_code == 303
        assert "err=" in r_bad.headers["location"]

        r_cfg = await client.post(
            "/reauth/schwab/config",
            data={
                "app_key": "route-key",
                "app_secret": "route-secret",
                "redirect_url": SCHWAB_DEFAULT_REDIRECT_URL,
            },
        )
        assert r_cfg.status_code == 303
        assert "saved" in r_cfg.headers["location"].lower()

        # PRG: /reauth/schwab/start returns 303 and GET /reauth renders the pending authorize link
        r_start = await client.post("/reauth/schwab/start")
        assert r_start.status_code == 303
        assert r_start.headers["location"].startswith("/reauth?msg=")

        r_page = await client.get("/reauth")
        assert r_page.status_code == 200
        assert "Charles Schwab" in r_page.text
        assert "developer.schwab.com" in r_page.text
        auth_url = conn.get_pending_auth()
        assert auth_url and "api.schwabapi.com/v1/oauth/authorize" in auth_url
        assert "api.schwabapi.com/v1/oauth/authorize" in r_page.text
        state = parse_qs(urlparse(auth_url).query)["state"][0]

        with respx.mock(assert_all_called=True) as mock_api:
            mock_api.post(_TOKEN_URL).mock(
                return_value=httpx.Response(
                    200,
                    json={"access_token": "acc-r", "refresh_token": "ref-r", "expires_in": 1800},
                )
            )
            r_complete = await client.post(
                "/reauth/schwab/complete",
                data={"callback_input": f"{SCHWAB_DEFAULT_REDIRECT_URL}?code=code-r&state={state}"},
            )
            assert r_complete.status_code == 303
            assert "Connected" in r_complete.headers["location"]

        # Template renders cleanly with active session and Disconnect button, never leaking tokens
        r_connected = await client.get("/reauth")
        assert "Disconnect" in r_connected.text
        assert "ref-r" not in r_connected.text and "acc-r" not in r_connected.text
        assert "api.schwabapi.com/v1/oauth/authorize" not in r_connected.text

        r_disc = await client.post("/reauth/schwab/disconnect")
        assert r_disc.status_code == 303
        assert "Disconnected" in r_disc.headers["location"]


def test_parse_schwab_json_transactions_and_positions() -> None:
    import json

    from app.connectors.schwab.json_import import parse_schwab_json_export

    tx_export = json.dumps(
        {
            "FromDate": "01/01/2026",
            "ToDate": "12/26/2026",
            "BrokerageTransactions": [
                {
                    "Date": "10/30/2026 as of 10/29/2026",
                    "Action": "Buy",
                    "Symbol": "AAPL",
                    "Description": "APPLE INC",
                    "Quantity": "10.5",
                    "Price": "$200.00",
                    "Fees & Comm": "$1.25",
                    "Amount": "-$2,101.25",
                },
                {
                    "Date": "11/15/2026",
                    "Action": "Qualified Dividend",
                    "Symbol": "AAPL",
                    "Description": "APPLE INC",
                    "Quantity": "",
                    "Price": "",
                    "Fees & Comm": "",
                    "Amount": "$100.00",
                },
                {
                    "Date": "11/15/2026",
                    "Action": "NRA Tax Adj",
                    "Symbol": "AAPL",
                    "Description": "NON-RESIDENT ALIEN TAX WITHHELD",
                    "Quantity": "",
                    "Price": "",
                    "Fees & Comm": "",
                    "Amount": "($15.00)",
                },
                {
                    "Date": "12/01/2026",
                    "Action": "MoneyLink Transfer",
                    "Symbol": "",
                    "Description": "BANK TRANSFER",
                    "Quantity": "",
                    "Price": "",
                    "Fees & Comm": "",
                    "Amount": "$500.00",
                },
            ],
        }
    ).encode("utf-8")

    b1 = parse_schwab_json_export(tx_export, filename="Individual_XXX1234_Transactions_2026.json")
    assert b1.account.external_id == "schwab:json:1234"
    assert b1.account.alias == "Schwab Brokerage (1234)"
    assert len(b1.transactions) == 4
    assert len(b1.brokerage_events) == 3  # MoneyLink Transfer is cash-only

    buy_ev, div_ev, tax_ev = b1.brokerage_events
    assert buy_ev.event_type == BrokerageEventType.BUY
    assert buy_ev.trade_date == date(2026, 10, 29)
    assert buy_ev.settlement_date == date(2026, 10, 30)
    assert buy_ev.quantity == Decimal("10.50000000")
    assert buy_ev.gross_amount == Decimal("2100.0000")
    assert buy_ev.fees == Decimal("1.2500")
    assert div_ev.event_type == BrokerageEventType.DIVIDEND
    assert tax_ev.event_type == BrokerageEventType.TAX_ADJUSTMENT
    assert len(tax_ev.tax_lines) == 1
    assert tax_ev.tax_lines[0].tax_type == BrokerageTaxType.WITHHOLDING_TAX
    assert tax_ev.tax_lines[0].jurisdiction == "US"
    assert tax_ev.tax_lines[0].amount == Decimal("15.0000")

    # Deterministic dedup keys across re-imports
    b1_again = parse_schwab_json_export(
        tx_export, filename="Individual_XXX1234_Transactions_2026.json"
    )
    assert [t.dedup_key for t in b1.transactions] == [t.dedup_key for t in b1_again.transactions]
    assert [e.dedup_key for e in b1.brokerage_events] == [
        e.dedup_key for e in b1_again.brokerage_events
    ]

    # Positions JSON with Cash & Cash Investments row
    pos_export = json.dumps(
        {
            "Positions": [
                {
                    "Symbol": "VTI",
                    "Description": "VANGUARD TOTAL STOCK MKT ETF",
                    "Quantity": "25.1234",
                    "Price": "$280.50",
                    "Market Value": "$7,047.11",
                    "Cost Basis": "$6,200.00",
                },
                {
                    "Symbol": "Cash & Cash Investments",
                    "Market Value": "$1,234.56",
                },
            ]
        }
    ).encode("utf-8")
    b2 = parse_schwab_json_export(pos_export, account_label="My Schwab")
    assert len(b2.positions) == 1
    assert b2.positions[0].ticker == "VTI"
    assert b2.positions[0].market_value == Decimal("7047.1100")
    assert b2.positions[0].cost_basis == Decimal("6200.0000")
    assert len(b2.balances) == 1
    assert b2.balances[0].balance == Decimal("1234.5600")

    # Fail closed on invalid or empty JSON
    with pytest.raises(ValueError, match="Invalid file"):
        parse_schwab_json_export(b"<html>not json</html>")
    with pytest.raises(ValueError, match="No Schwab transactions or positions"):
        parse_schwab_json_export(b'{"unrelated": []}')

    # Minimal .xlsx workbook (Equity Award Center vested + unvested rows)
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "xl/sharedStrings.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<si><t>Symbol</t></si><si><t>Status</t></si><si><t>Vested Shares</t></si>"
            "<si><t>Market Value</t></si><si><t>GOOG</t></si><si><t>Vested</t></si>"
            "<si><t>Unvested</t></si></sst>",
        )
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<sheetData>"
            '<row r="1">'
            '<c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c>'
            '<c r="C1" t="s"><v>2</v></c><c r="D1" t="s"><v>3</v></c>'
            "</row>"
            '<row r="2">'
            '<c r="A2" t="s"><v>4</v></c><c r="B2" t="s"><v>5</v></c>'
            '<c r="C2"><v>15</v></c><c r="D2"><v>2700.00</v></c>'
            "</row>"
            '<row r="3">'
            '<c r="A3" t="s"><v>4</v></c><c r="B3" t="s"><v>6</v></c>'
            '<c r="C3"><v>50</v></c><c r="D3"><v>9000.00</v></c>'
            "</row>"
            "</sheetData></worksheet>",
        )
    b_xlsx = parse_schwab_json_export(
        buf.getvalue(), filename="EquityAwards_2026.xlsx", account_label="Schwab EAC"
    )
    assert len(b_xlsx.positions) == 1
    assert b_xlsx.positions[0].ticker == "GOOG"
    assert b_xlsx.positions[0].quantity == Decimal("15.00000000")
    assert b_xlsx.positions[0].market_value == Decimal("2700.0000")
    assert b_xlsx.positions[0].unit_price == Decimal("180.000000")

    # Multi-sheet Schwab EAC .xlsx (Sheet 1 Grants schedule ignored; Sheet 2 Available to Sell used)
    buf2 = io.BytesIO()
    with zipfile.ZipFile(buf2, "w") as zf:
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            '<row r="1">'
            '<c r="A1" t="inlineStr"><is><t>Symbol</t></is></c>'
            '<c r="B1" t="inlineStr"><is><t>Granted</t></is></c>'
            '<c r="C1" t="inlineStr"><is><t>Vested</t></is></c>'
            '<c r="D1" t="inlineStr"><is><t>Unvested</t></is></c>'
            "</row>"
            '<row r="2">'
            '<c r="A2" t="inlineStr"><is><t>ACME</t></is></c>'
            '<c r="B2"><v>500</v></c><c r="C2"><v>400</v></c><c r="D2"><v>100</v></c>'
            "</row>"
            "</sheetData></worksheet>",
        )
        zf.writestr(
            "xl/worksheets/sheet2.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            '<row r="1">'
            '<c r="A1" t="inlineStr"><is><t>Symbol</t></is></c>'
            '<c r="B1" t="inlineStr"><is><t>Shares</t></is></c>'
            '<c r="C1" t="inlineStr"><is><t>Available to Sell</t></is></c>'
            '<c r="D1" t="inlineStr"><is><t>Market Value</t></is></c>'
            '<c r="E1" t="inlineStr"><is><t>Acquisition Price</t></is></c>'
            "</row>"
            '<row r="2">'
            '<c r="A2" t="inlineStr"><is><t>ACME</t></is></c>'
            '<c r="B2"><v>100</v></c><c r="C2"><v>0</v></c>'
            '<c r="D2"><v>0</v></c><c r="E2"><v>50</v></c>'
            "</row>"
            '<row r="3">'
            '<c r="A3" t="inlineStr"><is><t>ACME</t></is></c>'
            '<c r="B3"><v>25</v></c><c r="C3"><v>25</v></c>'
            '<c r="D3"><v>5000</v></c><c r="E3"><v>120</v></c>'
            "</row>"
            "</sheetData></worksheet>",
        )
    b_xlsx2 = parse_schwab_json_export(
        buf2.getvalue(), filename="EAC_EquityDetails.xlsx", account_label="Schwab Equity Awards"
    )
    assert len(b_xlsx2.positions) == 1
    assert b_xlsx2.positions[0].ticker == "ACME"
    assert b_xlsx2.positions[0].quantity == Decimal("25.00000000")
    assert b_xlsx2.positions[0].market_value == Decimal("5000.0000")
    assert b_xlsx2.positions[0].cost_basis == Decimal("3000.0000")

    # Schwab Equity Award Center JSON (Deposit with nested TransactionDetails + Sale)
    eac_export = json.dumps(
        {
            "Transactions": [
                {
                    "Date": "03/28/2025",
                    "Action": "Deposit",
                    "Symbol": "GOOG",
                    "Description": "RS",
                    "Quantity": "20",
                    "Amount": "",
                    "TransactionDetails": [
                        {
                            "Details": {
                                "VestDate": "03/25/2025",
                                "AwardId": "C0001234",
                                "FairMarketValuePrice": "$170.50",
                                "NetSharesDeposited": "20",
                                "Taxes": "$1,200.00",
                            }
                        }
                    ],
                },
                {
                    "Date": "04/10/2025",
                    "Action": "Sale",
                    "Symbol": "GOOG",
                    "Description": "RS",
                    "Quantity": "5",
                    "FeesAndCommissions": "$0.15",
                    "Amount": "$874.85",
                    "TransactionDetails": [
                        {
                            "Details": {
                                "Shares": "2",
                                "VestFairMarketValue": "$110.00",
                                "SalePrice": "$170.00",
                                "TotalCostBasis": "$220.00",
                                "RealizedGainLoss": "$120.00",
                                "HoldingPeriod": "Long Term",
                            }
                        },
                        {
                            "Details": {
                                "Shares": "3",
                                "VestFairMarketValue": "$120.00",
                                "SalePrice": "$180.00",
                                "TotalCostBasis": "$360.00",
                                "RealizedGainLoss": "$180.00",
                                "HoldingPeriod": "Short Term",
                            }
                        },
                    ],
                },
                {
                    "Date": "05/01/2025",
                    "Action": "Exercise and Sell",
                    "Symbol": "GOOG",
                    "Description": "NQSO",
                    "Quantity": "10",
                    "FeesAndCommissions": "$1.00",
                    "Amount": "$699.00",
                    "OptionExerciseSummary": {
                        "Details": {
                            "ExerciseCost": "$1,000.00",
                            "Taxes": "$300.00",
                            "GrossProceeds": "$2,000.00",
                            "NetProceeds": "$699.00",
                        }
                    },
                    "TransactionDetails": [
                        {"Details": {"SharesExercised": "10", "SalePrice": "$200.00"}}
                    ],
                },
            ]
        }
    ).encode("utf-8")
    b_eac = parse_schwab_json_export(eac_export, account_label="Schwab Equity Awards")
    assert b_eac.raw_row_count == 3
    assert b_eac.multi_lot_rows == 1
    assert b_eac.multi_lot_price_diffs == 1
    assert b_eac.multi_lot_qty_mismatches == 0
    assert len(b_eac.brokerage_events) == 3
    assert b_eac.brokerage_events[0].event_type == BrokerageEventType.TRANSFER_IN
    assert b_eac.brokerage_events[0].trade_date == date(2025, 3, 25)
    assert b_eac.brokerage_events[0].settlement_date == date(2025, 3, 28)
    assert b_eac.brokerage_events[0].raw_payload["award_id"] == "C0001234"
    assert b_eac.brokerage_events[0].quantity == Decimal("20.00000000")
    assert b_eac.brokerage_events[0].unit_price == Decimal("170.500000")
    assert b_eac.brokerage_events[0].tax_lines[0].amount == Decimal("1200.0000")
    assert b_eac.brokerage_events[1].event_type == BrokerageEventType.SELL
    assert b_eac.brokerage_events[1].unit_price == Decimal("176.000000")
    assert b_eac.brokerage_events[1].realized_gain_loss == Decimal("300.0000")
    assert b_eac.brokerage_events[1].raw_payload["total_cost_basis"] == "580.0000"
    assert b_eac.brokerage_events[2].event_type == BrokerageEventType.SELL
    assert b_eac.brokerage_events[2].unit_price == Decimal("200.000000")
    assert b_eac.brokerage_events[2].gross_amount == Decimal("2000.0000")
    assert b_eac.brokerage_events[2].realized_gain_loss == Decimal("999.0000")
    assert b_eac.brokerage_events[2].tax_lines[0].amount == Decimal("300.0000")
