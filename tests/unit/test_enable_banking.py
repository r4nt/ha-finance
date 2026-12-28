"""Unit tests for the strictly read-only Enable Banking (PSD2 AISP) connector plugin."""

from __future__ import annotations

import base64
import json
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
import respx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi import FastAPI
from jinja2 import Environment, FileSystemLoader

from app.api.ingress_ui import install_reauth_error_handlers
from app.connectors.base import FinancialConnector, WriteMethodBlockedError
from app.connectors.enable_banking import (
    EnableBankingAuthRequiredError,
    EnableBankingConnector,
    EnableBankingError,
    build_enable_banking_plugin,
)
from app.connectors.enable_banking.connector import (
    EB_API_BASE,
    EB_DEFAULT_REDIRECT_URL,
    EB_SESSIONS_NAMESPACE,
    _sign_rs256_jwt,
)
from app.domain.models import AccountType, AuthState
from app.security.vault import SecretVault


def _generate_rsa_pem() -> tuple[str, rsa.RSAPublicKey]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return pem, priv.public_key()


def test_rs256_jwt_signature_verifies_with_public_key_and_rejects_bad_pem(tmp_path: Path) -> None:
    pem, pub = _generate_rsa_pem()
    token = _sign_rs256_jwt(app_id="app-123", private_key_pem=pem)
    hdr_b64, pay_b64, sig_b64 = token.split(".")
    pad = lambda s: s + "=" * (-len(s) % 4)  # noqa: E731
    hdr = json.loads(base64.urlsafe_b64decode(pad(hdr_b64)))
    pay = json.loads(base64.urlsafe_b64decode(pad(pay_b64)))
    assert hdr == {"typ": "JWT", "alg": "RS256", "kid": "app-123"}
    assert pay["iss"] == "enablebanking.com"
    assert pay["aud"] == "api.enablebanking.com"
    assert pay["exp"] - pay["iat"] == 300
    pub.verify(
        base64.urlsafe_b64decode(pad(sig_b64)),
        f"{hdr_b64}.{pay_b64}".encode("ascii"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )

    eb = EnableBankingConnector(SecretVault(tmp_path / "vault"))
    assert isinstance(eb, FinancialConnector)
    with pytest.raises(EnableBankingError, match="RSA private key"):
        eb.configure_app(app_id="app-123", private_key_pem="not-a-key")
    # SEC-EB-3: weak 1024-bit RSA key rejected
    weak_pem = (
        rsa.generate_private_key(public_exponent=65537, key_size=1024)  # noqa: S505
        .private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        .decode("ascii")
    )
    with pytest.raises(EnableBankingError, match="2048"):
        eb.configure_app(app_id="app-123", private_key_pem=weak_pem)
    # SEC-EB-6: non-HTTPS and empty userinfo/query redirect URLs rejected
    for bad_redir in (
        "http://localhost/insecure",
        "https://@localhost/cb",
        "https://localhost/cb?",
    ):
        with pytest.raises(EnableBankingError, match="Redirect URL"):
            eb.configure_app(app_id="app-123", private_key_pem=pem, redirect_url=bad_redir)


@pytest.mark.asyncio
async def test_enable_banking_wire_guard_blocks_payments_and_mutations(tmp_path: Path) -> None:
    eb = EnableBankingConnector(SecretVault(tmp_path / "vault"))
    async with eb._http() as client:
        assert client._trust_env is False
        for method, path in (
            ("POST", "/payments"),
            ("POST", "/accounts/abc/payments"),
            ("PUT", "/sessions/abc"),
            ("DELETE", "/sessions/abc"),
            ("GET", "https://evil.example/accounts"),
        ):
            with pytest.raises(WriteMethodBlockedError):
                await client.request(method, path)


@pytest.mark.asyncio
async def test_enable_banking_auth_flow_csrf_and_sync(tmp_path: Path) -> None:
    pem, _ = _generate_rsa_pem()
    vault = SecretVault(tmp_path / "vault")
    eb = EnableBankingConnector(vault)
    assert (await eb.auth_status())[0].state == AuthState.NOT_CONFIGURED

    eb.configure_app(app_id="eb-app-1", private_key_pem=pem)
    assert (await eb.auth_status())[0].state == AuthState.AUTH_REQUIRED

    future_valid = (datetime.now(UTC) + timedelta(days=89)).replace(microsecond=0).isoformat()
    with respx.mock(base_url=EB_API_BASE) as mock_api:
        # SEC-EB-1: spoofed auth URL with userinfo fails closed
        mock_api.post("/auth").mock(
            return_value=httpx.Response(200, json={"url": "https://paypal.com@evil.example/c"})
        )
        with pytest.raises(EnableBankingError, match="valid https://"):
            await eb.start_authorization(aspsp_name="PayPal", aspsp_country="DE")

        mock_api.post("/auth").mock(
            return_value=httpx.Response(200, json={"url": "https://bank.example/consent?x=1"})
        )
        started = await eb.start_authorization(aspsp_name="PayPal", aspsp_country="DE")
        state = started["state"]
        assert eb.get_pending_auth() is not None

        # Fail-closed CSRF: raw code, missing state, duplicate code, wrong redirect host rejected
        with pytest.raises(EnableBankingError, match="full callback URL"):
            await eb.complete_authorization("raw-code-no-state")
        with pytest.raises(EnableBankingError, match="single non-empty"):
            await eb.complete_authorization(
                f"{EB_DEFAULT_REDIRECT_URL}?code=c1&code=c2&state={state}"
            )
        with pytest.raises(EnableBankingError, match="redirect_url"):
            await eb.complete_authorization(f"https://evil.example/cb?code=c1&state={state}")
        with pytest.raises(EnableBankingError, match="state mismatch"):
            await eb.complete_authorization(f"{EB_DEFAULT_REDIRECT_URL}?code=c1&state=wrong")

        mock_api.post("/sessions").mock(
            return_value=httpx.Response(
                200,
                json={
                    "session_id": "sess-pp-1",
                    "aspsp": {"name": "PayPal", "country": "DE"},
                    "access": {"valid_until": future_valid},
                    "accounts": [
                        {
                            "uid": "acct_uid_001",
                            "account_id": {"iban": "DE89370400440532013000"},
                            "name": "Max Mustermann Legal Name",
                            "product": "EUR Wallet",
                            "currency": "EUR",
                            "cash_account_type": "CACC",
                        }
                    ],
                },
            )
        )
        completed = await eb.complete_authorization(
            f"{EB_DEFAULT_REDIRECT_URL}?code=auth-code-1&state={state}"
        )
        assert completed["account_count"] == 1
        assert eb.get_pending_auth() is None

        st = (await eb.auth_status())[0]
        assert st.state == AuthState.OK and st.days_remaining is not None

        accts = await eb.fetch_accounts()
        assert len(accts) == 1
        assert accts[0].external_id == "eb:acct_uid_001"
        assert accts[0].account_type == AccountType.CHECKING
        assert "DE89370400440532013000" not in accts[0].alias
        assert "Mustermann" not in accts[0].alias
        assert "EUR Wallet" in accts[0].alias and "(3000)" in accts[0].alias

        mock_api.get("/accounts/acct_uid_001/balances").mock(
            return_value=httpx.Response(
                200,
                json={
                    "balances": [
                        {
                            "balance_type": "CLBD",
                            "balance_amount": {"amount": "125.50", "currency": "EUR"},
                        },
                        {
                            "balance_type": "CLAV",
                            "balance_amount": {"amount": "120.00", "currency": "EUR"},
                        },
                    ]
                },
            )
        )
        bals = await eb.fetch_balances()
        assert len(bals) == 1
        assert bals[0].balance == Decimal("125.5000")
        assert bals[0].available_balance == Decimal("120.0000")

        # Paginated transactions with continuation_key + DBIT/CRDT sign + PII minimization
        mock_api.get("/accounts/acct_uid_001/transactions").mock(
            side_effect=[
                httpx.Response(
                    200,
                    json={
                        "transactions": [
                            {
                                "entry_reference": "pp-tx-1",
                                "status": "BOOK",
                                "booking_date": "2026-12-20",
                                "value_date": "2026-12-20",
                                "credit_debit_indicator": "DBIT",
                                "transaction_amount": {"amount": "42.90", "currency": "EUR"},
                                "creditor": {"name": "Steam Games"},
                                "creditor_account": {"iban": "DE12500105170648489890"},
                                "creditor_id": "DE98ZZZ09999999999",
                                "remittance_information": ["Steam", "Order 99"],
                                "secret_iban": "DE89370400440532013000",
                            },
                            {
                                "entry_reference": "pp-pending",
                                "status": "PDNG",
                                "booking_date": "2026-12-21",
                                "credit_debit_indicator": "DBIT",
                                "transaction_amount": {"amount": "5.00", "currency": "EUR"},
                            },
                        ],
                        "continuation_key": "page2",
                    },
                ),
                httpx.Response(
                    200,
                    json={
                        "transactions": [
                            {
                                "transaction_id": "pp-tx-2",
                                "status": "BOOK",
                                "booking_date": None,
                                "value_date": None,
                                "transaction_date": "2026-12-22",
                                "credit_debit_indicator": "CRDT",
                                "transaction_amount": {"amount": "15.00", "currency": "EUR"},
                                "debtor": {"name": "Refund Co"},
                            }
                        ]
                    },
                ),
            ]
        )
        txs = await eb.fetch_transactions(
            account_external_id="eb:acct_uid_001",
            date_from=date(2026, 12, 1),
            date_to=date(2026, 12, 26),
        )
        assert len(txs) == 2
        assert txs[0].amount == Decimal("-42.9000")
        assert txs[0].counterparty_name == "Steam Games"
        assert txs[0].counterparty_iban == "DE12500105170648489890"
        assert txs[0].raw_payload["creditor_id"] == "DE98ZZZ09999999999"
        assert "secret_iban" not in txs[0].raw_payload
        assert txs[1].amount == Decimal("15.0000")

        # Multi-year backfill walks backwards in 90-day chunks, stops cleanly on 400 boundary,
        # and subdivides if a bank silently truncates >=100 items without continuation_key.
        seen_ranges: list[tuple[str, str]] = []

        def _window_handler(request: httpx.Request) -> httpx.Response:
            df = request.url.params["date_from"]
            dt = request.url.params["date_to"]
            seen_ranges.append((df, dt))
            if dt == "2026-12-26":
                # Simulate PayPal silent truncation: 100 items stopping at 2026-11-15
                return httpx.Response(
                    200,
                    json={
                        "transactions": [
                            {
                                "transaction_id": f"trunc-{i}",
                                "status": "BOOK",
                                "transaction_date": "2026-11-15" if i == 99 else "2026-12-01",
                                "credit_debit_indicator": "DBIT",
                                "transaction_amount": {"amount": f"{10 + i}.00", "currency": "EUR"},
                                "creditor": {"name": f"Shop {i}"},
                            }
                            for i in range(100)
                        ]
                    },
                )
            if dt == "2026-11-15":
                return httpx.Response(
                    200,
                    json={
                        "transactions": [
                            {
                                "transaction_id": "trunc-99",
                                "status": "BOOK",
                                "transaction_date": "2026-11-15",
                                "credit_debit_indicator": "DBIT",
                                "transaction_amount": {"amount": "109.00", "currency": "EUR"},
                                "creditor": {"name": "Shop 99"},
                            },
                            {
                                "transaction_id": "missed-before-trunc",
                                "status": "BOOK",
                                "transaction_date": "2026-10-05",
                                "credit_debit_indicator": "DBIT",
                                "transaction_amount": {"amount": "12.00", "currency": "EUR"},
                                "creditor": {"name": "Earlier Shop"},
                            },
                        ]
                    },
                )
            # Older historical window rejected with 429 -> stops gracefully keeping fetched txs
            return httpx.Response(429, json={"error": "RATE_LIMIT"})

        mock_api.get("/accounts/acct_uid_001/transactions").mock(side_effect=_window_handler)
        from app.connectors.base import ATTENDED_PSU_IP

        tok = ATTENDED_PSU_IP.set("203.0.113.10")
        try:
            long_txs = await eb.fetch_transactions(
                account_external_id="eb:acct_uid_001",
                date_from=date(2025, 1, 1),
                date_to=date(2026, 12, 26),
            )
        finally:
            ATTENDED_PSU_IP.reset(tok)
        assert len(long_txs) == 101
        assert seen_ranges[0] == ("2026-09-28", "2026-12-26")
        assert seen_ranges[1] == ("2026-08-18", "2026-11-15")
        assert seen_ranges[2] == ("2026-05-20", "2026-08-17")
        assert mock_api.calls.last.request.headers.get("psu-ip-address") == "203.0.113.10"

        # Invalid account_external_id fails closed
        with pytest.raises(EnableBankingError):
            await eb.fetch_transactions(
                account_external_id="eb:..",
                date_from=date(2026, 12, 1),
                date_to=date(2026, 12, 26),
            )

        # SEC-EB-2: fetch_balances raises EnableBankingAuthRequiredError if all active sessions 401
        mock_api.get("/accounts/acct_uid_001/balances").mock(return_value=httpx.Response(401))
        with pytest.raises(EnableBankingAuthRequiredError):
            await eb.fetch_balances()
        assert (await eb.auth_status())[0].state == AuthState.AUTH_REQUIRED
        stored = vault.get_json(EB_SESSIONS_NAMESPACE) or {}
        assert stored["sess-pp-1"]["needs_reauth"] is True

        # SEC-EB-7: re-authorizing same uid prunes superseded session (no ghost duplicates)
        started2 = await eb.start_authorization(aspsp_name="PayPal", aspsp_country="DE")
        mock_api.post("/sessions").mock(
            return_value=httpx.Response(
                200,
                json={
                    "session_id": "sess-pp-2",
                    "aspsp": {"name": "PayPal", "country": "DE"},
                    "access": {"valid_until": future_valid},
                    "accounts": [{"uid": "acct_uid_001", "currency": "EUR"}],
                },
            )
        )
        await eb.complete_authorization(
            f"{EB_DEFAULT_REDIRECT_URL}?code=auth-code-2&state={started2['state']}"
        )
        stored2 = vault.get_json(EB_SESSIONS_NAMESPACE) or {}
        assert list(stored2.keys()) == ["sess-pp-2"]


@pytest.mark.asyncio
async def test_enable_banking_routes_and_card_template(tmp_path: Path) -> None:
    pem, _ = _generate_rsa_pem()
    eb = EnableBankingConnector(SecretVault(tmp_path / "vault"))
    plugin = build_enable_banking_plugin(eb)

    app = FastAPI()
    install_reauth_error_handlers(app)
    app.include_router(plugin.router)

    connectors_dir = Path(__file__).resolve().parents[2] / "ha-finance" / "app" / "connectors"
    env = Environment(loader=FileSystemLoader(connectors_dir), autoescape=True)
    tmpl = env.get_template(plugin.card_template)
    html = tmpl.render(base="", plugins={plugin.provider_name: plugin.card_context()})
    assert "Enable Banking" in html and "enablebanking.com/cp/" in html

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        r_cfg = await client.post(
            "/reauth/enable-banking/config",
            data={"app_id": "eb-ui-1", "private_key_pem": pem},
        )
        assert r_cfg.status_code == 303
        assert (
            "Saved Enable Banking" in parse_qs(urlparse(r_cfg.headers["location"]).query)["msg"][0]
        )

        with respx.mock(base_url=EB_API_BASE) as mock_api:
            mock_api.post("/auth").mock(
                return_value=httpx.Response(200, json={"url": "https://paypal.example/consent"})
            )
            r_start = await client.post(
                "/reauth/enable-banking/start", data={"aspsp_preset": "PayPal|DE"}
            )
            assert r_start.status_code == 303
            html_after = tmpl.render(base="", plugins={plugin.provider_name: plugin.card_context()})
            assert "https://paypal.example/consent" in html_after

            r_disc = await client.post(
                "/reauth/enable-banking/disconnect", data={"session_id": "missing"}
            )
            assert r_disc.status_code == 303
            assert "not found" in parse_qs(urlparse(r_disc.headers["location"]).query)["err"][0]


@pytest.mark.asyncio
async def test_enable_banking_422_bisects_cutoff_and_5xx_preserves_fetched(tmp_path: Path) -> None:
    """Straddling 422 WRONG_TRANSACTIONS_PERIOD narrows to cutoff; older 5xx preserves txs."""
    vault = SecretVault(tmp_path / "vault")
    eb = EnableBankingConnector(vault.scoped(*EnableBankingConnector.VAULT_NAMESPACES))
    pem, _ = _generate_rsa_pem()
    eb.configure_app(app_id="eb-cutoff", private_key_pem=pem)
    vault.set_json(
        EB_SESSIONS_NAMESPACE,
        {
            "sess-1": {
                "aspsp_name": "Comdirect",
                "aspsp_country": "DE",
                "valid_until": "2099-01-01T00:00:00+00:00",
                "accounts": [
                    {
                        "uid": "acct_com_001",
                        "alias": "Comdirect Giro",
                        "currency": "EUR",
                        "account_type": "checking",
                    }
                ],
            }
        },
    )

    # Bank rejects any request with date_from < 2026-08-01 with HTTP 422 WRONG_TRANSACTIONS_PERIOD
    cutoff = date(2026, 8, 1)

    def _cutoff_handler(request: httpx.Request) -> httpx.Response:
        df = date.fromisoformat(request.url.params["date_from"])
        dt = date.fromisoformat(request.url.params["date_to"])
        if df < cutoff:
            return httpx.Response(
                422,
                json={"error": "WRONG_TRANSACTIONS_PERIOD", "message": "Too old"},
            )
        if dt >= date(2026, 10, 1):
            return httpx.Response(
                200,
                json={
                    "transactions": [
                        {
                            "transaction_id": "recent-1",
                            "status": "BOOK",
                            "booking_date": "2026-11-10",
                            "credit_debit_indicator": "DBIT",
                            "transaction_amount": {"amount": "19.99", "currency": "EUR"},
                            "creditor": {"name": "Recent Shop"},
                        }
                    ]
                },
            )
        return httpx.Response(
            200,
            json={
                "transactions": [
                    {
                        "transaction_id": f"near-cutoff-{df.isoformat()}",
                        "status": "BOOK",
                        "booking_date": df.isoformat(),
                        "credit_debit_indicator": "DBIT",
                        "transaction_amount": {"amount": "5.00", "currency": "EUR"},
                        "creditor": {"name": "Cutoff Shop"},
                    }
                ]
            },
        )

    with respx.mock(base_url=EB_API_BASE) as mock_api:
        mock_api.get("/accounts/acct_com_001/transactions").mock(side_effect=_cutoff_handler)
        txs = await eb.fetch_transactions(
            account_external_id="eb:acct_com_001",
            date_from=date(2024, 1, 1),
            date_to=date(2026, 12, 20),
        )
        # Captured both the recent window AND narrowed into Aug/Sep 2026 right up to cutoff
        assert any(t.raw_external_id == "recent-1" for t in txs)
        assert any(t.booked_at.date() <= date(2026, 8, 25) for t in txs)

        # Older window returning 502 still preserves the already-fetched recent window
        def _server_err_handler(request: httpx.Request) -> httpx.Response:
            dt = request.url.params["date_to"]
            if dt == "2026-12-20":
                return httpx.Response(
                    200,
                    json={
                        "transactions": [
                            {
                                "transaction_id": "keep-me",
                                "status": "BOOK",
                                "booking_date": "2026-12-10",
                                "credit_debit_indicator": "CRDT",
                                "transaction_amount": {"amount": "100.00", "currency": "EUR"},
                                "debtor": {"name": "Employer"},
                            }
                        ]
                    },
                )
            return httpx.Response(502, json={"error": "UPSTREAM_ERROR"})

        mock_api.get("/accounts/acct_com_001/transactions").mock(side_effect=_server_err_handler)
        kept = await eb.fetch_transactions(
            account_external_id="eb:acct_com_001",
            date_from=date(2025, 1, 1),
            date_to=date(2026, 12, 20),
        )
        assert len(kept) == 1
        assert kept[0].raw_external_id == "keep-me"

        # First window returning 422 with tiny span surfaces sanitized error code
        mock_api.get("/accounts/acct_com_001/transactions").mock(
            return_value=httpx.Response(
                422, json={"error": "WRONG_TRANSACTIONS_PERIOD", "message": "secret detail"}
            )
        )
        with pytest.raises(EnableBankingError, match="422: WRONG_TRANSACTIONS_PERIOD") as exc_info:
            await eb.fetch_transactions(
                account_external_id="eb:acct_com_001",
                date_from=date(2026, 12, 15),
                date_to=date(2026, 12, 20),
            )
        assert "secret detail" not in str(exc_info.value)
