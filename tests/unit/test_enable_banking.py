"""Unit & regression tests for Enable Banking PSD2 connector (REL-1, REL-8, SEC-7)."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import httpx
import jwt
import pytest
import respx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.connectors.enable_banking import (
    PENDING_AUTH_NAMESPACE,
    EnableBankingConnector,
    EnableBankingError,
)
from app.domain.models import AuthState
from app.security.vault import SecretVault


def _generate_test_rsa_pem() -> tuple[str, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    pub_pem = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    return priv_pem, pub_pem


@pytest.mark.asyncio
async def test_enable_banking_auth_sync_backoff_and_pagination(tmp_path: Path) -> None:
    priv_pem, pub_pem = _generate_test_rsa_pem()
    vault = SecretVault(tmp_path / "vault")
    eb = EnableBankingConnector(vault, retry_backoff_base=0.0)
    eb.configure_app(
        application_id="test-app-id",
        private_key_pem=priv_pem,
        redirect_url="https://localhost/callback",
    )

    valid_until = (datetime.now(UTC) + timedelta(days=175)).isoformat()

    with respx.mock(base_url="https://api.enablebanking.com") as mock_api:
        auth_route = mock_api.post("/auth").mock(
            return_value=httpx.Response(200, json={"url": "https://bank.example/sca?flow=123"})
        )
        start = await eb.start_authorization(aspsp_name="DKB", aspsp_country="DE")
        assert start["url"] == "https://bank.example/sca?flow=123"

        req = auth_route.calls.last.request
        bearer = req.headers["Authorization"].removeprefix("Bearer ")
        decoded_jwt = jwt.decode(
            bearer, pub_pem, algorithms=["RS256"], audience="api.enablebanking.com"
        )
        assert decoded_jwt["iss"] == "enablebanking.com"

        mock_api.post("/sessions").mock(
            return_value=httpx.Response(
                200,
                json={
                    "session_id": "sess-1",
                    "aspsp": {"name": "DKB", "country": "DE"},
                    "access": {"valid_until": valid_until},
                    "accounts": [
                        {
                            "uid": "ephemeral-uid-1",
                            "account_id": {"iban": "DE89370400440532013000"},
                            "name": "DKB Girokonto",
                            "currency": "EUR",
                            "cash_account_type": "CACC",
                        }
                    ],
                },
            )
        )

        sess = await eb.complete_authorization(
            f"https://localhost/callback?code=authcode99&state={start['state']}"
        )
        assert "DE89370400440532013000" in sess["accounts"]

        statuses = await eb.auth_status()
        assert len(statuses) == 1
        assert statuses[0].state == AuthState.OK

        # REL-8: CLBD must NOT be overwritten by a later XPCD balance, and 429 retries cleanly
        mock_api.get("/accounts/ephemeral-uid-1/balances").mock(
            side_effect=[
                httpx.Response(429, headers={"Retry-After": "0"}),
                httpx.Response(
                    200,
                    json={
                        "balances": [
                            {
                                "balance_type": "CLBD",
                                "balance_amount": {"amount": "4250.75", "currency": "EUR"},
                            },
                            {
                                "balance_type": "XPCD",
                                "balance_amount": {"amount": "4100.00", "currency": "EUR"},
                            },
                        ]
                    },
                ),
            ]
        )
        balances = await eb.fetch_balances()
        assert len(balances) == 1
        assert balances[0].balance == Decimal("4250.75")

        # REL-1 & REL-8:
        # - Pending (PDNG) transactions are skipped
        # - reference_number="NOTPROVIDED" is ignored (distinct hashes!)
        # - Missing indicator preserves raw signed amount
        # - Repeated continuation_key breaks cleanly without infinite loop
        mock_api.get("/accounts/ephemeral-uid-1/transactions").mock(
            side_effect=[
                httpx.Response(
                    200,
                    json={
                        "transactions": [
                            {
                                "booking_date": "2026-12-20",
                                "transaction_amount": {"amount": "15.00", "currency": "EUR"},
                                "credit_debit_indicator": "DBIT",
                                "status": "PDNG",
                                "remittance_information": ["Pending Coffee"],
                            },
                            {
                                "reference_number": "NOTPROVIDED",
                                "booking_date": "2026-12-20",
                                "transaction_amount": {"amount": "49.90", "currency": "EUR"},
                                "credit_debit_indicator": "DBIT",
                                "creditor": {"name": "AMZN Mktp DE"},
                                "remittance_information": ["AMZN Mktp DE*AB123"],
                                "status": "BOOK",
                            },
                            {
                                "reference_number": "NOTPROVIDED",
                                "booking_date": "2026-12-20",
                                "transaction_amount": {"amount": "12.00", "currency": "EUR"},
                                "credit_debit_indicator": "DBIT",
                                "creditor": {"name": "Bakery"},
                                "remittance_information": ["Croissant"],
                                "status": "BOOK",
                            },
                        ],
                        "continuation_key": "loop-key",
                    },
                ),
                httpx.Response(
                    200,
                    json={
                        "transactions": [
                            {
                                "entry_reference": "tx-signed-no-ind",
                                "booking_date": "2026-12-21",
                                "transaction_amount": {"amount": "3500.00", "currency": "EUR"},
                                "debtor": {"name": "Employer GmbH"},
                                "remittance_information": ["Gehalt Dezember"],
                                "status": "BOOK",
                            }
                        ],
                        "continuation_key": "loop-key",  # cycle! must terminate
                    },
                ),
            ]
        )

        txs = await eb.fetch_transactions(
            account_external_id="DE89370400440532013000",
            date_from=date(2026, 12, 1),
            date_to=date(2026, 12, 24),
        )
        assert len(txs) == 3  # PDNG skipped
        assert txs[0].dedup_key != txs[1].dedup_key  # NOTPROVIDED did not collide!
        assert "NOTPROVIDED" not in txs[0].dedup_key
        assert txs[2].amount == Decimal("3500.00")  # positive sign preserved without indicator


@pytest.mark.asyncio
async def test_enable_banking_rejects_missing_or_expired_state(tmp_path: Path) -> None:
    priv_pem, _ = _generate_test_rsa_pem()
    vault = SecretVault(tmp_path / "vault")
    eb = EnableBankingConnector(vault)
    eb.configure_app(
        application_id="test-app-id",
        private_key_pem=priv_pem,
        redirect_url="https://localhost/callback",
    )

    # Callback URL without state rejected (SEC-7)
    with pytest.raises(EnableBankingError, match="missing required 'state'"):
        await eb.complete_authorization("https://localhost/callback?code=abc")

    # Expired state (>30m TTL) pruned and rejected (SEC-7 / REL-20)
    vault.set_json(
        PENDING_AUTH_NAMESPACE,
        {
            "old-state": {
                "aspsp_name": "DKB",
                "aspsp_country": "DE",
                "created_at": (datetime.now(UTC) - timedelta(hours=2)).isoformat(),
            }
        },
    )
    with pytest.raises(EnableBankingError, match="state mismatch or expired"):
        await eb.complete_authorization("https://localhost/callback?code=abc&state=old-state")
