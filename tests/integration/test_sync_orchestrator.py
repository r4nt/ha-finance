"""End-to-end integration tests for SyncOrchestrator, load_settings, and migration safety."""

from __future__ import annotations

import asyncio
import base64
import json
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import httpx
import psycopg
import pytest
import respx

from app.config import Settings, load_settings
from app.connectors.enable_banking import EnableBankingAuthRequiredError
from app.connectors.gmail import (
    GMAIL_ACCOUNTS_NAMESPACE,
    GMAIL_READONLY_SCOPE,
    GmailReadOnlyConnector,
)
from app.db.migrate import run_migrations
from app.db.pool import DualRolePools
from app.db.repositories import IngestorRepository
from app.domain.models import (
    AccountType,
    AuthState,
    AuthStatus,
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalTransaction,
)
from app.evidence.kv_store import EvidenceKVStore
from app.evidence.matcher import EvidenceService
from app.ha.supervisor import HASupervisorClient
from app.scheduler.runner import SyncOrchestrator
from app.security.vault import SecretVault


class _MockBankConnector:
    provider_name = "enable_banking"

    def __init__(self, *, fail_second_account: bool = False, fail_all_auth: bool = False) -> None:
        self._fail_second = fail_second_account
        self._fail_all_auth = fail_all_auth
        self.requested_windows: list[tuple[str, date, date]] = []

    async def auth_status(self) -> list[AuthStatus]:
        if self._fail_all_auth:
            return [
                AuthStatus(
                    provider=self.provider_name,
                    account_label="DKB",
                    state=AuthState.AUTH_REQUIRED,
                    message="Expired",
                )
            ]
        return [
            AuthStatus(
                provider=self.provider_name,
                account_label="DKB",
                state=AuthState.EXPIRING_SOON,
                days_remaining=5,
                message="Expires in 5 days",
            )
        ]

    async def fetch_accounts(self) -> list[CanonicalAccount]:
        return [
            CanonicalAccount(
                provider=self.provider_name,
                institution_name="DKB",
                institution_country="DE",
                external_id="DE89370400440532013000",
                alias="DKB Giro",
                account_type=AccountType.CHECKING,
                currency="EUR",
            ),
            CanonicalAccount(
                provider=self.provider_name,
                institution_name="comdirect",
                institution_country="DE",
                external_id="DE12200411330123456789",
                alias="comdirect Giro",
                account_type=AccountType.CHECKING,
                currency="EUR",
            ),
        ]

    async def fetch_balances(self) -> list[BalanceSnapshot]:
        return [
            BalanceSnapshot(
                captured_at=datetime(2026, 12, 24, 12, 0, tzinfo=UTC),
                account_external_id="DE89370400440532013000",
                balance=Decimal("3200.50"),
                currency="EUR",
                source=self.provider_name,
            )
        ]

    async def fetch_transactions(
        self, *, account_external_id: str, date_from: date, date_to: date
    ) -> list[CanonicalTransaction]:
        self.requested_windows.append((account_external_id, date_from, date_to))
        if self._fail_all_auth:
            raise EnableBankingAuthRequiredError("Consent expired (401)")
        if self._fail_second and account_external_id == "DE12200411330123456789":
            raise EnableBankingAuthRequiredError("comdirect consent expired (401)")
        if account_external_id == "DE89370400440532013000":
            return [
                CanonicalTransaction(
                    provider=self.provider_name,
                    account_external_id=account_external_id,
                    booked_at=datetime(2026, 12, 22, tzinfo=UTC),
                    value_date=date(2026, 12, 22),
                    amount=Decimal("-49.90"),
                    currency="EUR",
                    counterparty_name="AMZN Mktp DE",
                    description="AMZN Mktp DE*555",
                    merchant_raw="AMZN Mktp DE",
                    dedup_key="mock:dkb:amzn1",
                    raw_external_id="amzn1",
                    raw_payload={"id": "amzn1"},
                )
            ]
        return []


@pytest.mark.asyncio
async def test_sync_orchestrator_end_to_end_gmail_match_and_isolation(
    live_pg_settings: Settings, clean_pools: DualRolePools, tmp_path: Path
) -> None:
    """Tests SyncOrchestrator.sync_all: partial auth failure, Gmail KV auto-match & HA alerts."""
    settings = live_pg_settings.model_copy(
        update={"data_dir": tmp_path, "supervisor_token": "sup-tok"}
    )
    ingestor = IngestorRepository(clean_pools)
    vault = SecretVault(tmp_path / "vault")
    kv = EvidenceKVStore(tmp_path / "evidence_kv.sqlite")

    gmail = GmailReadOnlyConnector(vault)
    gmail.configure_oauth_client(
        client_id="cid", client_secret="csec", redirect_url="https://localhost/gmail"
    )
    vault.set_json(
        GMAIL_ACCOUNTS_NAMESPACE,
        {
            "personal": {
                "access_token": "valid-tok",
                "refresh_token": "ref-tok",
                "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                "scope": GMAIL_READONLY_SCOPE,
            }
        },
    )
    ev_svc = EvidenceService(gmail, kv)
    bank = _MockBankConnector(fail_second_account=True)
    ha = HASupervisorClient(settings)

    orch = SyncOrchestrator(
        settings=settings,
        ingestor_repo=ingestor,
        connectors=[bank],
        gmail_connector=gmail,
        evidence_service=ev_svc,
        ha_client=ha,
    )

    body_b64 = base64.urlsafe_b64encode(b"Amazon Order #555: Coffee Grinder 49,90 EUR").decode()
    with respx.mock(assert_all_called=False) as mock_api:
        mock_api.get("https://gmail.googleapis.com/gmail/v1/users/me/messages").mock(
            return_value=httpx.Response(200, json={"messages": [{"id": "m-555"}]})
        )
        mock_api.get("https://gmail.googleapis.com/gmail/v1/users/me/messages/m-555").mock(
            return_value=httpx.Response(
                200,
                json={
                    "id": "m-555",
                    "payload": {
                        "mimeType": "text/plain",
                        "headers": [{"name": "Subject", "value": "Amazon.de #555"}],
                        "body": {"data": body_b64},
                    },
                },
            )
        )
        last_sync_route = mock_api.post(
            "http://supervisor/core/api/states/sensor.ha_finance_last_sync"
        ).mock(return_value=httpx.Response(200))
        mock_api.post(
            "http://supervisor/core/api/states/sensor.ha_finance_unclassified_count"
        ).mock(return_value=httpx.Response(200))
        mock_api.post("http://supervisor/core/api/states/sensor.ha_finance_auth_status").mock(
            return_value=httpx.Response(200)
        )
        notify_route = mock_api.post(
            "http://supervisor/core/api/services/persistent_notification/create"
        ).mock(return_value=httpx.Response(200))

        # 1. Partial failure (comdirect expired) still syncs DKB & auto-matches Gmail receipt!
        res = await orch.sync_all(lookback_days=None)
        assert res["enable_banking"]["status"] == "ok"
        assert res["enable_banking"]["inserted"] == 1
        assert res["enable_banking"]["matched_evidence"] == 1
        assert kv.count() == 1
        assert last_sync_route.called
        assert notify_route.called

        # 2. Second sync computes dynamic lookback from last successful sync_runs (14d)
        res2 = await orch.sync_all(lookback_days=None)
        assert res2["enable_banking"]["inserted"] == 0  # idempotent dedup
        _, d_from, d_to = bank.requested_windows[-1]
        assert (d_to - d_from).days == 14

        # 3. Total auth failure marks sync_runs as 'auth_required'
        orch_expired = SyncOrchestrator(
            settings=settings,
            ingestor_repo=ingestor,
            connectors=[_MockBankConnector(fail_all_auth=True)],
            gmail_connector=gmail,
            evidence_service=ev_svc,
            ha_client=ha,
        )
        res3 = await orch_expired.sync_provider("enable_banking", lookback_days=7)
        assert res3["status"] == "auth_required"

        # 4. Startup health & background stop_event exit cleanly
        stop = asyncio.Event()
        stop.set()
        await orch.run_forever(stop)

        # Unknown provider raises LookupError
        with pytest.raises(LookupError):
            await orch.sync_provider("nonexistent")


def test_load_settings_reads_options_json_and_env_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    opts = {"db_host": "from-options", "sync_interval_hours": 24, "log_level": "debug"}
    (tmp_path / "options.json").write_text(json.dumps(opts), encoding="utf-8")

    monkeypatch.setenv("HA_FINANCE_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("HA_FINANCE_DB_HOST", "from-env")
    monkeypatch.setenv("SUPERVISOR_TOKEN", "sup-123")

    loaded = load_settings()
    assert loaded.data_dir == tmp_path
    assert loaded.db_host == "from-env"
    assert loaded.sync_interval_hours == 24
    assert loaded.log_level == "debug"
    assert loaded.supervisor_token == "sup-123"


@pytest.mark.asyncio
async def test_migration_checksum_drift_is_detected(
    live_pg_settings: Settings, clean_pools: DualRolePools
) -> None:
    async with clean_pools.ingestor_conn() as conn, conn.transaction():
        row = await (
            await conn.execute(
                "SELECT sha256 FROM finance.schema_migrations WHERE version = '0001_initial_schema'"
            )
        ).fetchone()
        assert row is not None
        orig_sha = str(row["sha256"])
        await conn.execute(
            "UPDATE finance.schema_migrations SET sha256 = 'deadbeef' "
            "WHERE version = '0001_initial_schema'"
        )
    try:
        with pytest.raises(RuntimeError, match="checksum drift"):
            run_migrations(live_pg_settings, max_wait_sec=1.0)
    finally:
        async with clean_pools.ingestor_conn() as conn, conn.transaction():
            await conn.execute(
                "UPDATE finance.schema_migrations SET sha256 = %s "
                "WHERE version = '0001_initial_schema'",
                (orig_sha,),
            )


def test_migration_auto_creates_missing_database_from_roles_only(tmp_path: Path) -> None:
    """Verify user only needs to create the two roles; ha-finance auto-creates the finance DB."""
    import pgserver

    pgdata = tmp_path / "pg_autocreate"
    server = pgserver.get_server(pgdata, cleanup_mode="delete")
    try:
        pm = server.get_postmaster_info()
        assert pm is not None
        host = str(pm.socket_dir) if pm.socket_dir else (pm.hostname or "127.0.0.1")
        port = int(pm.port or 5432)

        # Only run the 2-line role creation (NO CREATE DATABASE, NO CREATE SCHEMA!)
        with psycopg.connect(server.get_uri(database="postgres"), autocommit=True) as conn:
            conn.execute("CREATE ROLE ha_finance_ingestor LOGIN CREATEDB PASSWORD 'auto_ing_pw';")
            conn.execute("CREATE ROLE ha_finance_agent_api LOGIN PASSWORD 'auto_agt_pw';")

        settings = Settings(
            data_dir=tmp_path / "data",
            db_host=host,
            db_port=port,
            db_name="finance",
            db_ingestor_user="ha_finance_ingestor",
            db_ingestor_password="auto_ing_pw",
            db_agent_user="ha_finance_agent_api",
            db_agent_password="auto_agt_pw",
        )
        applied = run_migrations(settings)
        assert applied == ["0001_initial_schema"]

        # Verify BOTH roles can now connect to auto-created 'finance' DB with proper isolation
        with psycopg.connect(settings.agent_dsn) as agent_conn:
            row = agent_conn.execute("SELECT COUNT(*) FROM finance.accounts").fetchone()
            assert row == (0,)
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                agent_conn.execute("DELETE FROM finance.transactions")
    finally:
        server.cleanup()


def test_migration_connect_retry_raises_on_unreachable_port() -> None:
    bad = Settings(
        db_host="127.0.0.1",
        db_port=1,
        db_ingestor_user="nobody",
        db_ingestor_password="bad",
    )
    with pytest.raises(psycopg.OperationalError):
        run_migrations(bad, max_wait_sec=0.1)


def test_kv_store_get_and_runner_managed_server(tmp_path: Path) -> None:
    import uvicorn

    from app.runner import _ManagedUvicornServer

    kv = EvidenceKVStore(tmp_path / "kv.sqlite")
    assert kv.get("missing") is None
    kv.put("k1", {"source_type": "gmail_receipt", "account_alias": "p", "subject": "Hi"})
    got = kv.get("k1")
    assert got is not None and got["subject"] == "Hi"
    assert kv.get_many([]) == []

    # Verify _ManagedUvicornServer.capture_signals is a clean no-op context manager
    srv = _ManagedUvicornServer(uvicorn.Config(app=lambda *a: None))
    with srv.capture_signals():
        pass
