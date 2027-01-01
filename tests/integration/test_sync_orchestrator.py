"""End-to-end integration tests for SyncOrchestrator, load_settings, and migration safety."""

from __future__ import annotations

import asyncio
import base64
import json
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import httpx
import psycopg
import pytest
import respx

from app.config import Settings, load_settings
from app.connectors.base import ConnectorAuthRequiredError
from app.connectors.fints import FinTSAuthRequiredError, FinTSConnector
from app.connectors.gmail.connector import (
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
    provider_name = "mock_bank"

    def __init__(
        self,
        *,
        fail_second_account: bool = False,
        fail_all_auth: bool = False,
        not_configured: bool = False,
        zero_accounts_auth_required: bool = False,
    ) -> None:
        self._fail_second = fail_second_account
        self._fail_all_auth = fail_all_auth
        self._not_configured = not_configured
        self._zero_accounts_auth_required = zero_accounts_auth_required
        self.requested_windows: list[tuple[str, date, date]] = []

    async def auth_status(self) -> list[AuthStatus]:
        if self._not_configured:
            return [
                AuthStatus(
                    provider=self.provider_name,
                    account_label="app",
                    state=AuthState.NOT_CONFIGURED,
                    message="Not configured",
                )
            ]
        if self._fail_all_auth or self._zero_accounts_auth_required:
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
        if self._not_configured or self._zero_accounts_auth_required:
            return []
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
            raise ConnectorAuthRequiredError("Consent expired (401)")
        if self._fail_second and account_external_id == "DE12200411330123456789":
            raise ConnectorAuthRequiredError("comdirect consent expired (401)")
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
async def test_sync_orchestrator_end_to_end_gmail_match_fints_and_zero_account_guards(
    live_pg_settings: Settings,
    clean_pools: DualRolePools,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tests SyncOrchestrator: NOT_CONFIGURED skip, 0-account auth_required, FinTS, & shutdown."""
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
    fints = FinTSConnector(vault)  # unconfigured initially -> must be skipped!
    bank = _MockBankConnector(fail_second_account=True)
    ha = HASupervisorClient(settings)

    orch = SyncOrchestrator(
        settings=settings,
        ingestor_repo=ingestor,
        connectors=[fints, bank],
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

        # 1. Unconfigured FinTS is skipped (no bogus sync_runs row!), mock_bank syncs cleanly
        res = await orch.sync_all(lookback_days=None)
        assert res["fints"]["status"] == "not_configured" and res["fints"]["skipped"] is True
        assert res["mock_bank"]["status"] == "ok"
        assert res["mock_bank"]["inserted"] == 1
        assert res["mock_bank"]["matched_evidence"] == 1
        assert kv.count() == 1
        assert last_sync_route.called
        assert notify_route.called

        dash = await ingestor.get_dashboard_summary()
        assert all(r["provider"] != "fints" for r in dash["sync_runs"])

        # 2. Initial sync requested max backfill (3650d); second sync computes dynamic 14d
        res2 = await orch.sync_all(lookback_days=None)
        assert res2["mock_bank"]["inserted"] == 0
        dkb_windows = [w for w in bank.requested_windows if w[0] == "DE89370400440532013000"]
        assert (dkb_windows[0][2] - dkb_windows[0][1]).days == 3650
        assert (dkb_windows[-1][2] - dkb_windows[-1][1]).days == 14

        # 3. PROD-6: 0 active accounts / AUTH_REQUIRED must NOT log 'ok' or advance last_sync
        last_sync_route.reset()
        orch_zero = SyncOrchestrator(
            settings=settings,
            ingestor_repo=ingestor,
            connectors=[
                _MockBankConnector(not_configured=True),
                FinTSConnector(vault),  # also not configured
            ],
            gmail_connector=gmail,
            evidence_service=ev_svc,
            ha_client=ha,
        )
        res_skip = await orch_zero.sync_all()
        assert res_skip["mock_bank"]["status"] == "not_configured"
        assert not last_sync_route.called

        orch_expired_zero = SyncOrchestrator(
            settings=settings,
            ingestor_repo=ingestor,
            connectors=[_MockBankConnector(zero_accounts_auth_required=True)],
            gmail_connector=gmail,
            evidence_service=ev_svc,
            ha_client=ha,
        )
        res_exp0 = await orch_expired_zero.sync_all()
        assert res_exp0["mock_bank"]["status"] == "auth_required"
        assert not last_sync_route.called

        # 4. FinTSConnector + FinTSAuthRequiredError handled via base ConnectorAuthRequiredError
        fints.configure_connection(
            preset="dkb", conn_id="dkb", user_id="u", pin="p", product_id="PID"
        )
        fints._update_connection_state(
            "dkb",
            needs_sca=False,
            last_sca_at=datetime.now(UTC).isoformat(),
            accounts=[{"stable_id": "DE99120300000000000001", "iban": "DE99120300000000000001"}],
        )

        async def _fake_fints_balances() -> list[BalanceSnapshot]:
            return []

        async def _fake_fints_txs(**kwargs: Any) -> list[CanonicalTransaction]:
            raise FinTSAuthRequiredError("SCA required")

        monkeypatch.setattr(fints, "fetch_balances", _fake_fints_balances)
        monkeypatch.setattr(fints, "fetch_transactions", _fake_fints_txs)
        res_fints = await orch.sync_provider("fints", lookback_days=7)
        assert res_fints["status"] == "auth_required"

        # 5. PROD-17: shutdown() cleanly cancels a running background sync task
        orch._bg_task = asyncio.create_task(asyncio.sleep(60))
        await orch.shutdown(timeout=2.0)
        assert orch._bg_task.done()

        # 6. Startup health & stop_event exit cleanly
        stop = asyncio.Event()
        stop.set()
        await orch.run_forever(stop)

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


def test_migration_autocreate_delayed_agent_role_and_custom_role_names(tmp_path: Path) -> None:
    """Regression tests (PROD-10, SEC-7): auto-DB, delayed agent role, & custom role names."""
    import pgserver

    pgdata = tmp_path / "pg_autocreate"
    server = pgserver.get_server(pgdata, cleanup_mode="delete")
    try:
        pm = server.get_postmaster_info()
        assert pm is not None
        host = str(pm.socket_dir) if pm.socket_dir else (pm.hostname or "127.0.0.1")
        port = int(pm.port or 5432)

        # Create ONLY a custom ingestor role first (agent role NOT yet created!)
        with psycopg.connect(server.get_uri(database="postgres"), autocommit=True) as conn:
            conn.execute("CREATE ROLE custom_ing LOGIN CREATEDB PASSWORD 'auto_ing_pw';")

        settings = Settings(
            data_dir=tmp_path / "data",
            db_host=host,
            db_port=port,
            db_name="finance_custom",
            db_ingestor_user="custom_ing",
            db_ingestor_password="auto_ing_pw",
            db_agent_user="custom_agt",
            db_agent_password="auto_agt_pw",
        )
        applied = run_migrations(settings)
        assert applied == [
            "0001_initial_schema",
            "0002_brokerage_schema",
            "0003_trips_schema",
            "0004_static_rules_schema",
            "0005_account_sources",
        ]

        # Now create the custom agent role AFTER initial migrations ran and re-run run_migrations()
        with psycopg.connect(server.get_uri(database="postgres"), autocommit=True) as conn:
            conn.execute("CREATE ROLE custom_agt LOGIN PASSWORD 'auto_agt_pw';")

        applied_second = run_migrations(settings)
        assert applied_second == []  # no new SQL files, but grants reconciled idempotently!

        # Verify custom_ing can insert tracked accounts (0002_hardening dynamic owner trigger!)
        with psycopg.connect(settings.ingestor_dsn, autocommit=True) as ing_conn:
            ing_conn.execute(
                """
                INSERT INTO finance.accounts (
                    provider, institution_name, external_id, alias,
                    account_type, currency, is_tracked
                )
                VALUES ('fints', 'DKB', 'DE89', 'DKB', 'checking', 'EUR', true)
                """
            )

        # Verify custom_agt has least-privilege grants & is blocked from tracked/brokerage mutations
        with psycopg.connect(settings.agent_dsn) as agent_conn:
            row = agent_conn.execute("SELECT COUNT(*) FROM finance.accounts").fetchone()
            assert row == (1,)
            assert agent_conn.execute(
                "SELECT COUNT(*) FROM finance.v_latest_positions"
            ).fetchone() == (0,)
            assert agent_conn.execute(
                "SELECT COUNT(*) FROM finance.v_tax_summary_annual"
            ).fetchone() == (0,)
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                agent_conn.execute("DELETE FROM finance.transactions")
            agent_conn.rollback()
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                agent_conn.execute("DELETE FROM finance.brokerage_events")
            agent_conn.rollback()
            with pytest.raises(psycopg.errors.RaiseException, match="untracked_own"):
                agent_conn.execute(
                    """
                    INSERT INTO finance.accounts (
                        provider, institution_name, external_id, alias,
                        account_type, currency, is_tracked
                    )
                    VALUES ('fints', 'Evil', 'DE00', 'Evil', 'checking', 'EUR', true)
                    """
                )
    finally:
        server.cleanup()


def test_migration_connect_retry_raises_on_unreachable_port() -> None:
    bad = Settings(
        db_host="127.0.0.1",
        db_port=1,
        db_ingestor_user="nobody",
        db_ingestor_password="bad",
        db_agent_password="bad",
    )
    with pytest.raises(psycopg.OperationalError):
        run_migrations(bad, max_wait_sec=0.1)


@pytest.mark.asyncio
async def test_sync_provider_single_account_targeting(
    clean_pools: DualRolePools, live_pg_settings: Settings, tmp_path: Path
) -> None:
    """Targeting a single account_id syncs only that account's transactions."""
    repo = IngestorRepository(clean_pools)
    vault = SecretVault(tmp_path / "vault_single_acct")
    gmail = GmailReadOnlyConnector(vault.scoped(*GmailReadOnlyConnector.VAULT_NAMESPACES))
    kv = EvidenceKVStore(tmp_path / "ev_single.sqlite")
    connector = _MockBankConnector()
    orchestrator = SyncOrchestrator(
        settings=live_pg_settings,
        ingestor_repo=repo,
        connectors=[connector],
        gmail_connector=gmail,
        evidence_service=EvidenceService(gmail, kv),
        ha_client=HASupervisorClient(live_pg_settings),
    )

    # First upsert accounts so we have the UUID of the second account (comdirect)
    accounts = await connector.fetch_accounts()
    ids = {a.external_id: await repo.upsert_account(a) for a in accounts}
    comdirect_id = ids["DE12200411330123456789"]

    res = await orchestrator.sync_provider("mock_bank", lookback_days=30, account_id=comdirect_id)
    assert res["status"] == "ok"
    assert res["accounts"] == 1
    assert [w[0] for w in connector.requested_windows] == ["DE12200411330123456789"]
