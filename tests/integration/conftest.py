"""Shared embedded pgserver fixtures for live PostgreSQL integration tests (zero Docker/sudo)."""

from __future__ import annotations

from collections.abc import AsyncIterator, Generator
from pathlib import Path

import pgserver
import psycopg
import pytest
import pytest_asyncio

from app.config import Settings
from app.db.migrate import run_migrations
from app.db.pool import DualRolePools

SETUP_SQL_PATH = Path(__file__).resolve().parents[2] / "docs" / "timescaledb-setup.sql"


@pytest.fixture(scope="session")
def live_pg_settings(tmp_path_factory: pytest.TempPathFactory) -> Generator[Settings, None, None]:
    pgdata = tmp_path_factory.mktemp("pgserver_data")
    data_dir = tmp_path_factory.mktemp("ha_finance_data")

    server = pgserver.get_server(pgdata, cleanup_mode="delete")
    try:
        pm = server.get_postmaster_info()
        assert pm is not None
        host = str(pm.socket_dir) if pm.socket_dir else (pm.hostname or "127.0.0.1")
        port = int(pm.port or 5432)

        with psycopg.connect(server.get_uri(database="postgres"), autocommit=True) as conn:
            conn.execute("CREATE DATABASE finance;")

        setup_sql = SETUP_SQL_PATH.read_text(encoding="utf-8")
        with psycopg.connect(server.get_uri(database="finance"), autocommit=True) as conn:
            conn.execute(setup_sql)  # type: ignore[arg-type]

        settings = Settings(
            data_dir=data_dir,
            db_host=host,
            db_port=port,
            db_name="finance",
            db_ingestor_user="ha_finance_ingestor",
            db_ingestor_password="change_me_ingestor",
            db_agent_user="ha_finance_agent_api",
            db_agent_password="change_me_agent",
            dev_mode=True,
        )
        run_migrations(settings)
        yield settings
    finally:
        server.cleanup()


@pytest_asyncio.fixture
async def clean_pools(
    live_pg_settings: Settings,
) -> AsyncIterator[DualRolePools]:
    """Yield open DualRolePools against a cleanly truncated finance schema per test."""
    pools = DualRolePools(live_pg_settings)
    await pools.open()
    async with pools.ingestor_conn() as conn, conn.transaction():
        await conn.execute(
            """
            TRUNCATE TABLE
                finance.evidence_links,
                finance.classification_audit,
                finance.transaction_allocations,
                finance.classification_rules,
                finance.trips,
                finance.categories,
                finance.balance_snapshots,
                finance.fx_rates,
                finance.transactions,
                finance.raw_payloads,
                finance.sync_runs,
                finance.accounts
            CASCADE
            """
        )
    try:
        yield pools
    finally:
        await pools.close()
