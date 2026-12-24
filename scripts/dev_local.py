#!/usr/bin/env python3
"""Run ha-finance locally WITHOUT Home Assistant or Docker using embedded pgserver.

All state (Postgres data, encrypted /data/vault, evidence_kv.sqlite) is stored under
./data/local_dev/ which is strictly excluded by .gitignore.

Usage:
    .venv/bin/python scripts/dev_local.py             # empty DB (real Enable Banking / Gmail)
    .venv/bin/python scripts/dev_local.py --seed-demo # seed synthetic DKB/comdirect/Amazon data
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from datetime import UTC, date, datetime
from decimal import Decimal
from pathlib import Path

import pgserver
import psycopg
from psycopg import sql

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "ha-finance"))

from app.config import Settings  # noqa: E402
from app.db.migrate import run_migrations  # noqa: E402
from app.db.pool import DualRolePools  # noqa: E402
from app.db.repositories import IngestorRepository  # noqa: E402
from app.domain.models import (  # noqa: E402
    AccountType,
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalTransaction,
)
from app.evidence.kv_store import EvidenceKVStore  # noqa: E402
from app.runner import run_services  # noqa: E402

DEV_INGESTOR_PW = "local_dev_ingestor_pw"  # noqa: S105
DEV_AGENT_PW = "local_dev_agent_pw"  # noqa: S105


def _bootstrap_roles(server: pgserver.PostgresServer) -> None:
    with psycopg.connect(server.get_uri(database="postgres"), autocommit=True) as conn:
        for role, attrs, pw in (
            ("ha_finance_ingestor", "LOGIN CREATEDB", DEV_INGESTOR_PW),
            ("ha_finance_agent_api", "LOGIN", DEV_AGENT_PW),
        ):
            exists = conn.execute(
                "SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)
            ).fetchone()
            if not exists:
                conn.execute(
                    sql.SQL("CREATE ROLE {} " + attrs + " PASSWORD {}").format(
                        sql.Identifier(role),
                        sql.Literal(pw),
                    )
                )


async def _seed_demo_data(settings: Settings) -> None:
    pools = DualRolePools(settings)
    await pools.open()
    try:
        repo = IngestorRepository(pools)
        dkb_id = await repo.upsert_account(
            CanonicalAccount(
                provider="enable_banking",
                institution_name="DKB",
                institution_country="DE",
                external_id="DE89370400440532013000",
                alias="DKB Girokonto (Demo)",
                account_type=AccountType.CHECKING,
                currency="EUR",
            )
        )
        com_id = await repo.upsert_account(
            CanonicalAccount(
                provider="enable_banking",
                institution_name="comdirect",
                institution_country="DE",
                external_id="DE12200411330123456789",
                alias="comdirect Giro (Demo)",
                account_type=AccountType.CHECKING,
                currency="EUR",
            )
        )
        await repo.insert_balance_snapshot(
            dkb_id,
            BalanceSnapshot(
                captured_at=datetime(2026, 12, 24, 9, 0, tzinfo=UTC),
                account_external_id="DE89370400440532013000",
                balance=Decimal("4250.00"),
                currency="EUR",
                source="demo",
            ),
        )
        await repo.insert_balance_snapshot(
            com_id,
            BalanceSnapshot(
                captured_at=datetime(2026, 12, 24, 9, 0, tzinfo=UTC),
                account_external_id="DE12200411330123456789",
                balance=Decimal("2100.00"),
                currency="EUR",
                source="demo",
            ),
        )
        dkb_txs = await repo.insert_transactions(
            dkb_id,
            [
                CanonicalTransaction(
                    provider="enable_banking",
                    account_external_id="DE89370400440532013000",
                    booked_at=datetime(2026, 12, 20, tzinfo=UTC),
                    value_date=date(2026, 12, 20),
                    amount=Decimal("-85.00"),
                    currency="EUR",
                    counterparty_name="AMZN Mktp DE",
                    description="AMZN Mktp DE*DEMO99",
                    merchant_raw="AMZN Mktp DE",
                    dedup_key="demo:dkb:amzn",
                    raw_external_id="demo-amzn",
                    raw_payload={"demo": True},
                ),
                CanonicalTransaction(
                    provider="enable_banking",
                    account_external_id="DE89370400440532013000",
                    booked_at=datetime(2026, 12, 21, tzinfo=UTC),
                    amount=Decimal("-1000.00"),
                    currency="EUR",
                    counterparty_name="Own comdirect",
                    description="Internal transfer to comdirect",
                    merchant_raw="Own comdirect",
                    dedup_key="demo:dkb:xfer_out",
                    raw_external_id="demo-xfer-out",
                    raw_payload={"demo": True},
                ),
                CanonicalTransaction(
                    provider="enable_banking",
                    account_external_id="DE89370400440532013000",
                    booked_at=datetime(2026, 12, 22, tzinfo=UTC),
                    amount=Decimal("-5000.00"),
                    currency="EUR",
                    counterparty_name="Trade Republic Bank GmbH",
                    description="Brokerage funding (untracked pre-sync)",
                    merchant_raw="Trade Republic",
                    dedup_key="demo:dkb:tr_invest",
                    raw_external_id="demo-tr",
                    raw_payload={"demo": True},
                ),
            ],
        )
        await repo.insert_transactions(
            com_id,
            [
                CanonicalTransaction(
                    provider="enable_banking",
                    account_external_id="DE12200411330123456789",
                    booked_at=datetime(2026, 12, 21, tzinfo=UTC),
                    amount=Decimal("1000.00"),
                    currency="EUR",
                    counterparty_name="Own DKB",
                    description="Transfer from DKB",
                    merchant_raw="Own DKB",
                    dedup_key="demo:com:xfer_in",
                    raw_external_id="demo-xfer-in",
                    raw_payload={"demo": True},
                )
            ],
        )
        if dkb_txs:
            kv = EvidenceKVStore(settings.evidence_kv_path)
            kv.put(
                "gmail:demo:amzn99",
                {
                    "evidence_key": "gmail:demo:amzn99",
                    "source_type": "gmail_receipt",
                    "account_alias": "demo",
                    "subject": "Your Amazon.de order #DEMO99",
                    "text_body": (
                        "Order #DEMO99\n"
                        "- Laundry Detergent Pack: 50,00 EUR\n"
                        "- USB-C Dock: 35,00 EUR\n"
                        "Total: 85,00 EUR"
                    ),
                },
            )
            await repo.link_evidence(
                transaction_id=dkb_txs[0]["id"],
                evidence_key="gmail:demo:amzn99",
                source_account="demo",
            )
    finally:
        await pools.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run ha-finance locally with embedded pgserver")
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=REPO_ROOT / "data" / "local_dev",
        help="Persistent gitignored directory for pgdata, vault, and evidence KV",
    )
    parser.add_argument(
        "--seed-demo",
        action="store_true",
        help="Seed synthetic DKB/comdirect/Amazon demo transactions & receipt KV",
    )
    parser.add_argument("--ingress-port", type=int, default=8099)
    parser.add_argument("--agent-port", type=int, default=8080)
    args = parser.parse_args()

    pgdata = args.state_dir / "pgdata"
    app_data = args.state_dir / "app_data"
    pgdata.mkdir(parents=True, exist_ok=True)
    app_data.mkdir(parents=True, exist_ok=True)

    print(f"[dev_local] Starting embedded PostgreSQL in {pgdata} ...")
    server = pgserver.get_server(pgdata, cleanup_mode="stop")
    try:
        pm = server.get_postmaster_info()
        assert pm is not None
        host = str(pm.socket_dir) if pm.socket_dir else (pm.hostname or "127.0.0.1")
        port = int(pm.port or 5432)

        _bootstrap_roles(server)

        os.environ.update(
            {
                "HA_FINANCE_DATA_DIR": str(app_data),
                "HA_FINANCE_DB_HOST": host,
                "HA_FINANCE_DB_PORT": str(port),
                "HA_FINANCE_DB_NAME": "finance",
                "HA_FINANCE_DB_INGESTOR_USER": "ha_finance_ingestor",
                "HA_FINANCE_DB_INGESTOR_PASSWORD": DEV_INGESTOR_PW,
                "HA_FINANCE_DB_AGENT_USER": "ha_finance_agent_api",
                "HA_FINANCE_DB_AGENT_PASSWORD": DEV_AGENT_PW,
                "HA_FINANCE_INGRESS_HOST": "127.0.0.1",
                "HA_FINANCE_INGRESS_PORT": str(args.ingress_port),
                "HA_FINANCE_AGENT_HOST": "127.0.0.1",
                "HA_FINANCE_AGENT_PORT": str(args.agent_port),
                "HA_FINANCE_DEV_MODE": "true",
            }
        )

        settings = Settings(
            data_dir=app_data,
            db_host=host,
            db_port=port,
            db_name="finance",
            db_ingestor_user="ha_finance_ingestor",
            db_ingestor_password=DEV_INGESTOR_PW,
            db_agent_user="ha_finance_agent_api",
            db_agent_password=DEV_AGENT_PW,
            ingress_host="127.0.0.1",
            ingress_port=args.ingress_port,
            agent_host="127.0.0.1",
            agent_port=args.agent_port,
            dev_mode=True,
        )

        applied = run_migrations(settings)
        print(f"[dev_local] Migrations ready (applied: {applied or 'up-to-date'})")

        if args.seed_demo:
            asyncio.run(_seed_demo_data(settings))
            print("[dev_local] Seeded synthetic demo accounts, transactions & Amazon receipt KV")

        print(f"[dev_local] Admin / Re-Auth UI : http://127.0.0.1:{args.ingress_port}/")
        print(f"[dev_local] Agent REST API     : http://127.0.0.1:{args.agent_port}/api/v1/docs")
        print(f"[dev_local] Agent MCP Endpoint : http://127.0.0.1:{args.agent_port}/mcp")
        print("[dev_local] Press Ctrl+C to stop cleanly.")

        asyncio.run(run_services())
    finally:
        server.cleanup()


if __name__ == "__main__":
    main()
