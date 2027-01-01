"""Live-PostgreSQL integration & regression tests for full-state backup/restore & vault export."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import sqlite3
import subprocess
import sys
import tarfile
import zipfile
from datetime import UTC, date, datetime
from decimal import Decimal
from pathlib import Path
from uuid import UUID

import httpx
import pgserver
import psycopg
import pytest
from psycopg import sql

from app.api.agent_rest import create_agent_app
from app.api.ingress_ui import create_ingress_app
from app.backup.service import BACKUP_TABLES
from app.config import Settings
from app.connectors.gmail import GmailReadOnlyConnector
from app.connectors.gmail.connector import GMAIL_ACCOUNTS_NAMESPACE
from app.db.migrate import run_migrations
from app.db.pool import DualRolePools
from app.db.repositories import AgentRepository, IngestorRepository
from app.domain.models import (
    AccountType,
    AllocationInput,
    BalanceSnapshot,
    BrokerageEventType,
    BrokerageTaxType,
    CanonicalAccount,
    CanonicalBrokerageEvent,
    CanonicalTaxLine,
    CanonicalTransaction,
    CategoryUpsertRequest,
    ClassificationRuleUpsertRequest,
    ClassifyBatchRequest,
    ClassifyItemInput,
    FlowType,
    PositionSnapshot,
    TripUpsertRequest,
)
from app.evidence.kv_store import EvidenceKVStore
from app.evidence.matcher import EvidenceService
from app.ha.supervisor import HASupervisorClient
from app.scheduler.runner import SyncOrchestrator
from app.security.doc_vault import DocumentVault
from app.security.vault import AgentTokenManager, SecretVault

REPO_ROOT = Path(__file__).resolve().parents[2]
DEV_INGESTOR_PW = "local_dev_ingestor_pw"  # noqa: S105
DEV_AGENT_PW = "local_dev_agent_pw"  # noqa: S105


def _to_uuid(value: object) -> UUID:
    return value if isinstance(value, UUID) else UUID(str(value))


async def _snapshot_all_tables(pools: DualRolePools) -> dict[str, list[tuple[str, ...]]]:
    """Read canonical sorted stringified rows for every table in BACKUP_TABLES."""
    out: dict[str, list[tuple[str, ...]]] = {}
    async with pools.ingestor_conn() as conn:
        for table in BACKUP_TABLES:
            cur = await conn.execute(
                """
                SELECT column_name
                FROM information_schema.columns
                WHERE table_schema = 'finance' AND table_name = %s
                ORDER BY ordinal_position
                """,
                (table,),
            )
            cols = [str(r["column_name"]) for r in await cur.fetchall()]
            col_expr = sql.SQL(", ").join(
                sql.SQL("{}::text").format(sql.Identifier(c)) for c in cols
            )
            rows_cur = await conn.execute(
                sql.SQL("SELECT {} FROM {}.{}").format(
                    col_expr,
                    sql.Identifier("finance"),
                    sql.Identifier(table),
                )
            )
            rows = await rows_cur.fetchall()
            # Use raw tuple values in column order, distinguishing NULL vs empty string
            normalized = sorted(
                tuple("<NULL>" if r[c] is None else f"V:{r[c]}" for c in cols) for r in rows
            )
            out[table] = normalized
    return out


def _snapshot_kv(kv_path: Path) -> dict[str, list[tuple[object, ...]]]:
    with sqlite3.connect(kv_path) as conn:
        return {
            tbl: sorted(conn.execute(f"SELECT * FROM {tbl}").fetchall())  # noqa: S608
            for tbl in ("evidence_items", "kv_meta", "gmail_checked_txs")
        }


async def _populate_all_16_tables_and_files(
    pools: DualRolePools,
    app_data: Path,
) -> dict[str, object]:
    """Populate every single one of the 16 finance tables + KV + FX + Vault + SecretVault."""
    ingestor = IngestorRepository(pools)
    agent_repo = AgentRepository(pools)

    sv = SecretVault(app_data / "vault")
    sv.set_json("fints_demo", {"blz": "12030000", "pin": "12345"})
    sv.set_json(
        "gmail_accounts",
        {"demo": {"refresh_token": "demo-refresh-tok", "needs_reauth": False}},
    )
    token_mgr = AgentTokenManager(sv)
    token_mgr.rotate_token()

    dv = DocumentVault(app_data / "doc_vault", sv)
    kv = EvidenceKVStore(app_data / "evidence_kv.sqlite")
    fx_dir = app_data / "fx_cache"
    fx_dir.mkdir(parents=True, exist_ok=True)
    (fx_dir / "USD.json").write_text(json.dumps({"2026-06-01": "1.0850"}), encoding="utf-8")

    bank_pdf = b"%PDF-1.4\nBank Statement 2026-06\n%%EOF"
    gmail_pdf = b"%PDF-1.4\nGmail Receipt PDF\n%%EOF"
    bank_key = dv.put(
        "comdirect", bank_pdf, filename="Kontoauszug_2026_06.pdf", content_type="application/pdf"
    )
    gmail_key = dv.put(
        "gmail", gmail_pdf, filename="receipt_42.pdf", content_type="application/pdf"
    )

    kv.put(
        "gmail:demo:msg42",
        {
            "evidence_key": "gmail:demo:msg42",
            "source_type": "gmail_receipt",
            "account_alias": "demo",
            "subject": "Bestellung #42 — Kaffee & Gebäck",
            "text_body": "Bohnen\t24,90 €\nZeile 2 \\ escaped",
        },
    )
    kv.set_meta("gmail_backfill", {"enabled": False, "cursor": "2026-06-01"})

    # 1. accounts + 2. account_sources (auto-populated by upsert_account)
    acc_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="fints",
            institution_name="DKB",
            institution_country="DE",
            external_id="DE89370400440532013000",
            alias="DKB Giro",
            account_type=AccountType.CHECKING,
            currency="EUR",
        )
    )
    depot_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="trade_republic",
            institution_name="Trade Republic",
            institution_country="DE",
            external_id="TR-DEPOT-1",
            alias="TR Depot",
            account_type=AccountType.BROKERAGE,
            currency="EUR",
        )
    )

    # 3. categories (3-level nested hierarchy to test recursive parent-first COPY ordering)
    root_cat = await agent_repo.upsert_category(CategoryUpsertRequest(slug="living", name="Living"))
    mid_cat = await agent_repo.upsert_category(
        CategoryUpsertRequest(slug="food", name="Food", parent_id=_to_uuid(root_cat["id"]))
    )
    leaf_cat = await agent_repo.upsert_category(
        CategoryUpsertRequest(
            slug="coffee", name="Kaffee & Café", parent_id=_to_uuid(mid_cat["id"])
        )
    )

    # 4. trips
    trip = await agent_repo.upsert_trip(
        TripUpsertRequest(
            slug="summer-trip",
            name="Alpen -> Zürich",
            start_date=date(2026, 6, 1),
            end_date=date(2026, 6, 10),
            tags=["family", "summer"],
        )
    )

    # 5. fx_rates + 6. sync_runs
    async with pools.ingestor_conn() as conn, conn.transaction():
        await conn.execute(
            """
            INSERT INTO finance.fx_rates (rate_date, base_currency, quote_currency, rate, source)
            VALUES ('2026-06-02', 'EUR', 'USD', 1.08500000, 'bundesbank')
            """
        )
        await conn.execute(
            """
            INSERT INTO finance.sync_runs (
                provider, account_id, status, fetched_count, inserted_count, error_summary
            )
            VALUES ('fints', %s, 'ok', 12, 1, NULL)
            """,
            (acc_id,),
        )

    # 7. balance_snapshots + 8. position_snapshots
    await ingestor.insert_balance_snapshot(
        acc_id,
        BalanceSnapshot(
            captured_at=datetime(2026, 6, 2, 12, 0, tzinfo=UTC),
            account_external_id="DE89370400440532013000",
            balance=Decimal("4250.55"),
            currency="EUR",
            source="fints",
        ),
    )
    await ingestor.insert_position_snapshots(
        depot_id,
        [
            PositionSnapshot(
                captured_at=datetime(2026, 6, 3, 18, 0, tzinfo=UTC),
                account_external_id="TR-DEPOT-1",
                security_key="IE00B4L5Y983",
                isin="IE00B4L5Y983",
                name="iShares Core MSCI World",
                quantity=Decimal("2.5000"),
                market_value=Decimal("255.00"),
                cost_basis=Decimal("251.00"),
                currency="EUR",
                source="trade_republic",
            )
        ],
    )

    # 9. classification_rules
    await agent_repo.upsert_rule(
        ClassificationRuleUpsertRequest(
            slug="roastery-rule",
            name="Roastery Rule",
            priority=10,
            counterparty_regex=r"Roastery\s+GmbH",
            category_id=_to_uuid(leaf_cat["id"]),
            flow_type=FlowType.EXPENSE,
            tags=["coffee", "daily"],
        )
    )

    # 10. raw_payloads + 11. transactions (with tabs, newlines, backslashes, umlauts)
    inserted = await ingestor.insert_transactions(
        acc_id,
        [
            CanonicalTransaction(
                provider="fints",
                account_external_id="DE89370400440532013000",
                booked_at=datetime(2026, 6, 2, 10, 0, tzinfo=UTC),
                value_date=date(2026, 6, 2),
                amount=Decimal("-24.90"),
                currency="EUR",
                counterparty_name="Rösterei\\Muster GmbH",
                description="Line 1\tTab\nLine 2 'quoted' & \"double\" \\N €",
                merchant_raw="Rösterei Muster",
                dedup_key="test:tx:coffee42",
                raw_external_id="tx-42",
                raw_payload={"note": "raw\tpayload\nwith\\slash", "nested": [1, None, True]},
            )
        ],
    )
    tx_id = _to_uuid(inserted[0]["id"])
    kv.mark_txs_checked([(str(tx_id), 1)])

    # 12. evidence_links
    await ingestor.link_evidence(
        transaction_id=tx_id,
        evidence_key="gmail:demo:msg42",
        source_account="demo",
    )

    # 13. transaction_allocations + 14. classification_audit
    await agent_repo.classify_transactions(
        ClassifyBatchRequest(
            batch_reason="backup roundtrip test\nsecond line",
            items=[
                ClassifyItemInput(
                    tx_id=tx_id,
                    allocations=[
                        AllocationInput(
                            amount=Decimal("-24.90"),
                            flow_type=FlowType.EXPENSE,
                            category_id=_to_uuid(leaf_cat["id"]),
                            trip_id=_to_uuid(trip["id"]),
                            tags=["espresso", "vacation\\2026"],
                            note="Espresso\tbeans\n(Alpen)",
                        )
                    ],
                )
            ],
        )
    )

    # 15. brokerage_events + 16. brokerage_tax_lines
    await ingestor.insert_brokerage_events(
        depot_id,
        [
            CanonicalBrokerageEvent(
                provider="trade_republic",
                account_external_id="TR-DEPOT-1",
                event_type=BrokerageEventType.BUY,
                trade_date=date(2026, 6, 3),
                settlement_date=date(2026, 6, 5),
                tax_year=2026,
                isin="IE00B4L5Y983",
                security_name="iShares Core MSCI World",
                quantity=Decimal("2.5000"),
                price=Decimal("100.00"),
                price_currency="EUR",
                gross_amount=Decimal("-250.00"),
                net_amount=Decimal("-251.00"),
                fee_amount=Decimal("1.00"),
                currency="EUR",
                dedup_key="tr:buy:1",
                raw_external_id="tr-buy-1",
                tax_lines=[
                    CanonicalTaxLine(
                        tax_type=BrokerageTaxType.WITHHOLDING_TAX,
                        jurisdiction="DE",
                        amount=Decimal("0.00"),
                        currency="EUR",
                    )
                ],
            )
        ],
    )

    return {
        "sv": sv,
        "dv": dv,
        "kv": kv,
        "fx_dir": fx_dir,
        "bank_key": bank_key,
        "gmail_key": gmail_key,
        "bank_pdf": bank_pdf,
        "gmail_pdf": gmail_pdf,
        "tx_id": tx_id,
    }


@pytest.mark.asyncio
async def test_backup_tables_cover_every_finance_data_table(clean_pools: DualRolePools) -> None:
    """Regression guard: fail immediately if a migration adds a table missing from BACKUP_TABLES."""
    async with clean_pools.ingestor_conn() as conn:
        cur = await conn.execute(
            """
            SELECT table_name
            FROM information_schema.tables
            WHERE table_schema = 'finance' AND table_type = 'BASE TABLE'
            """
        )
        actual_tables = {str(r["table_name"]) for r in await cur.fetchall()}
    assert set(BACKUP_TABLES) == actual_tables - {"schema_migrations"}


@pytest.mark.asyncio
async def test_full_state_backup_roundtrip_all_16_tables_exact_equality(
    clean_pools: DualRolePools,
    tmp_path: Path,
) -> None:
    ingestor = IngestorRepository(clean_pools)
    agent_repo = AgentRepository(clean_pools)

    src_data = tmp_path / "src_data"
    seeded = await _populate_all_16_tables_and_files(clean_pools, src_data)
    src_sv: SecretVault = seeded["sv"]  # type: ignore[assignment]
    src_dv: DocumentVault = seeded["dv"]  # type: ignore[assignment]
    src_kv: EvidenceKVStore = seeded["kv"]  # type: ignore[assignment]
    src_fx: Path = seeded["fx_dir"]  # type: ignore[assignment]

    # Verify EVERY SINGLE ONE of the 16 BACKUP_TABLES actually has >= 1 row!
    before_db = await _snapshot_all_tables(clean_pools)
    for tbl in BACKUP_TABLES:
        assert len(before_db[tbl]) >= 1, f"Fixture must populate table {tbl!r}"
    before_kv = _snapshot_kv(src_data / "evidence_kv.sqlite")

    # 1. Export WITHOUT Gmail PDFs or credentials -> compact archive
    compact_archive = tmp_path / "compact.tar.gz"
    compact_res = await ingestor.export_full_state(
        compact_archive,
        kv_store=src_kv,
        doc_vault=src_dv,
        fx_cache_dir=src_fx,
        secret_vault=src_sv,
        include_gmail_pdfs=False,
        include_credentials=False,
    )
    assert compact_res["doc_vault_count"] == 1
    assert compact_res["credential_namespaces"] == []
    with tarfile.open(compact_archive, "r:gz") as tf:
        names = set(tf.getnames())
        assert "credentials.json" not in names
        assert not any(".master.key" in n for n in names)

    # 2. Export FULL archive WITH Gmail PDFs & credentials
    full_archive = tmp_path / "full.tar.gz"
    full_res = await ingestor.export_full_state(
        full_archive,
        kv_store=src_kv,
        doc_vault=src_dv,
        fx_cache_dir=src_fx,
        secret_vault=src_sv,
        include_gmail_pdfs=True,
        include_credentials=True,
    )
    assert full_res["doc_vault_count"] == 2
    assert set(full_res["credential_namespaces"]) == {
        "agent_token",
        "fints_demo",
        "gmail_accounts",
    }
    with tarfile.open(full_archive, "r:gz") as tf:
        names = set(tf.getnames())
        assert "credentials.json" in names
        assert not any(".master.key" in n for n in names)

    # Wipe DB completely and create a fresh target data_dir with a DIFFERENT master key B
    async with clean_pools.ingestor_conn() as conn, conn.transaction():
        await conn.execute(
            "TRUNCATE TABLE finance.accounts, finance.categories, finance.trips, "
            "finance.fx_rates, finance.sync_runs CASCADE"
        )

    dst_data = tmp_path / "dst_data"
    dst_sv = SecretVault(dst_data / "vault")
    assert (dst_data / "vault" / ".master.key").read_bytes() != (
        src_data / "vault" / ".master.key"
    ).read_bytes()
    dst_dv = DocumentVault(dst_data / "doc_vault", dst_sv)
    dst_kv = EvidenceKVStore(dst_data / "evidence_kv.sqlite")
    dst_fx = dst_data / "fx_cache"

    # 3. Restore FULL archive into clean DB + fresh target master key B
    imp_res = await ingestor.import_full_state(
        full_archive,
        kv_store=dst_kv,
        doc_vault=dst_dv,
        fx_cache_dir=dst_fx,
        secret_vault=dst_sv,
        restore_credentials=True,
    )
    assert imp_res["tables_restored"] == len(BACKUP_TABLES)
    assert imp_res["kv_items_restored"] == 1
    assert imp_res["docs_restored"] == 2
    assert imp_res["fx_files_restored"] == 1
    assert set(imp_res["credentials_restored"]) == {
        "agent_token",
        "fints_demo",
        "gmail_accounts",
    }

    # Verify 100% EXACT row-for-row, column-for-column equality across ALL 16 Postgres tables!
    after_db = await _snapshot_all_tables(clean_pools)
    assert after_db == before_db

    # Verify nested 3-level category parent links survived
    cats = {c["slug"]: c for c in await agent_repo.list_categories()}
    assert cats["living"]["parent_id"] is None
    assert str(cats["food"]["parent_id"]) == str(cats["living"]["id"])
    assert str(cats["coffee"]["parent_id"]) == str(cats["food"]["id"])

    # Verify exact SQLite KV match (evidence_items, kv_meta, gmail_checked_txs)
    assert _snapshot_kv(dst_data / "evidence_kv.sqlite") == before_kv

    # Verify target DocumentVault decrypts both PDFs under target master key B
    got_bank = dst_dv.get(str(seeded["bank_key"]))
    got_gmail = dst_dv.get(str(seeded["gmail_key"]))
    assert got_bank is not None and got_bank[0] == seeded["bank_pdf"]
    assert got_gmail is not None and got_gmail[0] == seeded["gmail_pdf"]

    # Verify target SecretVault decrypts restored credentials under target master key B
    for ns in src_sv.list_namespaces():
        assert dst_sv.get_json(ns) == src_sv.get_json(ns)

    # Verify FX cache restored identically
    assert json.loads((dst_fx / "USD.json").read_text(encoding="utf-8")) == {"2026-06-01": "1.0850"}


@pytest.mark.asyncio
async def test_cli_backup_restore_into_isolated_instance_and_ui_parity(
    tmp_path: Path,
) -> None:
    """End-to-end regression test: CLI export from state_a -> CLI import into fresh state_b.

    Uses two completely independent embedded PostgreSQL servers and two independent data dirs
    with different master keys, then asserts exact DB, KV, Vault, SecretVault, and HTML UI parity.
    """
    state_a = tmp_path / "state_a"
    state_b = tmp_path / "state_b"
    archive = tmp_path / "isolated_migration.tar.gz"

    pg_a = state_a / "pgdata"
    app_a = state_a / "app_data"
    pg_a.mkdir(parents=True)
    app_a.mkdir(parents=True)

    srv_a = pgserver.get_server(pg_a, cleanup_mode="delete")
    srv_b: pgserver.PostgresServer | None = None
    try:
        pm_a = srv_a.get_postmaster_info()
        assert pm_a is not None
        host_a = str(pm_a.socket_dir) if pm_a.socket_dir else (pm_a.hostname or "127.0.0.1")
        port_a = int(pm_a.port or 5432)

        with psycopg.connect(srv_a.get_uri(database="postgres"), autocommit=True) as conn:
            for role, attrs, pw in (
                ("ha_finance_ingestor", "LOGIN CREATEDB", DEV_INGESTOR_PW),
                ("ha_finance_agent_api", "LOGIN", DEV_AGENT_PW),
            ):
                conn.execute(
                    sql.SQL("CREATE ROLE {} " + attrs + " PASSWORD {}").format(
                        sql.Identifier(role),
                        sql.Literal(pw),
                    )
                )
            conn.execute("CREATE DATABASE finance OWNER ha_finance_ingestor;")

        settings_a = Settings(
            data_dir=app_a,
            db_host=host_a,
            db_port=port_a,
            db_name="finance",
            db_ingestor_user="ha_finance_ingestor",
            db_ingestor_password=DEV_INGESTOR_PW,
            db_agent_user="ha_finance_agent_api",
            db_agent_password=DEV_AGENT_PW,
            dev_mode=True,
        )
        run_migrations(settings_a)

        pools_a = DualRolePools(settings_a)
        await pools_a.open()
        try:
            await _populate_all_16_tables_and_files(pools_a, app_a)
            db_a = await _snapshot_all_tables(pools_a)
            kv_a = _snapshot_kv(app_a / "evidence_kv.sqlite")

            # 1. Run CLI export against live running state_a
            exp_proc = subprocess.run(  # noqa: S603
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "backup_restore.py"),
                    "export",
                    "--state-dir",
                    str(state_a),
                    "--out",
                    str(archive),
                    "--include-gmail-pdfs",
                    "--include-credentials",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            assert exp_proc.returncode == 0, exp_proc.stderr + exp_proc.stdout
            assert archive.is_file()

            # 2. Run CLI import into brand-new empty state_b (auto-bootstraps pgserver+roles+DB)
            imp_proc = subprocess.run(  # noqa: S603
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "backup_restore.py"),
                    "import",
                    "--state-dir",
                    str(state_b),
                    "--in",
                    str(archive),
                    "--restore-credentials",
                    "--yes",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            assert imp_proc.returncode == 0, imp_proc.stderr + imp_proc.stdout

            # 3. Boot isolated pgserver on state_b and compare EVERYTHING against state_a
            srv_b = pgserver.get_server(state_b / "pgdata", cleanup_mode="delete")
            pm_b = srv_b.get_postmaster_info()
            assert pm_b is not None
            host_b = str(pm_b.socket_dir) if pm_b.socket_dir else (pm_b.hostname or "127.0.0.1")
            port_b = int(pm_b.port or 5432)
            app_b = state_b / "app_data"
            settings_b = Settings(
                data_dir=app_b,
                db_host=host_b,
                db_port=port_b,
                db_name="finance",
                db_ingestor_user="ha_finance_ingestor",
                db_ingestor_password=DEV_INGESTOR_PW,
                db_agent_user="ha_finance_agent_api",
                db_agent_password=DEV_AGENT_PW,
                dev_mode=True,
            )

            pools_b = DualRolePools(settings_b)
            await pools_b.open()
            try:
                # Exact 16-table DB parity across two separate Postgres servers
                assert await _snapshot_all_tables(pools_b) == db_a
                assert _snapshot_kv(app_b / "evidence_kv.sqlite") == kv_a

                # Distinct master keys, identical decrypted secrets & vault PDFs
                assert (app_a / "vault" / ".master.key").read_bytes() != (
                    app_b / "vault" / ".master.key"
                ).read_bytes()
                sv_a, sv_b = SecretVault(app_a / "vault"), SecretVault(app_b / "vault")
                assert sv_a.list_namespaces() == sv_b.list_namespaces()
                for ns in sv_a.list_namespaces():
                    assert sv_a.get_json(ns) == sv_b.get_json(ns)

                dv_a = DocumentVault(app_a / "doc_vault", sv_a)
                dv_b = DocumentVault(app_b / "doc_vault", sv_b)
                assert dv_a.list_docs() == dv_b.list_docs()
                docs_a = {d["doc_key"]: d["sha256"] for d in dv_a.list_docs()}
                for dk, expected_sha in docs_a.items():
                    got = dv_b.get(dk)
                    assert got is not None
                    assert hashlib.sha256(got[0]).hexdigest() == expected_sha

                # Render full Ingress UI on both state_a and state_b -> byte-identical HTML!
                def _build_ingress(
                    st: Settings, pl: DualRolePools, sv: SecretVault, dv: DocumentVault
                ):
                    ing = IngestorRepository(pl)
                    kv = EvidenceKVStore(st.evidence_kv_path)
                    gm = GmailReadOnlyConnector(sv.scoped(*GmailReadOnlyConnector.VAULT_NAMESPACES))
                    ev = EvidenceService(gm, kv)
                    orch = SyncOrchestrator(
                        settings=st,
                        ingestor_repo=ing,
                        connectors=[],
                        gmail_connector=gm,
                        evidence_service=ev,
                        ha_client=HASupervisorClient(st),
                    )
                    return create_ingress_app(
                        settings=st,
                        ingestor_repo=ing,
                        kv_store=kv,
                        doc_vault=dv,
                        orchestrator=orch,
                        token_manager=AgentTokenManager(sv),
                        reauth_plugins=[],
                        secret_vault=sv,
                    )

                ui_a = _build_ingress(settings_a, pools_a, sv_a, dv_a)
                ui_b = _build_ingress(settings_b, pools_b, sv_b, dv_b)
                async with (
                    httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=ui_a), base_url="http://ingress"
                    ) as client_a,
                    httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=ui_b), base_url="http://ingress"
                    ) as client_b,
                ):

                    def _strip_csrf(html: str) -> str:
                        html = re.sub(r"(_csrf=)[0-9a-f]{32}", r"\1<CSRF>", html)
                        return re.sub(
                            r'(name="ha-csrf" content=")[0-9a-f]{32}(")',
                            r"\1<CSRF>\2",
                            html,
                        )

                    for route in (
                        "/",
                        "/transactions",
                        "/spending",
                        "/vacations",
                        "/inspector",
                        "/vault",
                        "/rules",
                        "/backup",
                        "/agent",
                    ):
                        ra = await client_a.get(route)
                        rb = await client_b.get(route)
                        assert ra.status_code == 200, f"state_a {route} failed"
                        assert rb.status_code == 200, f"state_b {route} failed"
                        assert _strip_csrf(ra.text) == _strip_csrf(rb.text), (
                            f"HTML parity diff on {route}"
                        )
            finally:
                await pools_b.close()
        finally:
            await pools_a.close()
    finally:
        if srv_b is not None:
            srv_b.cleanup()
        srv_a.cleanup()


@pytest.mark.asyncio
async def test_ingress_backup_and_vault_export_endpoints_and_agent_boundary(
    clean_pools: DualRolePools,
    live_pg_settings: Settings,
    tmp_path: Path,
) -> None:
    ingestor = IngestorRepository(clean_pools)
    agent_repo = AgentRepository(clean_pools)

    app_data = tmp_path / "ingress_data"
    sv = SecretVault(app_data / "vault")
    dv = DocumentVault(app_data / "doc_vault", sv)
    kv = EvidenceKVStore(app_data / "evidence_kv.sqlite")
    gmail = GmailReadOnlyConnector(sv.scoped(GMAIL_ACCOUNTS_NAMESPACE))
    ev_svc = EvidenceService(gmail, kv)
    token_mgr = AgentTokenManager(sv)
    token = token_mgr.rotate_token()

    pdf_bytes = b"%PDF-1.4\nSchwab Statement\n%%EOF"
    dv.put("schwab", pdf_bytes, filename="schwab_2026.pdf", content_type="application/pdf")

    await ingestor.upsert_account(
        CanonicalAccount(
            provider="schwab",
            institution_name="Charles Schwab",
            institution_country="US",
            external_id="SCHWAB-99",
            alias="Schwab Brokerage",
            account_type=AccountType.BROKERAGE,
            currency="USD",
        )
    )

    test_settings = live_pg_settings.model_copy(update={"data_dir": app_data})
    orch = SyncOrchestrator(
        settings=test_settings,
        ingestor_repo=ingestor,
        connectors=[],
        gmail_connector=gmail,
        evidence_service=ev_svc,
        ha_client=HASupervisorClient(test_settings),
    )
    ingress_app = create_ingress_app(
        settings=test_settings,
        ingestor_repo=ingestor,
        kv_store=kv,
        doc_vault=dv,
        orchestrator=orch,
        token_manager=token_mgr,
        reauth_plugins=[],
        secret_vault=sv,
    )
    agent_app = create_agent_app(
        agent_repo=agent_repo,
        token_manager=token_mgr,
        evidence_service=ev_svc,
    )

    # 1. Agent API (:8080) MUST NOT expose backup or vault zip routes
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=agent_app), base_url="http://agent"
    ) as agent_client:
        headers = {"Authorization": f"Bearer {token}"}
        assert (await agent_client.get("/vault/export.zip", headers=headers)).status_code == 404
        assert (
            await agent_client.post("/backup/export.tar.gz", headers=headers)
        ).status_code == 404
        assert (await agent_client.post("/backup/import", headers=headers)).status_code == 404
        assert (await agent_client.post("/backup/import/start", headers=headers)).status_code == 404
        assert (await agent_client.post("/backup/import/chunk", headers=headers)).status_code == 404
        assert (
            await agent_client.post("/backup/import/commit", headers=headers)
        ).status_code == 404
        assert (await agent_client.get("/backup/import/status", headers=headers)).status_code == 404

    # 2. Ingress UI (:8099) vault ZIP + full-state export + restore
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=ingress_app), base_url="http://ingress"
    ) as client:
        # /vault page renders Extract All (ZIP) link
        vault_page = await client.get("/vault")
        assert vault_page.status_code == 200
        assert "/vault/export.zip" in vault_page.text

        # GET /vault/export.zip returns valid ZIP with decrypted PDF + manifest
        zip_resp = await client.get("/vault/export.zip?provider=schwab")
        assert zip_resp.status_code == 200
        assert zip_resp.headers["content-type"] == "application/zip"
        zip_path = tmp_path / "dl.zip"
        zip_path.write_bytes(zip_resp.content)
        with zipfile.ZipFile(zip_path, "r") as zf:
            assert zf.read("schwab/schwab_2026.pdf") == pdf_bytes
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            assert manifest["document_count"] == 1

        # /backup renders dedicated Backup & Export tab (not hidden in /rules)
        backup_page = await client.get("/backup")
        assert backup_page.status_code == 200, backup_page.text[:1000]
        assert "/backup/export.tar.gz" in backup_page.text
        assert "/backup/import" in backup_page.text
        assert "/vault/export.zip" in backup_page.text

        # Verify injected _csrf allows HA Companion App / WebKit Origin: null form POSTs
        csrf_m = re.search(
            r'action="(/backup/export\.tar\.gz\?_csrf=[0-9a-f]{32})"', backup_page.text
        )
        assert csrf_m is not None
        opaque_resp = await client.post(
            csrf_m.group(1),
            headers={"Origin": "null"},
            data={"include_kv": "1"},
        )
        assert opaque_resp.status_code == 200

        rules_page = await client.get("/rules")
        assert rules_page.status_code == 200
        assert "/backup/export.tar.gz" not in rules_page.text

        # POST /backup/export.tar.gz returns valid .tar.gz archive
        csrf_headers = {"Origin": "http://ingress"}
        exp_resp = await client.post(
            "/backup/export.tar.gz",
            headers=csrf_headers,
            data={"include_kv": "1", "include_fx_cache": "1", "include_doc_vault": "1"},
        )
        assert exp_resp.status_code == 200
        assert exp_resp.headers["content-type"] == "application/gzip"
        archive_bytes = exp_resp.content

        # POST /backup/import without confirm_replace is rejected
        reject_resp = await client.post(
            "/backup/import",
            headers=csrf_headers,
            files={"backup_file": ("backup.tar.gz", archive_bytes, "application/gzip")},
            follow_redirects=False,
        )
        assert reject_resp.status_code == 303
        assert reject_resp.headers["location"].startswith("/backup?")
        assert "confirm" in reject_resp.headers["location"].lower()

        # Wipe accounts, then POST /backup/import WITH confirm_replace=1 restores them
        async with clean_pools.ingestor_conn() as conn, conn.transaction():
            await conn.execute("TRUNCATE TABLE finance.accounts CASCADE")
        assert await agent_repo.list_accounts() == []

        ok_resp = await client.post(
            "/backup/import",
            headers=csrf_headers,
            data={"confirm_replace": "1"},
            files={"backup_file": ("backup.tar.gz", archive_bytes, "application/gzip")},
            follow_redirects=False,
        )
        assert ok_resp.status_code == 303
        assert ok_resp.headers["location"].startswith("/backup?")
        assert "msg=" in ok_resp.headers["location"]
        restored_accounts = await agent_repo.list_accounts()
        assert len(restored_accounts) == 1
        assert restored_accounts[0]["alias"] == "Schwab Brokerage"

        # 3. Chunked upload flow (start -> 3 chunks -> commit -> poll status)
        async with clean_pools.ingestor_conn() as conn, conn.transaction():
            await conn.execute("TRUNCATE TABLE finance.accounts CASCADE")
        assert await agent_repo.list_accounts() == []

        st_start = await client.post(
            "/backup/import/start",
            headers=csrf_headers,
            data={"total_bytes": str(len(archive_bytes)), "confirm_replace": "1"},
        )
        assert st_start.status_code == 200
        upload_id = st_start.json()["upload_id"]

        part_size = max(1, len(archive_bytes) // 3)
        chunks = [archive_bytes[i : i + part_size] for i in range(0, len(archive_bytes), part_size)]
        assert len(chunks) >= 3
        for idx, part in enumerate(chunks):
            ch_resp = await client.post(
                "/backup/import/chunk",
                headers=csrf_headers,
                data={"upload_id": upload_id, "chunk_index": str(idx)},
                files={"chunk": (f"chunk_{idx}.bin", part, "application/octet-stream")},
            )
            assert ch_resp.status_code == 200, ch_resp.text

        commit_resp = await client.post(
            "/backup/import/commit",
            headers=csrf_headers,
            data={"upload_id": upload_id, "confirm_replace": "1"},
        )
        assert commit_resp.status_code == 200, commit_resp.text

        final_status: dict[str, object] = {}
        for _ in range(50):
            pol = await client.get("/backup/import/status")
            assert pol.status_code == 200
            final_status = pol.json()
            if final_status["status"] in {"done", "error"}:
                break
            await asyncio.sleep(0.05)
        assert final_status.get("status") == "done", final_status
        assert str(final_status.get("redirect", "")).startswith("/backup?msg=")

        chunk_restored = await agent_repo.list_accounts()
        assert len(chunk_restored) == 1
        assert chunk_restored[0]["alias"] == "Schwab Brokerage"
