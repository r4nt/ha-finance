#!/usr/bin/env python3
"""Export or restore a full ha-finance state archive (.tar.gz) from the command line.

Works against either:
  1. A local dev_local.py state directory (`--state-dir data/local_dev`), connecting to the
     already-running embedded PostgreSQL socket if active (or starting pgserver temporarily).
  2. Any external / Home Assistant PostgreSQL instance (`--dsn` + `--data-dir`).

Usage:
    # Export everything except large Gmail PDFs (~100 MiB)
    .venv/bin/python scripts/backup_restore.py export --out ./ha-finance-backup.tar.gz

    # Export EVERYTHING including Gmail PDFs and encrypted credentials
    .venv/bin/python scripts/backup_restore.py export \\
        --out ./ha-finance-full.tar.gz --include-gmail-pdfs --include-credentials

    # Restore into a fresh local test directory (bootstraps DB + migrations automatically)
    .venv/bin/python scripts/backup_restore.py import \\
        --state-dir ./data/restore_test --in ./ha-finance-backup.tar.gz --yes

    # Restore into Home Assistant / external Postgres
    .venv/bin/python scripts/backup_restore.py import \\
        --dsn "postgresql://ha_finance_ingestor:PW@127.0.0.1:5432/finance" \\
        --data-dir /data --in ./ha-finance-backup.tar.gz --yes
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import os
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pgserver
import psycopg
from psycopg import AsyncConnection, sql

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "ha-finance"))

from app.backup.service import (  # noqa: E402
    BackupError,
    export_full_state_archive,
    import_full_state_archive,
)
from app.config import Settings  # noqa: E402
from app.db.migrate import run_migrations  # noqa: E402
from app.evidence.kv_store import EvidenceKVStore  # noqa: E402
from app.security.doc_vault import DocumentVault  # noqa: E402
from app.security.vault import SecretVault  # noqa: E402

DEV_INGESTOR_PW = "local_dev_ingestor_pw"  # noqa: S105
DEV_AGENT_PW = "local_dev_agent_pw"  # noqa: S105


def _fmt_bytes(num_bytes: int) -> str:
    value = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024.0 or unit == "GiB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{num_bytes} B"


def _running_postmaster_host_port(pgdata: Path) -> tuple[str, int] | None:
    """If an embedded PostgreSQL postmaster is already alive in pgdata, return (host, port)."""
    pid_file = pgdata / "postmaster.pid"
    if not pid_file.is_file():
        return None
    lines = pid_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    if len(lines) < 5:
        return None
    try:
        pid = int(lines[0].strip())
        port = int(lines[3].strip())
    except ValueError:
        return None
    try:
        os.kill(pid, 0)
    except OSError:
        return None
    socket_dir = lines[4].strip() or "127.0.0.1"
    return socket_dir, port


def _bootstrap_local_db(server: pgserver.PostgresServer, settings: Settings) -> None:
    """Ensure local dev roles, finance database, and migrations exist for fresh state dirs."""
    with psycopg.connect(server.get_uri(database="postgres"), autocommit=True) as conn:
        for role, attrs, pw in (
            ("ha_finance_ingestor", "LOGIN CREATEDB", DEV_INGESTOR_PW),
            ("ha_finance_agent_api", "LOGIN", DEV_AGENT_PW),
        ):
            exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone()
            if not exists:
                conn.execute(
                    sql.SQL("CREATE ROLE {} " + attrs + " PASSWORD {}").format(
                        sql.Identifier(role),
                        sql.Literal(pw),
                    )
                )
        db_exists = conn.execute(
            "SELECT 1 FROM pg_database WHERE datname = %s", (settings.db_name,)
        ).fetchone()
        if not db_exists:
            conn.execute(
                sql.SQL("CREATE DATABASE {} OWNER {}").format(
                    sql.Identifier(settings.db_name),
                    sql.Identifier(settings.db_ingestor_user),
                )
            )
    run_migrations(settings)


@contextlib.contextmanager
def _resolve_connection(
    *,
    state_dir: Path,
    dsn: str | None,
    data_dir: Path | None,
    ensure_bootstrap: bool,
) -> Iterator[tuple[str, Path]]:
    """Yield `(ingestor_dsn, app_data_dir)` without disturbing a running dev_local.py."""
    if dsn:
        if data_dir is None:
            raise BackupError("--data-dir is required when using --dsn")
        data_dir.mkdir(parents=True, exist_ok=True)
        yield dsn, data_dir
        return

    pgdata = state_dir / "pgdata"
    app_data = data_dir if data_dir is not None else (state_dir / "app_data")
    app_data.mkdir(parents=True, exist_ok=True)

    running = _running_postmaster_host_port(pgdata)
    if running is not None:
        host, port = running
        settings = Settings(
            data_dir=app_data,
            db_host=host,
            db_port=port,
            db_name="finance",
            db_ingestor_user="ha_finance_ingestor",
            db_ingestor_password=DEV_INGESTOR_PW,
            db_agent_user="ha_finance_agent_api",
            db_agent_password=DEV_AGENT_PW,
            dev_mode=True,
        )
        if ensure_bootstrap:
            run_migrations(settings)
        yield settings.ingestor_dsn, app_data
        return

    pgdata.mkdir(parents=True, exist_ok=True)
    server = pgserver.get_server(pgdata, cleanup_mode="stop")
    try:
        pm = server.get_postmaster_info()
        assert pm is not None
        host = str(pm.socket_dir) if pm.socket_dir else (pm.hostname or "127.0.0.1")
        port = int(pm.port or 5432)
        settings = Settings(
            data_dir=app_data,
            db_host=host,
            db_port=port,
            db_name="finance",
            db_ingestor_user="ha_finance_ingestor",
            db_ingestor_password=DEV_INGESTOR_PW,
            db_agent_user="ha_finance_agent_api",
            db_agent_password=DEV_AGENT_PW,
            dev_mode=True,
        )
        if ensure_bootstrap:
            _bootstrap_local_db(server, settings)
        yield settings.ingestor_dsn, app_data
    finally:
        server.cleanup()


async def _run_export(args: argparse.Namespace) -> dict[str, Any]:
    with _resolve_connection(
        state_dir=args.state_dir,
        dsn=args.dsn,
        data_dir=args.data_dir,
        ensure_bootstrap=False,
    ) as (ingestor_dsn, app_data):
        secret_vault = SecretVault(app_data / "vault")
        doc_vault = DocumentVault(app_data / "doc_vault", secret_vault)
        kv_store = EvidenceKVStore(app_data / "evidence_kv.sqlite")
        fx_cache_dir = app_data / "fx_cache"

        async with await AsyncConnection.connect(ingestor_dsn) as conn:
            return await export_full_state_archive(
                conn,
                args.out,
                kv_store=kv_store,
                doc_vault=doc_vault,
                fx_cache_dir=fx_cache_dir,
                secret_vault=secret_vault,
                include_kv=not args.no_kv,
                include_fx_cache=not args.no_fx,
                include_doc_vault=not args.no_doc_vault,
                include_gmail_pdfs=args.include_gmail_pdfs,
                include_credentials=args.include_credentials,
            )


async def _run_import(args: argparse.Namespace) -> dict[str, Any]:
    with _resolve_connection(
        state_dir=args.state_dir,
        dsn=args.dsn,
        data_dir=args.data_dir,
        ensure_bootstrap=True,
    ) as (ingestor_dsn, app_data):
        secret_vault = SecretVault(app_data / "vault")
        doc_vault = DocumentVault(app_data / "doc_vault", secret_vault)
        kv_store = EvidenceKVStore(app_data / "evidence_kv.sqlite")
        fx_cache_dir = app_data / "fx_cache"

        async with await AsyncConnection.connect(ingestor_dsn) as conn:
            return await import_full_state_archive(
                conn,
                args.archive,
                kv_store=kv_store,
                doc_vault=doc_vault,
                fx_cache_dir=fx_cache_dir,
                secret_vault=secret_vault,
                restore_credentials=args.restore_credentials,
            )


def _add_target_args(sub: argparse.ArgumentParser) -> None:
    sub.add_argument(
        "--state-dir",
        type=Path,
        default=REPO_ROOT / "data" / "local_dev",
        help="Local dev state directory containing pgdata/ and app_data/",
    )
    sub.add_argument(
        "--dsn",
        default=None,
        help="Explicit PostgreSQL ingestor DSN (overrides --state-dir pgdata)",
    )
    sub.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Explicit app data directory (required with --dsn; overrides <state-dir>/app_data)",
    )


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(
        description="Export or restore a full ha-finance state archive (.tar.gz)"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    exp = subparsers.add_parser("export", help="Create a portable .tar.gz state snapshot")
    _add_target_args(exp)
    exp.add_argument("--out", type=Path, required=True, help="Output .tar.gz file path")
    exp.add_argument("--no-kv", action="store_true", help="Exclude evidence_kv.sqlite")
    exp.add_argument("--no-fx", action="store_true", help="Exclude fx_cache/")
    exp.add_argument("--no-doc-vault", action="store_true", help="Exclude doc_vault/ PDFs")
    exp.add_argument(
        "--include-gmail-pdfs",
        action="store_true",
        help="Include Gmail PDFs in doc_vault/ (can add hundreds of MiB)",
    )
    exp.add_argument(
        "--include-credentials",
        action="store_true",
        help="Include decrypted bank/Gmail/API credentials (NEVER includes .master.key)",
    )

    imp = subparsers.add_parser("import", help="Atomically restore a .tar.gz state snapshot")
    _add_target_args(imp)
    imp.add_argument(
        "--in",
        dest="archive",
        type=Path,
        required=True,
        help="Input .tar.gz backup archive",
    )
    imp.add_argument(
        "--restore-credentials",
        action="store_true",
        help="Also import credentials.json from the archive (if present) into target SecretVault",
    )
    imp.add_argument(
        "--yes",
        action="store_true",
        help="Confirm replacing all data in the target database and state directory",
    )

    args = parser.parse_args()
    try:
        if args.command == "export":
            res = asyncio.run(_run_export(args))
            table_counts = res["table_counts"]
            total_rows = sum(table_counts.values())
            print(
                f"Exported backup -> {args.out} "
                f"({_fmt_bytes(int(res['archive_bytes']))})\n"
                f"  DB tables   : {len(table_counts)} ({total_rows:,} rows)\n"
                f"  Evidence KV : {res['kv_items_count']:,} items\n"
                f"  Doc Vault   : {res['doc_vault_count']:,} files\n"
                f"  FX Cache    : {res['fx_files_count']:,} files\n"
                f"  Credentials : {len(res['credential_namespaces'])} namespaces"
            )
            return 0

        if not args.yes:
            print(
                "Error: import replaces ALL rows in the target finance schema. "
                "Re-run with --yes to confirm.",
                file=sys.stderr,
            )
            return 2

        res = asyncio.run(_run_import(args))
        table_counts = res["table_counts"]
        total_rows = sum(table_counts.values())
        print(
            f"Restored backup <- {args.archive}\n"
            f"  DB tables   : {len(table_counts)} ({total_rows:,} rows)\n"
            f"  Evidence KV : {res['kv_items_restored']:,} items\n"
            f"  Doc Vault   : {res['docs_restored']:,} files\n"
            f"  FX Cache    : {res['fx_files_restored']:,} files\n"
            f"  Credentials : {len(res['credentials_restored'])} namespaces"
        )
        return 0
    except BackupError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
