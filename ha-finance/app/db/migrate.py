"""Pure-psycopg forward-only SQL migration runner with auto-DB creation and readiness backoff."""

from __future__ import annotations

import hashlib
import logging
import time
from pathlib import Path

import psycopg
from psycopg import errors as pg_errors
from psycopg import sql

from app.config import Settings, load_settings

logger = logging.getLogger(__name__)
MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
_MIGRATION_LOCK_KEY = 9482716354


def _is_missing_database_error(exc: psycopg.OperationalError) -> bool:
    msg = str(exc).lower()
    return "does not exist" in msg and "database" in msg


def _ensure_database_exists(cfg: Settings, *, max_wait_sec: float = 60.0) -> bool:
    """Create cfg.db_name via the maintenance 'postgres' DB if missing (requires CREATEDB).

    Returns True if a new database was created.
    """
    logger.info(
        "Database %r does not exist; attempting auto-creation as %r",
        cfg.db_name,
        cfg.db_ingestor_user,
    )
    with _connect_with_retry(
        cfg.ingestor_maintenance_dsn, max_wait_sec=max_wait_sec, autocommit=True
    ) as maint_conn:
        try:
            maint_conn.execute(
                sql.SQL("CREATE DATABASE {} OWNER {}").format(
                    sql.Identifier(cfg.db_name),
                    sql.Identifier(cfg.db_ingestor_user),
                )
            )
            logger.info("Created PostgreSQL database %r", cfg.db_name)
            return True
        except pg_errors.DuplicateDatabase:
            return False


def _connect_with_retry(
    dsn: str, *, max_wait_sec: float = 60.0, autocommit: bool = False
) -> psycopg.Connection:
    """Wait for PostgreSQL readiness with bounded exponential backoff (HA OS boot race)."""
    deadline = time.monotonic() + max(0.0, max_wait_sec)
    delay = 0.5
    while True:
        try:
            return psycopg.connect(dsn, autocommit=autocommit)
        except psycopg.OperationalError as exc:
            if _is_missing_database_error(exc):
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            sleep_for = min(delay, remaining)
            logger.warning("Postgres not ready yet; retrying in %.1fs...", sleep_for)
            time.sleep(sleep_for)
            delay = min(delay * 2.0, 5.0)


def _connect_or_bootstrap(cfg: Settings, *, max_wait_sec: float = 60.0) -> psycopg.Connection:
    """Connect to cfg.db_name, auto-creating the database first if it does not exist yet."""
    try:
        return _connect_with_retry(cfg.ingestor_dsn, max_wait_sec=max_wait_sec)
    except psycopg.OperationalError as exc:
        if not _is_missing_database_error(exc):
            raise
        _ensure_database_exists(cfg, max_wait_sec=max_wait_sec)
        return _connect_with_retry(cfg.ingestor_dsn, max_wait_sec=max_wait_sec)


def _ensure_db_grants_and_schema(conn: psycopg.Connection, cfg: Settings) -> None:
    """Lock down database PUBLIC access, grant agent CONNECT, and create schema if owned."""
    owner_row = conn.execute(
        "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = current_database()"
    ).fetchone()
    if owner_row and str(owner_row[0]) == cfg.db_ingestor_user:
        conn.execute(
            sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(cfg.db_name))
        )
        agent_exists = conn.execute(
            "SELECT 1 FROM pg_roles WHERE rolname = %s", (cfg.db_agent_user,)
        ).fetchone()
        if agent_exists:
            conn.execute(
                sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                    sql.Identifier(cfg.db_name),
                    sql.Identifier(cfg.db_agent_user),
                )
            )

    schema_exists = conn.execute(
        "SELECT 1 FROM information_schema.schemata WHERE schema_name = %s",
        (cfg.db_schema,),
    ).fetchone()
    if not schema_exists:
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(cfg.db_schema)))


def run_migrations(
    settings: Settings | None = None,
    *,
    max_wait_sec: float = 60.0,
) -> list[str]:
    """Auto-create DB if absent, then apply pending *.sql migrations inside a transaction."""
    cfg = settings or load_settings()
    sql_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
    applied_now: list[str] = []

    with _connect_or_bootstrap(cfg, max_wait_sec=max_wait_sec) as conn, conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (_MIGRATION_LOCK_KEY,))
        _ensure_db_grants_and_schema(conn, cfg)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS finance.schema_migrations (
                version TEXT PRIMARY KEY,
                sha256 TEXT NOT NULL,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
            """
        )
        existing = {
            str(r[0]): str(r[1])
            for r in conn.execute(
                "SELECT version, sha256 FROM finance.schema_migrations"
            ).fetchall()
        }

        for sql_path in sql_files:
            version = sql_path.stem
            sql_text = sql_path.read_text(encoding="utf-8")
            digest = hashlib.sha256(sql_text.encode("utf-8")).hexdigest()

            if version in existing:
                if existing[version] != digest:
                    raise RuntimeError(
                        f"Migration checksum drift detected for {version}: "
                        f"db={existing[version][:12]} != file={digest[:12]}"
                    )
                continue

            logger.info("Applying SQL migration %s", version)
            conn.execute(sql_text)
            conn.execute(
                "INSERT INTO finance.schema_migrations (version, sha256) VALUES (%s, %s)",
                (version, digest),
            )
            applied_now.append(version)

    return applied_now


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    run_migrations()
