"""Pure-psycopg forward-only SQL migration runner with Postgres readiness backoff."""

from __future__ import annotations

import hashlib
import logging
import time
from pathlib import Path

import psycopg

from app.config import Settings, load_settings

logger = logging.getLogger(__name__)
MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
_MIGRATION_LOCK_KEY = 9482716354


def _connect_with_retry(dsn: str, *, max_wait_sec: float = 60.0) -> psycopg.Connection:
    """Wait for PostgreSQL readiness with bounded exponential backoff (HA OS boot race)."""
    deadline = time.monotonic() + max(0.0, max_wait_sec)
    delay = 0.5
    while True:
        try:
            return psycopg.connect(dsn)
        except psycopg.OperationalError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            sleep_for = min(delay, remaining)
            logger.warning("Postgres not ready yet; retrying in %.1fs...", sleep_for)
            time.sleep(sleep_for)
            delay = min(delay * 2.0, 5.0)


def run_migrations(
    settings: Settings | None = None,
    *,
    max_wait_sec: float = 60.0,
) -> list[str]:
    """Apply pending *.sql migrations in lexical order inside per-file transactions."""
    cfg = settings or load_settings()
    sql_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
    applied_now: list[str] = []

    with (
        _connect_with_retry(cfg.ingestor_dsn, max_wait_sec=max_wait_sec) as conn,
        conn.transaction(),
    ):
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (_MIGRATION_LOCK_KEY,))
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
