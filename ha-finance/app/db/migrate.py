"""Pure-psycopg forward-only SQL migration runner with auto-DB creation and readiness backoff."""

from __future__ import annotations

import hashlib
import logging
import sys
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


def _is_fatal_auth_or_role_error(exc: psycopg.OperationalError) -> bool:
    msg = str(exc).lower()
    return any(
        needle in msg
        for needle in (
            "password authentication failed",
            "no password supplied",
            "fe_sendauth",
            "does not exist",
            "pg_hba.conf",
        )
    ) and not _is_missing_database_error(exc)


def format_db_setup_help(cfg: Settings, reason: str) -> str:
    """Return copy-pasteable TimescaleDB / PostgreSQL setup instructions (never logs passwords)."""
    return (
        "\n"
        "========================================================================\n"
        "ha-finance could not initialize PostgreSQL / TimescaleDB.\n"
        f"  Target : {cfg.db_host}:{cfg.db_port} / db={cfg.db_name!r} "
        f"(ingestor={cfg.db_ingestor_user!r}, agent={cfg.db_agent_user!r})\n"
        f"  Reason : {reason.strip()}\n"
        "\n"
        "How to set up TimescaleDB / PostgreSQL in Home Assistant:\n"
        "  1. Make sure your PostgreSQL / Expaso TimescaleDB add-on is installed\n"
        "     and running (default Expaso hostname: '77b2833f-timescaledb').\n"
        "     Verify the hostname on the TimescaleDB add-on Info page.\n"
        "\n"
        "  2. Connect as superuser 'postgres' to the 'postgres' database\n"
        "     (e.g. via pgAdmin or TimescaleDB's psql) and run these 2 commands:\n"
        "\n"
        f"     CREATE ROLE {cfg.db_ingestor_user} LOGIN CREATEDB "
        "PASSWORD 'YOUR_STRONG_INGESTOR_PW';\n"
        f"     CREATE ROLE {cfg.db_agent_user} LOGIN "
        "PASSWORD 'YOUR_STRONG_AGENT_PW';\n"
        "\n"
        "     (If the ingestor role already exists without CREATEDB, run:\n"
        f"      ALTER ROLE {cfg.db_ingestor_user} CREATEDB;)\n"
        "\n"
        "  3. Open the ha-finance Add-on -> Configuration tab and set:\n"
        f"       db_host              : {cfg.db_host}\n"
        f"       db_port              : {cfg.db_port}\n"
        f"       db_name              : {cfg.db_name}\n"
        "       db_ingestor_password : YOUR_STRONG_INGESTOR_PW\n"
        "       db_agent_password    : YOUR_STRONG_AGENT_PW\n"
        "     Then click Save and Start ha-finance again.\n"
        "\n"
        "  Note: You do NOT need to create the 'finance' database or tables —\n"
        "  ha-finance auto-creates them and sets least-privilege grants on boot.\n"
        "========================================================================"
    )


def _ensure_database_exists(cfg: Settings, *, max_wait_sec: float = 60.0) -> bool:
    """Create cfg.db_name via the maintenance 'postgres' DB if missing (requires CREATEDB)."""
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
            if _is_missing_database_error(exc) or _is_fatal_auth_or_role_error(exc):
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
    """Lock down database/public schema access when owned, grant agent CONNECT, create schema."""
    owner_row = conn.execute(
        "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = current_database()"
    ).fetchone()
    if owner_row and str(owner_row[0]) == cfg.db_ingestor_user:
        conn.execute(
            sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(cfg.db_name))
        )
        # PG 15+ lets DB owner revoke public schema; PG 14 may raise InsufficientPrivilege
        try:
            with conn.transaction():
                conn.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
        except pg_errors.InsufficientPrivilege:
            logger.debug("Skipping REVOKE ON SCHEMA public (not owner on this PostgreSQL version)")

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
    else:
        logger.warning(
            "Database %r is owned by %r (not %r); skipping automatic PUBLIC lockdown — "
            "verify REVOKE ALL ON DATABASE %s FROM PUBLIC manually.",
            cfg.db_name,
            str(owner_row[0]) if owner_row else "unknown",
            cfg.db_ingestor_user,
            cfg.db_name,
        )

    schema_exists = conn.execute(
        "SELECT 1 FROM information_schema.schemata WHERE schema_name = 'finance'"
    ).fetchone()
    if not schema_exists:
        conn.execute("CREATE SCHEMA finance")


def _ensure_agent_grants(conn: psycopg.Connection, cfg: Settings) -> None:
    """Idempotently reconcile least-privilege object grants for cfg.db_agent_user on every boot.

    Handles both delayed agent role creation (role added after first boot) and custom
    db_agent_user role names configured in options.json.
    """
    if cfg.db_agent_user == cfg.db_ingestor_user:
        raise RuntimeError("db_agent_user must differ from db_ingestor_user")
    role_flags = conn.execute(
        """
        SELECT rolsuper, rolbypassrls, rolcreaterole,
               pg_has_role(rolname, %s, 'MEMBER')
        FROM pg_roles
        WHERE rolname = %s
        """,
        (cfg.db_ingestor_user, cfg.db_agent_user),
    ).fetchone()
    if not role_flags:
        logger.warning(
            "Agent DB role %r does not exist yet; skipping agent object grants",
            cfg.db_agent_user,
        )
        return
    if any(bool(flag) for flag in role_flags):
        raise RuntimeError(
            f"Refusing over-privileged agent DB role {cfg.db_agent_user!r} "
            "(must not be superuser, bypassrls, createrole, or member of ingestor role)"
        )

    role = sql.Identifier(cfg.db_agent_user)
    conn.execute(sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA finance FROM {}").format(role))
    conn.execute(sql.SQL("REVOKE ALL ON SCHEMA finance FROM {}").format(role))
    conn.execute(sql.SQL("GRANT USAGE ON SCHEMA finance TO {}").format(role))
    conn.execute(
        sql.SQL(
            """
            GRANT SELECT (
                id, account_id, booked_at, value_date, amount, currency, status,
                counterparty_name, description, merchant_raw
            ) ON finance.transactions TO {}
            """
        ).format(role)
    )
    conn.execute(
        sql.SQL(
            """
            GRANT SELECT (
                id, account_id, event_type, isin, wkn, ticker, name,
                quantity, unit_price, gross_amount, net_amount, fees,
                trade_currency, settlement_currency, fx_rate,
                trade_date, settlement_date, tax_year, realized_gain_loss
            ) ON finance.brokerage_events TO {}
            """
        ).format(role)
    )
    conn.execute(
        sql.SQL(
            """
            GRANT SELECT ON
                finance.accounts,
                finance.balance_snapshots,
                finance.position_snapshots,
                finance.brokerage_tax_lines,
                finance.fx_rates,
                finance.v_category_paths,
                finance.v_spending_clean,
                finance.v_cashflow_by_flow_type,
                finance.v_net_worth_daily,
                finance.v_latest_positions,
                finance.v_tax_summary_annual,
                finance.v_trip_spending,
                finance.v_unclassified_transactions
            TO {}
            """
        ).format(role)
    )
    conn.execute(sql.SQL("GRANT SELECT, INSERT, UPDATE ON finance.categories TO {}").format(role))
    conn.execute(sql.SQL("GRANT SELECT, INSERT, UPDATE ON finance.trips TO {}").format(role))
    conn.execute(
        sql.SQL(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON finance.classification_rules TO {}"
        ).format(role)
    )
    conn.execute(
        sql.SQL(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON finance.transaction_allocations TO {}"
        ).format(role)
    )
    conn.execute(sql.SQL("GRANT SELECT, INSERT ON finance.classification_audit TO {}").format(role))
    conn.execute(sql.SQL("GRANT SELECT, INSERT ON finance.evidence_links TO {}").format(role))
    conn.execute(sql.SQL("GRANT INSERT, UPDATE ON finance.accounts TO {}").format(role))


def run_migrations(
    settings: Settings | None = None,
    *,
    max_wait_sec: float = 60.0,
) -> list[str]:
    """Auto-create DB if absent, apply pending *.sql migrations, and reconcile role grants."""
    cfg = settings or load_settings()
    if not cfg.dev_mode and (
        not cfg.db_ingestor_password.strip() or not cfg.db_agent_password.strip()
    ):
        reason = "db_ingestor_password and/or db_agent_password is empty in Add-on Configuration."
        logger.error("%s", format_db_setup_help(cfg, reason))
        raise RuntimeError(reason)

    sql_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
    applied_now: list[str] = []

    try:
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

            _ensure_agent_grants(conn, cfg)
    except (
        psycopg.OperationalError,
        pg_errors.InsufficientPrivilege,
        pg_errors.UndefinedObject,
    ) as exc:
        logger.error("%s", format_db_setup_help(cfg, str(exc)))
        raise

    return applied_now


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        run_migrations()
    except (psycopg.Error, RuntimeError):
        sys.exit(1)
