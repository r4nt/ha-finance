"""Unit tests for TimescaleDB / PostgreSQL startup setup guidance in migrate.py."""

from __future__ import annotations

import logging
from pathlib import Path

import psycopg
import pytest

from app.config import Settings
from app.db.migrate import (
    _is_fatal_auth_or_role_error,
    format_db_setup_help,
    run_migrations,
)


def test_format_db_setup_help_includes_sql_and_never_leaks_passwords(tmp_path: Path) -> None:
    cfg = Settings(
        data_dir=tmp_path,
        db_host="77b2833f-timescaledb",
        db_port=5432,
        db_name="finance",
        db_ingestor_user="ha_finance_ingestor",
        db_ingestor_password="super_secret_ingestor_pw",
        db_agent_user="ha_finance_agent_api",
        db_agent_password="super_secret_agent_pw",
        dev_mode=False,
    )
    msg = format_db_setup_help(cfg, 'role "ha_finance_ingestor" does not exist')
    assert "77b2833f-timescaledb:5432" in msg
    assert "CREATE ROLE ha_finance_ingestor LOGIN CREATEDB" in msg
    assert "CREATE ROLE ha_finance_agent_api LOGIN" in msg
    assert "super_secret_ingestor_pw" not in msg
    assert "super_secret_agent_pw" not in msg


def test_run_migrations_fails_fast_with_setup_help_when_passwords_empty(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    cfg = Settings(
        data_dir=tmp_path,
        db_host="77b2833f-timescaledb",
        db_ingestor_password="",
        db_agent_password="",
        dev_mode=False,
    )
    with caplog.at_level(logging.ERROR), pytest.raises(RuntimeError, match="empty"):
        run_migrations(cfg, max_wait_sec=1.0)
    assert "How to set up TimescaleDB / PostgreSQL in Home Assistant:" in caplog.text
    assert "CREATE ROLE ha_finance_ingestor LOGIN CREATEDB" in caplog.text


def test_fatal_auth_error_detection() -> None:
    assert _is_fatal_auth_or_role_error(
        psycopg.OperationalError('FATAL: role "ha_finance_ingestor" does not exist')
    )
    assert _is_fatal_auth_or_role_error(
        psycopg.OperationalError('FATAL: password authentication failed for user "x"')
    )
    assert not _is_fatal_auth_or_role_error(
        psycopg.OperationalError('FATAL: database "finance" does not exist')
    )
    assert not _is_fatal_auth_or_role_error(psycopg.OperationalError("connection refused"))
