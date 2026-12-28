"""Configuration loading for Home Assistant App (/data/options.json) and environment overrides."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

from pydantic import BaseModel, Field, field_validator, model_validator

_PG_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
_RESERVED_DB_NAMES = frozenset({"postgres", "template0", "template1", "homeassistant"})
_INVALID_HOST_CHARS_RE = re.compile(r"[\s@?#&]")


class Settings(BaseModel):
    data_dir: Path = Field(default=Path("/data"))
    db_host: str = Field(default="77b2833f-timescaledb")
    db_port: int = Field(default=5432, ge=1, le=65535)
    db_name: str = Field(default="finance")

    db_ingestor_user: str = Field(default="ha_finance_ingestor")
    db_ingestor_password: str = Field(default="")

    db_agent_user: str = Field(default="ha_finance_agent_api")
    db_agent_password: str = Field(default="")

    sync_interval_hours: int = Field(default=12, ge=6, le=168)

    gmail_match_enabled: bool = Field(default=True)
    gmail_days_before: int = Field(default=7, ge=1, le=14)
    gmail_days_after: int = Field(default=3, ge=0, le=14)
    gmail_max_search_window_days: int = Field(default=14, ge=1, le=14)

    log_level: str = Field(default="info")

    ingress_host: str = Field(default="0.0.0.0")  # noqa: S104
    ingress_port: int = Field(default=8099)
    agent_host: str = Field(default="0.0.0.0")  # noqa: S104
    agent_port: int = Field(default=8080)

    dev_mode: bool = Field(default=False)
    supervisor_token: str | None = Field(default=None)

    @field_validator("db_name")
    @classmethod
    def _validate_db_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not _PG_IDENT_RE.match(cleaned):
            raise ValueError(f"Invalid PostgreSQL database identifier: {value!r}")
        if cleaned.lower() in _RESERVED_DB_NAMES:
            raise ValueError(f"Refusing reserved PostgreSQL database name: {cleaned!r}")
        return cleaned

    @field_validator("db_host")
    @classmethod
    def _validate_db_host(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or _INVALID_HOST_CHARS_RE.search(cleaned):
            raise ValueError(f"Invalid PostgreSQL host: {value!r}")
        if not cleaned.startswith("/") and "/" in cleaned:
            raise ValueError(f"Invalid PostgreSQL hostname: {value!r}")
        return cleaned

    @model_validator(mode="after")
    def _validate_distinct_db_roles(self) -> Settings:
        if self.db_agent_user.strip() == self.db_ingestor_user.strip():
            raise ValueError("db_agent_user must differ from db_ingestor_user")
        return self

    @property
    def vault_dir(self) -> Path:
        return self.data_dir / "vault"

    @property
    def doc_vault_dir(self) -> Path:
        return self.data_dir / "doc_vault"

    @property
    def fx_cache_dir(self) -> Path:
        return self.data_dir / "fx_cache"

    @property
    def evidence_kv_path(self) -> Path:
        return self.data_dir / "evidence_kv.sqlite"

    def _build_dsn(
        self,
        user: str,
        password: str,
        *,
        db_name: str | None = None,
        include_search_path: bool = True,
        statement_timeout_ms: int | None = None,
    ) -> str:
        u = quote_plus(user)
        p = quote_plus(password)
        target_db = quote_plus(db_name or self.db_name)
        opt_parts: list[str] = []
        if include_search_path:
            opt_parts.append("-csearch_path=finance")
        if statement_timeout_ms is not None:
            opt_parts.append(f"-cstatement_timeout={statement_timeout_ms}")
        query_parts: list[str] = []
        if self.db_host.startswith("/"):
            query_parts.append(f"host={quote_plus(self.db_host)}")
            query_parts.append(f"port={self.db_port}")
            base = f"postgresql://{u}:{p}@/{target_db}"
        else:
            base = f"postgresql://{u}:{p}@{self.db_host}:{self.db_port}/{target_db}"
        if opt_parts:
            query_parts.append(f"options={quote_plus(' '.join(opt_parts))}")
        return f"{base}?{'&'.join(query_parts)}" if query_parts else base

    @property
    def ingestor_dsn(self) -> str:
        return self._build_dsn(self.db_ingestor_user, self.db_ingestor_password)

    @property
    def ingestor_maintenance_dsn(self) -> str:
        """Connect to the maintenance 'postgres' DB to auto-create db_name on first boot."""
        return self._build_dsn(
            self.db_ingestor_user,
            self.db_ingestor_password,
            db_name="postgres",
            include_search_path=False,
        )

    @property
    def agent_dsn(self) -> str:
        return self._build_dsn(
            self.db_agent_user,
            self.db_agent_password,
            statement_timeout_ms=15000,
        )


def load_settings() -> Settings:
    """Load settings from /data/options.json (if present) overlaid with HA_FINANCE_* env vars."""
    data_dir = Path(os.environ.get("HA_FINANCE_DATA_DIR", "/data"))
    merged: dict[str, Any] = {"data_dir": data_dir}

    options_path = data_dir / "options.json"
    if options_path.is_file():
        with options_path.open("r", encoding="utf-8") as fh:
            ha_options = json.load(fh)
        if isinstance(ha_options, dict):
            merged.update(ha_options)

    for field_name in Settings.model_fields:
        env_key = (
            "SUPERVISOR_TOKEN"
            if field_name == "supervisor_token"
            else f"HA_FINANCE_{field_name.upper()}"
        )
        if env_key in os.environ:
            merged[field_name] = os.environ[env_key]

    return Settings.model_validate(merged)
