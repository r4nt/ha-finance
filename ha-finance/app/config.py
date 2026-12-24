"""Configuration loading for Home Assistant App (/data/options.json) and environment overrides."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

from pydantic import BaseModel, Field


class Settings(BaseModel):
    data_dir: Path = Field(default=Path("/data"))
    db_host: str = Field(default="77b2833f-timescaledb")
    db_port: int = Field(default=5432, ge=1, le=65535)
    db_name: str = Field(default="finance")
    db_schema: str = Field(default="finance")

    db_ingestor_user: str = Field(default="ha_finance_ingestor")
    db_ingestor_password: str = Field(default="")

    db_agent_user: str = Field(default="ha_finance_agent_api")
    db_agent_password: str = Field(default="")

    sync_interval_hours: int = Field(default=12, ge=6, le=168)

    gmail_match_enabled: bool = Field(default=True)
    gmail_days_before: int = Field(default=7, ge=1, le=14)
    gmail_days_after: int = Field(default=3, ge=0, le=14)
    gmail_max_search_window_days: int = Field(default=14, ge=1, le=30)

    log_level: str = Field(default="info")

    ingress_host: str = Field(default="0.0.0.0")  # noqa: S104
    ingress_port: int = Field(default=8099)
    agent_host: str = Field(default="0.0.0.0")  # noqa: S104
    agent_port: int = Field(default=8080)

    dev_mode: bool = Field(default=False)
    supervisor_token: str | None = Field(default=None)

    @property
    def vault_dir(self) -> Path:
        return self.data_dir / "vault"

    @property
    def evidence_kv_path(self) -> Path:
        return self.data_dir / "evidence_kv.sqlite"

    def _build_dsn(
        self,
        user: str,
        password: str,
        *,
        statement_timeout_ms: int | None = None,
    ) -> str:
        u = quote_plus(user)
        p = quote_plus(password)
        opts = f"-csearch_path={self.db_schema},public"
        if statement_timeout_ms is not None:
            opts += f" -cstatement_timeout={statement_timeout_ms}"
        encoded_opts = quote_plus(opts)
        if self.db_host.startswith("/"):
            h = quote_plus(self.db_host)
            return (
                f"postgresql://{u}:{p}@/{self.db_name}"
                f"?host={h}&port={self.db_port}&options={encoded_opts}"
            )
        return (
            f"postgresql://{u}:{p}@{self.db_host}:{self.db_port}/{self.db_name}"
            f"?options={encoded_opts}"
        )

    @property
    def ingestor_dsn(self) -> str:
        return self._build_dsn(self.db_ingestor_user, self.db_ingestor_password)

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
