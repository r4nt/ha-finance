"""Private SQLite-backed KV store inside /data/evidence_kv.sqlite (mode 0600).

Stores cleaned Gmail receipt text strictly inside ha-finance's private container
volume, keeping PostgreSQL lean and clean.
"""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class EvidenceKVStore:
    """Simple, durable, private key-value store for email receipts."""

    def __init__(self, db_path: Path) -> None:
        self._path = db_path
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=15000;")
        return conn

    def _init_db(self) -> None:
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS evidence_items (
                    evidence_key TEXT PRIMARY KEY,
                    source_type TEXT NOT NULL,
                    account_alias TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_evidence_created
                    ON evidence_items (created_at);
                """
            )
        if self._path.is_file():
            os.chmod(self._path, 0o600)

    def put(self, evidence_key: str, payload: dict[str, Any]) -> None:
        source_type = str(payload.get("source_type") or "gmail_receipt")
        account_alias = str(payload.get("account_alias") or "default")
        created_at = str(payload.get("fetched_at") or datetime.now(UTC).isoformat())
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO evidence_items (
                    evidence_key, source_type, account_alias, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(evidence_key) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    created_at = excluded.created_at
                """,
                (evidence_key, source_type, account_alias, encoded, created_at),
            )

    def get(self, evidence_key: str) -> dict[str, Any] | None:
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT payload_json FROM evidence_items WHERE evidence_key = ?",
                (evidence_key,),
            ).fetchone()
        if not row:
            return None
        parsed = json.loads(row["payload_json"])
        return parsed if isinstance(parsed, dict) else None

    def get_many(self, evidence_keys: list[str]) -> list[dict[str, Any]]:
        if not evidence_keys:
            return []
        placeholders = ",".join("?" for _ in evidence_keys)
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                f"SELECT evidence_key, payload_json FROM evidence_items "  # noqa: S608
                f"WHERE evidence_key IN ({placeholders})",
                evidence_keys,
            ).fetchall()
        by_key = {str(r["evidence_key"]): json.loads(r["payload_json"]) for r in rows}
        return [by_key[k] for k in evidence_keys if k in by_key]

    def count(self) -> int:
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM evidence_items").fetchone()
        return int(row["cnt"]) if row else 0
