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

    @property
    def db_path(self) -> Path:
        return self._path

    def snapshot_to(self, dest_path: Path) -> None:
        """Write a consistent, standalone SQLite copy (safe under WAL mode) to dest_path."""
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        if dest_path.exists():
            dest_path.unlink()
        fd = os.open(dest_path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        with (
            contextlib.closing(self._connect()) as src_conn,
            contextlib.closing(sqlite3.connect(dest_path)) as dst_conn,
        ):
            src_conn.backup(dst_conn)
        os.chmod(dest_path, 0o600)

    def restore_from(self, src_path: Path) -> int:
        """Replace this SQLite database atomically from a validated backup file."""
        with contextlib.closing(sqlite3.connect(src_path)) as check_conn:
            tables = {
                str(r[0])
                for r in check_conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            if "evidence_items" not in tables:
                raise ValueError("Invalid evidence_kv.sqlite backup: missing evidence_items table")
            item_cnt = int(check_conn.execute("SELECT COUNT(*) FROM evidence_items").fetchone()[0])

        with (
            contextlib.closing(sqlite3.connect(src_path)) as src_conn,
            contextlib.closing(self._connect()) as dst_conn,
        ):
            src_conn.backup(dst_conn)
        self._init_db()
        self._chmod_db_files()
        return item_cnt

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=15000;")
        return conn

    def _chmod_db_files(self) -> None:
        for candidate in (
            self._path,
            Path(f"{self._path}-wal"),
            Path(f"{self._path}-shm"),
        ):
            if candidate.is_file():
                os.chmod(candidate, 0o600)

    def _init_db(self) -> None:
        # Pre-create main DB with 0600 so SQLite clones 0600 onto -wal/-shm sidecars
        fd = os.open(self._path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        os.chmod(self._path, 0o600)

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
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS kv_meta (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS gmail_checked_txs (
                    tx_id TEXT PRIMARY KEY,
                    checked_at TEXT NOT NULL,
                    matched_count INTEGER NOT NULL DEFAULT 0
                );
                """
            )
        self._chmod_db_files()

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
        self._chmod_db_files()

    def get_many(
        self, evidence_keys: list[str], *, source_type: str | None = None
    ) -> list[dict[str, Any]]:
        if not evidence_keys:
            return []
        placeholders = ",".join("?" for _ in evidence_keys)
        params: list[Any] = list(evidence_keys)
        sql = (
            f"SELECT evidence_key, payload_json FROM evidence_items "  # noqa: S608
            f"WHERE evidence_key IN ({placeholders})"
        )
        if source_type is not None:
            sql += " AND source_type = ?"
            params.append(source_type)
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(sql, params).fetchall()
        by_key = {str(r["evidence_key"]): json.loads(r["payload_json"]) for r in rows}
        return [by_key[k] for k in evidence_keys if k in by_key]

    def count(self) -> int:
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM evidence_items").fetchone()
        return int(row["cnt"]) if row else 0

    def list_keys(self, *, source_type: str = "gmail_receipt") -> set[str]:
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT evidence_key FROM evidence_items WHERE source_type = ?",
                (source_type,),
            ).fetchall()
        return {str(r["evidence_key"]) for r in rows}

    def iter_items(self, *, source_type: str = "gmail_receipt") -> list[dict[str, Any]]:
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT payload_json FROM evidence_items WHERE source_type = ?",
                (source_type,),
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def get_meta(self, key: str) -> dict[str, Any] | None:
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute("SELECT value_json FROM kv_meta WHERE key = ?", (key,)).fetchone()
        if not row:
            return None
        data = json.loads(str(row["value_json"]))
        return data if isinstance(data, dict) else None

    def set_meta(self, key: str, value: dict[str, Any]) -> None:
        now = datetime.now(UTC).isoformat()
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO kv_meta (key, value_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value_json = excluded.value_json,
                    updated_at = excluded.updated_at
                """,
                (key, encoded, now),
            )
        self._chmod_db_files()

    def get_checked_tx_ids(self) -> set[str]:
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute("SELECT tx_id FROM gmail_checked_txs").fetchall()
        return {str(r["tx_id"]) for r in rows}

    def mark_txs_checked(self, results: list[tuple[str, int]]) -> None:
        if not results:
            return
        now = datetime.now(UTC).isoformat()
        with contextlib.closing(self._connect()) as conn, conn:
            conn.executemany(
                """
                INSERT INTO gmail_checked_txs (tx_id, checked_at, matched_count)
                VALUES (?, ?, ?)
                ON CONFLICT(tx_id) DO UPDATE SET
                    checked_at = excluded.checked_at,
                    matched_count = MAX(gmail_checked_txs.matched_count, excluded.matched_count)
                """,
                [(tid, now, int(cnt)) for tid, cnt in results],
            )
        self._chmod_db_files()

    def clear_checked_txs(self) -> int:
        with contextlib.closing(self._connect()) as conn, conn:
            cur = conn.execute("DELETE FROM gmail_checked_txs")
            deleted = cur.rowcount or 0
        self._chmod_db_files()
        return int(deleted)
