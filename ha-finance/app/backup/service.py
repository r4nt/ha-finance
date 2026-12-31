"""Full-state export/import (Postgres COPY + KV + FX + Vault + optional secrets) & Vault extraction.

Strictly Ingress-only (:8099) or local CLI — never exposed on the :8080 Agent API.
Works cleanly inside slim Python containers without pg_dump/psql binaries via psycopg3 COPY.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import tarfile
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from psycopg import AsyncConnection, sql

from app.evidence.kv_store import EvidenceKVStore
from app.security.doc_vault import MAX_DOC_BYTES, DocumentVault, sanitize_doc_filename
from app.security.vault import SecretVault, VaultError

BACKUP_FORMAT_VERSION = 1

# Exact foreign-key topological order of all data tables in the `finance` schema
# (`schema_migrations` is intentionally excluded because target migrations run on startup).
BACKUP_TABLES: tuple[str, ...] = (
    "accounts",
    "account_sources",
    "categories",
    "trips",
    "fx_rates",
    "raw_payloads",
    "sync_runs",
    "balance_snapshots",
    "position_snapshots",
    "transactions",
    "brokerage_events",
    "brokerage_tax_lines",
    "classification_rules",
    "transaction_allocations",
    "classification_audit",
    "evidence_links",
)
_ALLOWED_TABLES = frozenset(BACKUP_TABLES)
_SAFE_FX_EXTS = frozenset({".xml", ".csv", ".json"})
_SAFE_PROVIDER_RE = re.compile(r"\A[a-z0-9_]{1,32}\Z")
_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_MAX_TAR_MEMBERS = 25000
_MAX_TOTAL_EXTRACT_BYTES = 3 * 1024 * 1024 * 1024  # 3 GiB safety cap


class BackupError(RuntimeError):
    """Raised when a backup export, restore, or vault extraction fails validation."""


def _unique_archive_relpath(provider: str, filename: str, digest: str, used: set[str]) -> str:
    safe_name = sanitize_doc_filename(filename, fallback=f"{provider}_{digest[:12]}.bin")
    candidate = f"{provider}/{safe_name}"
    if candidate.lower() not in used:
        used.add(candidate.lower())
        return candidate
    stem = Path(safe_name).stem
    suffix = Path(safe_name).suffix
    alt = f"{provider}/{stem}_{digest[:8]}{suffix}"
    if alt.lower() not in used:
        used.add(alt.lower())
        return alt
    alt2 = f"{provider}/{stem}_{digest[:16]}{suffix}"
    used.add(alt2.lower())
    return alt2


def export_vault_zip(
    doc_vault: DocumentVault,
    dest_path: Path,
    *,
    provider: str | None = None,
) -> dict[str, Any]:
    """Write a decrypted, human-readable ZIP archive of DocumentVault files + manifest.json."""
    if provider is not None and not _SAFE_PROVIDER_RE.fullmatch(provider):
        raise BackupError(f"Invalid provider filter: {provider!r}")

    docs = doc_vault.list_docs(provider=provider)
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    used_paths: set[str] = set()
    manifest_entries: list[dict[str, Any]] = []
    total_bytes = 0

    fd = os.open(dest_path, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o600)
    os.close(fd)
    # PDFs & exports are already compressed; ZIP_STORED avoids wasting CPU on hundreds of MiB.
    with zipfile.ZipFile(dest_path, mode="w", compression=zipfile.ZIP_STORED) as zf:
        for meta in docs:
            doc_key = str(meta.get("doc_key") or "")
            if not doc_key:
                continue
            found = doc_vault.get(doc_key)
            if found is None:
                continue
            raw_bytes, full_meta = found
            prov = str(full_meta.get("provider") or provider or "unknown")
            digest = str(full_meta.get("sha256") or hashlib.sha256(raw_bytes).hexdigest())
            fname = str(full_meta.get("filename") or f"{prov}_{digest[:12]}.bin")
            rel = _unique_archive_relpath(prov, fname, digest, used_paths)
            zf.writestr(rel, raw_bytes)
            total_bytes += len(raw_bytes)
            manifest_entries.append(
                {
                    "archive_path": rel,
                    "doc_key": doc_key,
                    "provider": prov,
                    "sha256": digest,
                    "filename": fname,
                    "content_type": full_meta.get("content_type"),
                    "size_bytes": len(raw_bytes),
                    "account_external_id": full_meta.get("account_external_id") or "",
                    "captured_at": full_meta.get("captured_at") or "",
                    "metadata": full_meta.get("metadata") or {},
                }
            )
        manifest = {
            "exported_at": datetime.now(UTC).isoformat(),
            "provider_filter": provider,
            "document_count": len(manifest_entries),
            "total_bytes": total_bytes,
            "documents": manifest_entries,
        }
        zf.writestr(
            "manifest.json",
            json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8"),
        )
    os.chmod(dest_path, 0o600)
    return {
        "document_count": len(manifest_entries),
        "total_bytes": total_bytes,
        "provider": provider,
    }


def extract_vault_to_dir(
    doc_vault: DocumentVault,
    out_dir: Path,
    *,
    provider: str | None = None,
) -> dict[str, Any]:
    """Extract all decrypted DocumentVault files into `<out_dir>/<provider>/<filename>`."""
    if provider is not None and not _SAFE_PROVIDER_RE.fullmatch(provider):
        raise BackupError(f"Invalid provider filter: {provider!r}")

    docs = doc_vault.list_docs(provider=provider)
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    used_paths: set[str] = set()
    manifest_entries: list[dict[str, Any]] = []
    total_bytes = 0

    for meta in docs:
        doc_key = str(meta.get("doc_key") or "")
        if not doc_key:
            continue
        found = doc_vault.get(doc_key)
        if found is None:
            continue
        raw_bytes, full_meta = found
        prov = str(full_meta.get("provider") or provider or "unknown")
        if not _SAFE_PROVIDER_RE.fullmatch(prov):
            continue
        digest = str(full_meta.get("sha256") or hashlib.sha256(raw_bytes).hexdigest())
        fname = str(full_meta.get("filename") or f"{prov}_{digest[:12]}.bin")
        rel = _unique_archive_relpath(prov, fname, digest, used_paths)
        target = (out_dir / rel).resolve()
        if not target.is_relative_to(out_dir.resolve()):
            raise BackupError(f"Refusing unsafe extraction path: {rel!r}")
        target.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(target.parent, 0o700)
        fd = os.open(target, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw_bytes)
        total_bytes += len(raw_bytes)
        manifest_entries.append(
            {
                "path": rel,
                "doc_key": doc_key,
                "provider": prov,
                "sha256": digest,
                "filename": fname,
                "content_type": full_meta.get("content_type"),
                "size_bytes": len(raw_bytes),
                "account_external_id": full_meta.get("account_external_id") or "",
                "captured_at": full_meta.get("captured_at") or "",
                "metadata": full_meta.get("metadata") or {},
            }
        )

    manifest = {
        "exported_at": datetime.now(UTC).isoformat(),
        "provider_filter": provider,
        "document_count": len(manifest_entries),
        "total_bytes": total_bytes,
        "documents": manifest_entries,
    }
    manifest_path = out_dir / "manifest.json"
    fd = os.open(manifest_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8"))
    return {
        "document_count": len(manifest_entries),
        "total_bytes": total_bytes,
        "out_dir": str(out_dir),
    }


def _add_tar_bytes(tar: tarfile.TarFile, arcname: str, payload: bytes) -> None:
    info = tarfile.TarInfo(name=arcname)
    info.size = len(payload)
    info.mode = 0o600
    info.mtime = int(datetime.now(UTC).timestamp())
    tar.addfile(info, io.BytesIO(payload))


async def _get_table_columns(conn: AsyncConnection[Any], table: str) -> list[str]:
    cur = await conn.execute(
        """
        SELECT column_name
        FROM information_schema.columns
        WHERE table_schema = 'finance' AND table_name = %s
        ORDER BY ordinal_position ASC
        """,
        (table,),
    )
    rows = await cur.fetchall()
    return [str(r["column_name"] if isinstance(r, dict) else r[0]) for r in rows]


async def export_full_state_archive(
    conn: AsyncConnection[Any],
    dest_path: Path,
    *,
    kv_store: EvidenceKVStore | None = None,
    doc_vault: DocumentVault | None = None,
    fx_cache_dir: Path | None = None,
    secret_vault: SecretVault | None = None,
    include_kv: bool = True,
    include_fx_cache: bool = True,
    include_doc_vault: bool = True,
    include_gmail_pdfs: bool = False,
    include_credentials: bool = False,
) -> dict[str, Any]:
    """Export complete ha-finance state into a portable `.tar.gz` archive (file-backed, low RAM).

    - Postgres `finance.*` tables are exported via psycopg3 COPY in strict FK topological order.
    - `evidence_kv.sqlite` is exported via consistent SQLite online backup.
    - `doc_vault` files are decrypted inside the archive so import re-encrypts under target's key.
    - `secret_vault` namespaces (never `.master.key`) are exported ONLY if
      `include_credentials=True`.
    """
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(dest_path, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o600)
    os.close(fd)

    migrations: list[str] = []
    table_columns: dict[str, list[str]] = {}
    table_counts: dict[str, int] = {}
    included_sections = ["postgres"]
    doc_manifest: list[dict[str, Any]] = []
    fx_files_count = 0
    cred_namespaces: list[str] = []

    with (
        tempfile.TemporaryDirectory(prefix="ha_fin_exp_") as tmp_s,
        tarfile.open(dest_path, mode="w:gz", compresslevel=3) as tar,
    ):
        tmp_dir = Path(tmp_s)

        # 1. Export all 16 Postgres finance.* tables inside one REPEATABLE READ snapshot
        async with conn.transaction():
            await conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            mig_cur = await conn.execute(
                "SELECT version FROM finance.schema_migrations ORDER BY version ASC"
            )
            migrations = [
                str(r["version"] if isinstance(r, dict) else r[0]) for r in await mig_cur.fetchall()
            ]
            for table in BACKUP_TABLES:
                cols = await _get_table_columns(conn, table)
                if not cols:
                    continue
                table_columns[table] = cols
                col_idents = sql.SQL(", ").join(sql.Identifier(c) for c in cols)
                cnt_cur = await conn.execute(
                    sql.SQL("SELECT COUNT(*) FROM finance.{}").format(sql.Identifier(table))
                )
                cnt_row = await cnt_cur.fetchone()
                table_counts[table] = (
                    int(next(iter(cnt_row.values())) if isinstance(cnt_row, dict) else cnt_row[0])
                    if cnt_row is not None
                    else 0
                )

                # Categories has a self-FK (parent_id -> id): export parents before children
                if table == "categories":
                    prefixed_cols = sql.SQL(", ").join(
                        sql.SQL("c.{}").format(sql.Identifier(c)) for c in cols
                    )
                    copy_stmt = sql.SQL(
                        """
                        COPY (
                            WITH RECURSIVE tree AS (
                                SELECT id, 0 AS depth
                                FROM finance.categories
                                WHERE parent_id IS NULL
                                UNION ALL
                                SELECT ch.id, t.depth + 1
                                FROM finance.categories ch
                                JOIN tree t ON ch.parent_id = t.id
                            )
                            SELECT {cols}
                            FROM finance.categories c
                            LEFT JOIN tree t ON t.id = c.id
                            ORDER BY COALESCE(t.depth, 999) ASC, c.id ASC
                        ) TO STDOUT (FORMAT TEXT)
                        """
                    ).format(cols=prefixed_cols)
                else:
                    copy_stmt = sql.SQL("COPY finance.{} ({}) TO STDOUT (FORMAT TEXT)").format(
                        sql.Identifier(table), col_idents
                    )

                dump_file = tmp_dir / f"{table}.copy"
                with dump_file.open("wb") as fh:
                    async with conn.cursor().copy(copy_stmt) as copy:
                        async for chunk in copy:
                            fh.write(bytes(chunk))
                tar.add(dump_file, arcname=f"db/{table}.copy")
                dump_file.unlink(missing_ok=True)

        _add_tar_bytes(
            tar,
            "db/columns.json",
            json.dumps(table_columns, indent=2, sort_keys=True).encode("utf-8"),
        )

        # 2. Consistent SQLite backup of evidence_kv.sqlite
        kv_items_count = 0
        if include_kv and kv_store is not None:
            kv_tmp = tmp_dir / "evidence_kv.sqlite"
            kv_store.snapshot_to(kv_tmp)
            kv_items_count = kv_store.count()
            tar.add(kv_tmp, arcname="evidence_kv.sqlite")
            kv_tmp.unlink(missing_ok=True)
            included_sections.append("evidence_kv")

        # 3. FX cache files
        if include_fx_cache and fx_cache_dir is not None and fx_cache_dir.is_dir():
            for fx_file in sorted(fx_cache_dir.iterdir()):
                if fx_file.is_file() and fx_file.suffix.lower() in _SAFE_FX_EXTS:
                    tar.add(fx_file, arcname=f"fx_cache/{fx_file.name}")
                    fx_files_count += 1
            if fx_files_count:
                included_sections.append("fx_cache")

        # 4. Document Vault (decrypted raw bytes + metadata, re-encrypted on import)
        if include_doc_vault and doc_vault is not None:
            for meta in doc_vault.list_docs():
                prov = str(meta.get("provider") or "")
                if not include_gmail_pdfs and prov == "gmail":
                    continue
                doc_key = str(meta.get("doc_key") or "")
                if not doc_key:
                    continue
                found = doc_vault.get(doc_key)
                if found is None:
                    continue
                raw_bytes, full_meta = found
                digest = str(full_meta.get("sha256") or hashlib.sha256(raw_bytes).hexdigest())
                if not _SAFE_PROVIDER_RE.fullmatch(prov) or not _SHA256_RE.fullmatch(digest):
                    continue
                arcname = f"doc_vault/{prov}/{digest}.bin"
                _add_tar_bytes(tar, arcname, raw_bytes)
                doc_manifest.append(
                    {
                        "archive_path": arcname,
                        "provider": prov,
                        "sha256": digest,
                        "filename": str(full_meta.get("filename") or ""),
                        "content_type": str(
                            full_meta.get("content_type") or "application/octet-stream"
                        ),
                        "account_external_id": str(full_meta.get("account_external_id") or ""),
                        "captured_at": str(full_meta.get("captured_at") or ""),
                        "metadata": full_meta.get("metadata") or {},
                    }
                )
            _add_tar_bytes(
                tar,
                "doc_vault/manifest.json",
                json.dumps(doc_manifest, indent=2, ensure_ascii=False).encode("utf-8"),
            )
            included_sections.append("doc_vault")

        # 5. Optional Credentials Vault (never includes .master.key)
        if include_credentials and secret_vault is not None:
            creds_payload: dict[str, dict[str, Any]] = {}
            for ns in secret_vault.list_namespaces():
                val = secret_vault.get_json(ns)
                if val is not None:
                    creds_payload[ns] = val
                    cred_namespaces.append(ns)
            _add_tar_bytes(
                tar,
                "credentials.json",
                json.dumps(creds_payload, indent=2, ensure_ascii=False).encode("utf-8"),
            )
            included_sections.append("credentials")

        manifest = {
            "format_version": BACKUP_FORMAT_VERSION,
            "exported_at": datetime.now(UTC).isoformat(),
            "schema_migrations": migrations,
            "included_sections": included_sections,
            "table_counts": table_counts,
            "kv_items_count": kv_items_count,
            "fx_files_count": fx_files_count,
            "doc_vault_count": len(doc_manifest),
            "include_gmail_pdfs": bool(include_doc_vault and include_gmail_pdfs),
            "credentials_included": bool(include_credentials and secret_vault is not None),
            "credential_namespaces": cred_namespaces,
        }
        _add_tar_bytes(
            tar,
            "manifest.json",
            json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8"),
        )

    os.chmod(dest_path, 0o600)
    return {
        **manifest,
        "archive_bytes": dest_path.stat().st_size,
    }


def _safe_extract_tar(archive_path: Path, dest_dir: Path) -> None:
    """Safely extract regular files from a .tar.gz archive (blocks traversal, links, bombs)."""
    dest_resolved = dest_dir.resolve()
    total_size = 0
    member_count = 0
    try:
        with tarfile.open(archive_path, mode="r:*") as tar:
            for member in tar.getmembers():
                member_count += 1
                if member_count > _MAX_TAR_MEMBERS:
                    raise BackupError("Backup archive exceeds maximum member limit")
                if member.issym() or member.islnk() or member.isdev():
                    raise BackupError(
                        f"Refusing unsafe link/device entry in backup: {member.name!r}"
                    )
                if not member.isfile():
                    continue
                rel = Path(member.name)
                if rel.is_absolute() or ".." in rel.parts:
                    raise BackupError(f"Refusing unsafe path in backup archive: {member.name!r}")
                total_size += member.size
                if total_size > _MAX_TOTAL_EXTRACT_BYTES:
                    raise BackupError("Backup archive exceeds maximum uncompressed size limit")
                target = (dest_resolved / rel).resolve()
                if not target.is_relative_to(dest_resolved):
                    raise BackupError(f"Refusing path traversal in backup archive: {member.name!r}")
                target.parent.mkdir(parents=True, exist_ok=True)
                extracted = tar.extractfile(member)
                if extracted is None:
                    continue
                with extracted, target.open("wb") as out_fh:
                    while True:
                        buf = extracted.read(256 * 1024)
                        if not buf:
                            break
                        out_fh.write(buf)
                os.chmod(target, 0o600)
    except (tarfile.TarError, OSError) as exc:
        raise BackupError(f"Could not open backup archive: {exc}") from exc


async def import_full_state_archive(
    conn: AsyncConnection[Any],
    archive_path: Path,
    *,
    kv_store: EvidenceKVStore | None = None,
    doc_vault: DocumentVault | None = None,
    fx_cache_dir: Path | None = None,
    secret_vault: SecretVault | None = None,
    restore_credentials: bool = False,
) -> dict[str, Any]:
    """Atomically restore a full-state ha-finance `.tar.gz` archive into this instance."""
    with tempfile.TemporaryDirectory(prefix="ha_fin_imp_") as tmp_s:
        tmp_dir = Path(tmp_s)
        _safe_extract_tar(archive_path, tmp_dir)

        manifest_path = tmp_dir / "manifest.json"
        if not manifest_path.is_file():
            raise BackupError("Backup archive is missing manifest.json")
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise BackupError(f"Corrupt manifest.json: {exc}") from exc
        if (
            not isinstance(manifest, dict)
            or manifest.get("format_version") != BACKUP_FORMAT_VERSION
        ):
            raise BackupError(
                f"Unsupported backup format version: {manifest.get('format_version')!r}"
            )

        cols_path = tmp_dir / "db" / "columns.json"
        if not cols_path.is_file():
            raise BackupError("Backup archive is missing db/columns.json")
        exported_columns = json.loads(cols_path.read_text(encoding="utf-8"))
        if not isinstance(exported_columns, dict):
            raise BackupError("Invalid db/columns.json")

        # Validate every exported table & column against target schema BEFORE truncating anything
        validated_tables: list[tuple[str, list[str], Path]] = []
        for table in BACKUP_TABLES:
            if table not in exported_columns:
                continue
            copy_file = tmp_dir / "db" / f"{table}.copy"
            if not copy_file.is_file():
                continue
            src_cols = exported_columns[table]
            if not isinstance(src_cols, list) or not all(isinstance(c, str) for c in src_cols):
                raise BackupError(f"Invalid column list for table {table!r}")
            target_cols = set(await _get_table_columns(conn, table))
            unknown = [c for c in src_cols if c not in target_cols]
            if unknown:
                raise BackupError(
                    f"Backup table {table!r} has columns not present in target schema: {unknown}. "
                    "Upgrade the target ha-finance instance first."
                )
            validated_tables.append((table, src_cols, copy_file))

        if not validated_tables:
            raise BackupError("Backup archive contains no restorable database tables")

        # 1. Atomic PostgreSQL restore (single transaction: TRUNCATE CASCADE + COPY FROM STDIN)
        restored_counts: dict[str, int] = {}
        async with conn.transaction():
            trunc_targets = sql.SQL(", ").join(
                sql.SQL("finance.{}").format(sql.Identifier(t)) for t in reversed(BACKUP_TABLES)
            )
            await conn.execute(sql.SQL("TRUNCATE TABLE {} CASCADE").format(trunc_targets))

            for table, cols, copy_file in validated_tables:
                if copy_file.stat().st_size == 0:
                    restored_counts[table] = 0
                    continue
                col_idents = sql.SQL(", ").join(sql.Identifier(c) for c in cols)
                copy_stmt = sql.SQL("COPY finance.{} ({}) FROM STDIN (FORMAT TEXT)").format(
                    sql.Identifier(table), col_idents
                )
                async with conn.cursor().copy(copy_stmt) as copy:
                    with copy_file.open("rb") as fh:
                        while True:
                            chunk = fh.read(256 * 1024)
                            if not chunk:
                                break
                            await copy.write(chunk)
                cnt_cur = await conn.execute(
                    sql.SQL("SELECT COUNT(*) FROM finance.{}").format(sql.Identifier(table))
                )
                cnt_row = await cnt_cur.fetchone()
                restored_counts[table] = (
                    int(next(iter(cnt_row.values())) if isinstance(cnt_row, dict) else cnt_row[0])
                    if cnt_row is not None
                    else 0
                )

        # 2. Restore evidence_kv.sqlite (if present in archive)
        kv_items_restored = 0
        kv_src = tmp_dir / "evidence_kv.sqlite"
        if kv_store is not None and kv_src.is_file():
            kv_items_restored = kv_store.restore_from(kv_src)

        # 3. Restore fx_cache (if present)
        fx_restored = 0
        fx_src_dir = tmp_dir / "fx_cache"
        if fx_cache_dir is not None and fx_src_dir.is_dir():
            fx_cache_dir.mkdir(parents=True, exist_ok=True)
            for fx_file in sorted(fx_src_dir.iterdir()):
                if fx_file.is_file() and fx_file.suffix.lower() in _SAFE_FX_EXTS:
                    dst = fx_cache_dir / fx_file.name
                    dst.write_bytes(fx_file.read_bytes())
                    os.chmod(dst, 0o600)
                    fx_restored += 1

        # 4. Restore Document Vault (re-encrypted under target's own master key!)
        docs_restored = 0
        dv_manifest_path = tmp_dir / "doc_vault" / "manifest.json"
        if doc_vault is not None and dv_manifest_path.is_file():
            dv_entries = json.loads(dv_manifest_path.read_text(encoding="utf-8"))
            if not isinstance(dv_entries, list):
                raise BackupError("Invalid doc_vault/manifest.json")
            for entry in dv_entries:
                if not isinstance(entry, dict):
                    continue
                prov = str(entry.get("provider") or "")
                expected_sha = str(entry.get("sha256") or "")
                rel = str(entry.get("archive_path") or "")
                if not _SAFE_PROVIDER_RE.fullmatch(prov) or not _SHA256_RE.fullmatch(expected_sha):
                    continue
                blob_file = (tmp_dir / rel).resolve()
                if not blob_file.is_relative_to(tmp_dir.resolve()) or not blob_file.is_file():
                    continue
                raw_bytes = blob_file.read_bytes()
                if len(raw_bytes) == 0 or len(raw_bytes) > MAX_DOC_BYTES:
                    continue
                if hashlib.sha256(raw_bytes).hexdigest() != expected_sha:
                    raise BackupError(f"Checksum mismatch for vault document {rel!r}")
                doc_vault.put(
                    prov,
                    raw_bytes,
                    filename=str(entry.get("filename") or ""),
                    content_type=str(entry.get("content_type") or "application/octet-stream"),
                    account_external_id=str(entry.get("account_external_id") or ""),
                    metadata=entry.get("metadata")
                    if isinstance(entry.get("metadata"), dict)
                    else None,
                    captured_at=str(entry.get("captured_at") or "") or None,
                )
                docs_restored += 1

        # 5. Optional Credentials Vault restore (re-encrypted under target's own master key!)
        creds_restored: list[str] = []
        creds_path = tmp_dir / "credentials.json"
        if restore_credentials and secret_vault is not None and creds_path.is_file():
            creds_data = json.loads(creds_path.read_text(encoding="utf-8"))
            if not isinstance(creds_data, dict):
                raise BackupError("Invalid credentials.json")
            for ns, payload in creds_data.items():
                if not isinstance(ns, str) or not isinstance(payload, dict):
                    continue
                try:
                    secret_vault.set_json(ns, payload)
                except VaultError as exc:
                    raise BackupError(f"Invalid credential namespace {ns!r}: {exc}") from exc
                creds_restored.append(ns)

    return {
        "tables_restored": len(restored_counts),
        "table_counts": restored_counts,
        "transactions_restored": restored_counts.get("transactions", 0),
        "accounts_restored": restored_counts.get("accounts", 0),
        "kv_items_restored": kv_items_restored,
        "fx_files_restored": fx_restored,
        "docs_restored": docs_restored,
        "credentials_restored": creds_restored,
    }
