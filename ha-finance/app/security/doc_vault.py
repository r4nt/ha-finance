"""Encrypted content-addressed Document Vault stored strictly inside /data/doc_vault (0700/0600).

Archives raw downloaded statements (Trade Republic PDFs, Gmail invoice PDFs, Schwab JSON/XLSX
exports, and manually uploaded statement PDFs) encrypted with SecretVault's master Fernet key so
deterministic parsers can be improved and re-run locally without re-downloading.
Never exposed to the :8080 Agent API.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.security.vault import SecretVault, VaultError

MAX_DOC_BYTES = 15 * 1024 * 1024
_PROVIDER_RE = re.compile(r"\A[a-z0-9_]{1,32}\Z")
_DOC_KEY_RE = re.compile(r"\Adoc:([a-z0-9_]{1,32}):([0-9a-f]{64})\Z")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._\- ]+")


def sanitize_doc_filename(raw: str, *, fallback: str = "document.bin") -> str:
    base = Path(raw.replace("\\", "/")).name.strip()
    cleaned = _SAFE_FILENAME_RE.sub("_", base).strip(". ")[:120]
    return cleaned or fallback


def parse_doc_key(doc_key: str) -> tuple[str, str]:
    m = _DOC_KEY_RE.fullmatch(doc_key.strip())
    if not m:
        raise VaultError(f"Invalid document vault key: {doc_key!r}")
    return m.group(1), m.group(2)


class DocumentVault:
    """Content-addressed, Fernet-encrypted raw document archive under /data/doc_vault."""

    def __init__(self, doc_dir: Path, secret_vault: SecretVault) -> None:
        self._dir = doc_dir
        self._secret_vault = secret_vault
        self._dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self._dir, 0o700)

    def _provider_dir(self, provider: str) -> Path:
        if not _PROVIDER_RE.fullmatch(provider):
            raise VaultError(f"Invalid document vault provider: {provider!r}")
        pdir = self._dir / provider
        pdir.mkdir(parents=True, exist_ok=True)
        os.chmod(pdir, 0o700)
        return pdir

    def put(
        self,
        provider: str,
        raw_bytes: bytes,
        *,
        filename: str = "",
        content_type: str = "application/octet-stream",
        account_external_id: str = "",
        metadata: dict[str, Any] | None = None,
        captured_at: str | None = None,
    ) -> str:
        """Encrypt and archive raw document bytes; returns content-addressed doc_key."""
        if not raw_bytes or len(raw_bytes) > MAX_DOC_BYTES:
            raise VaultError(f"Document size must be 1..{MAX_DOC_BYTES} bytes")
        pdir = self._provider_dir(provider)
        digest = hashlib.sha256(raw_bytes).hexdigest()
        doc_key = f"doc:{provider}:{digest}"
        blob_path = pdir / f"{digest}.blob.enc"
        meta_path = pdir / f"{digest}.meta.enc"

        if not blob_path.is_file():
            SecretVault._atomic_write(blob_path, self._secret_vault.encrypt_bytes(raw_bytes))

        existing_meta: dict[str, Any] = {}
        if meta_path.is_file():
            try:
                raw_m = self._secret_vault.decrypt_bytes(meta_path.read_bytes())
                parsed = json.loads(raw_m.decode("utf-8"))
                if isinstance(parsed, dict):
                    existing_meta = parsed
            except (VaultError, ValueError):
                existing_meta = {}

        ext = ".pdf" if raw_bytes.startswith(b"%PDF-") else ".bin"
        safe_name = sanitize_doc_filename(filename, fallback=f"{provider}_{digest[:12]}{ext}")
        merged_extra = {**(existing_meta.get("metadata") or {}), **(metadata or {})}
        incoming_ct = (content_type or "").split(";", 1)[0].strip()
        existing_ct = str(existing_meta.get("content_type") or "")
        final_ct = (
            existing_ct
            if existing_ct and incoming_ct in {"", "application/octet-stream"}
            else (incoming_ct or existing_ct or "application/octet-stream")
        )
        meta = {
            "doc_key": doc_key,
            "provider": provider,
            "sha256": digest,
            "filename": existing_meta.get("filename") or safe_name,
            "content_type": final_ct,
            "size_bytes": len(raw_bytes),
            "account_external_id": account_external_id
            or str(existing_meta.get("account_external_id") or ""),
            "captured_at": (
                existing_meta.get("captured_at") or captured_at or datetime.now(UTC).isoformat()
            ),
            "metadata": merged_extra,
        }
        meta_bytes = json.dumps(meta, separators=(",", ":"), sort_keys=True).encode("utf-8")
        SecretVault._atomic_write(meta_path, self._secret_vault.encrypt_bytes(meta_bytes))
        return doc_key

    def get(self, doc_key: str) -> tuple[bytes, dict[str, Any]] | None:
        provider, digest = parse_doc_key(doc_key)
        pdir = self._dir / provider
        blob_path = pdir / f"{digest}.blob.enc"
        meta_path = pdir / f"{digest}.meta.enc"
        if not blob_path.is_file():
            return None
        raw_bytes = self._secret_vault.decrypt_bytes(blob_path.read_bytes())
        meta: dict[str, Any] = {
            "doc_key": doc_key,
            "provider": provider,
            "sha256": digest,
            "filename": f"{provider}_{digest[:12]}.bin",
            "content_type": "application/octet-stream",
            "size_bytes": len(raw_bytes),
            "account_external_id": "",
            "captured_at": "",
            "metadata": {},
        }
        if meta_path.is_file():
            decoded = json.loads(self._secret_vault.decrypt_bytes(meta_path.read_bytes()).decode())
            if isinstance(decoded, dict):
                meta.update(decoded)
        return raw_bytes, meta

    def list_docs(self, provider: str | None = None) -> list[dict[str, Any]]:
        if provider is not None and not _PROVIDER_RE.fullmatch(provider):
            raise VaultError(f"Invalid document vault provider: {provider!r}")
        dirs = (
            [self._dir / provider]
            if provider is not None
            else [d for d in sorted(self._dir.iterdir()) if d.is_dir()]
        )
        items: list[dict[str, Any]] = []
        for pdir in dirs:
            if not pdir.is_dir():
                continue
            for meta_path in pdir.glob("*.meta.enc"):
                try:
                    raw_m = self._secret_vault.decrypt_bytes(meta_path.read_bytes())
                    parsed = json.loads(raw_m.decode("utf-8"))
                    if isinstance(parsed, dict) and parsed.get("doc_key"):
                        items.append(parsed)
                except (VaultError, ValueError, OSError):
                    continue
        items.sort(key=lambda x: str(x.get("captured_at") or ""), reverse=True)
        return items

    def count(self, provider: str | None = None) -> int:
        if provider is not None and not _PROVIDER_RE.fullmatch(provider):
            return 0
        dirs = (
            [self._dir / provider]
            if provider is not None
            else [d for d in self._dir.iterdir() if d.is_dir()]
        )
        return sum(sum(1 for _ in d.glob("*.blob.enc")) for d in dirs if d.is_dir())
