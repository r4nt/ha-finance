"""Encrypted local secret vault stored strictly inside /data/vault (mode 0700/0600).

Secrets are never written to Postgres, /config, /share, Git, or logs.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

_NAMESPACE_RE = re.compile(r"^[a-z0-9][a-z0-9_\-]{0,63}$")


class VaultError(RuntimeError):
    """Raised on invalid vault key, namespace, or tampered ciphertext."""


class SecretVault:
    """Authenticated-encryption JSON vault backed by atomic 0600 files in /data/vault."""

    def __init__(self, vault_dir: Path) -> None:
        self._dir = vault_dir
        self._dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self._dir, 0o700)
        self._key_path = self._dir / ".master.key"
        self._fernet = Fernet(self._load_or_create_key())

    def _load_or_create_key(self) -> bytes:
        if self._key_path.is_file():
            os.chmod(self._key_path, 0o600)
            return self._key_path.read_bytes().strip()

        key = Fernet.generate_key()
        self._atomic_write(self._key_path, key)
        return key

    @staticmethod
    def _atomic_write(path: Path, payload: bytes) -> None:
        tmp_path = path.with_suffix(path.suffix + f".tmp.{secrets.token_hex(6)}")
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, path)
            os.chmod(path, 0o600)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

    def _ns_path(self, namespace: str) -> Path:
        if not _NAMESPACE_RE.match(namespace):
            raise VaultError(f"Invalid vault namespace: {namespace!r}")
        return self._dir / f"{namespace}.enc"

    def set_json(self, namespace: str, data: dict[str, Any]) -> None:
        raw = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
        token = self._fernet.encrypt(raw)
        self._atomic_write(self._ns_path(namespace), token)

    def get_json(self, namespace: str) -> dict[str, Any] | None:
        path = self._ns_path(namespace)
        if not path.is_file():
            return None
        try:
            raw = self._fernet.decrypt(path.read_bytes())
        except InvalidToken as exc:
            raise VaultError(f"Failed to decrypt vault namespace {namespace!r}") from exc
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise VaultError(f"Vault namespace {namespace!r} does not contain a JSON object")
        return parsed

    def get_mtime_ns(self, namespace: str) -> int | None:
        path = self._ns_path(namespace)
        return path.stat().st_mtime_ns if path.is_file() else None


class AgentTokenManager:
    """Generates, rotates, and verifies the scoped AGENT_TOKEN with in-memory hash caching."""

    NAMESPACE = "agent_token"

    def __init__(self, vault: SecretVault) -> None:
        self._vault = vault
        self._cached_mtime_ns: int | None = None
        self._cached_record: dict[str, Any] | None = None

    def _load_record(self) -> dict[str, Any] | None:
        mtime = self._vault.get_mtime_ns(self.NAMESPACE)
        if mtime is None:
            self._cached_mtime_ns = None
            self._cached_record = None
            return None
        if self._cached_record is not None and self._cached_mtime_ns == mtime:
            return self._cached_record
        rec = self._vault.get_json(self.NAMESPACE)
        self._cached_record = rec
        self._cached_mtime_ns = mtime
        return rec

    def is_configured(self) -> bool:
        record = self._load_record()
        return bool(record and record.get("hash") and record.get("salt"))

    def rotate_token(self) -> str:
        """Create a fresh AGENT_TOKEN, persist only its salted hash, and return plaintext once."""
        plaintext = f"haf_{secrets.token_urlsafe(36)}"
        salt = secrets.token_hex(16)
        digest = self._hash(plaintext, salt)
        record = {
            "salt": salt,
            "hash": digest,
            "prefix": plaintext[:10],
        }
        self._vault.set_json(self.NAMESPACE, record)
        self._cached_record = record
        self._cached_mtime_ns = self._vault.get_mtime_ns(self.NAMESPACE)
        return plaintext

    def get_token_prefix(self) -> str | None:
        record = self._load_record()
        if not record:
            return None
        prefix = record.get("prefix")
        return str(prefix) if prefix else None

    def verify(self, candidate: str) -> bool:
        if not candidate:
            return False
        record = self._load_record()
        if not record or "salt" not in record or "hash" not in record:
            return False
        expected = str(record["hash"])
        actual = self._hash(candidate, str(record["salt"]))
        return hmac.compare_digest(actual, expected)

    @staticmethod
    def _hash(token: str, salt: str) -> str:
        return hashlib.sha256(f"{salt}:{token}".encode()).hexdigest()
