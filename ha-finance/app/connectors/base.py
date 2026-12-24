"""Pluggable read-only FinancialConnector protocol, HTTP guard, and shared vault/OAuth helpers."""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import UTC, date, datetime, timedelta
from typing import Any, Protocol, runtime_checkable
from urllib.parse import parse_qs, urlparse

import httpx

from app.domain.models import AuthStatus, BalanceSnapshot, CanonicalAccount, CanonicalTransaction
from app.security.vault import SecretVault

ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9_\-]{0,47}$")
PLACEHOLDER_TX_IDS = frozenset(
    {"", "NOTPROVIDED", "NONREF", "NOREF", "NONE", "N/A", "NA", "NULL", "0", "-"}
)


class ConnectorError(RuntimeError):
    """Base error for connector configuration, auth, or protocol failures."""


class ConnectorAuthRequiredError(ConnectorError):
    """Raised when bank consent/SCA/PIN re-authorization is required."""


class WriteMethodBlockedError(PermissionError):
    """Raised if any connector attempts a non-allowlisted mutating request or HBCI segment."""


def _https_443_origin(url: httpx.URL) -> tuple[str, str, int]:
    scheme, host = url.scheme.lower(), (url.host or "").lower()
    if scheme != "https" or not host:
        raise WriteMethodBlockedError(f"Only https:// endpoints with a host are permitted: {url}")
    port = 443 if url.port is None else int(url.port)
    if port != 443:
        raise WriteMethodBlockedError(f"Non-443 HTTPS port blocked: {port}")
    return (scheme, host, port)


def readonly_http_client(
    *,
    base_url: str = "",
    allowed_post_urls: Iterable[str] = (),
    allowed_hosts: Iterable[str] = (),
    timeout: float = 30.0,
) -> httpx.AsyncClient:
    """Return an httpx.AsyncClient enforcing HTTPS:443, GET-only + exact POST allowlist."""
    host_allowlist = {("https", h.strip().lower(), 443) for h in allowed_hosts if h.strip()}
    allowed_targets: set[tuple[str, str, int, str]] = set()
    base = httpx.URL(base_url) if base_url else None
    if base is not None:
        host_allowlist.add(_https_443_origin(base))

    for target in allowed_post_urls:
        resolved = (
            base.join(target) if (base and not target.startswith("http")) else httpx.URL(target)
        )
        origin = _https_443_origin(resolved)
        host_allowlist.add(origin)
        allowed_targets.add((*origin, resolved.path))

    if not host_allowlist:
        raise ValueError("readonly_http_client requires at least one allowed host or base_url")

    async def _enforce_readonly(request: httpx.Request) -> None:
        raw_path = request.url.raw_path.decode("ascii", errors="ignore").lower()
        if ".." in raw_path or "%2e" in raw_path:
            raise WriteMethodBlockedError(f"Path traversal blocked: {request.url}")
        origin = _https_443_origin(request.url)
        if origin not in host_allowlist:
            raise WriteMethodBlockedError(f"Unexpected host blocked: {request.url.host}")
        if request.method == "GET":
            return
        if request.method == "POST" and (*origin, request.url.path) in allowed_targets:
            return
        raise WriteMethodBlockedError(
            f"{request.method} to {request.url} blocked by readonly_http_client allowlist"
        )

    return httpx.AsyncClient(
        base_url=base_url,
        timeout=timeout,
        follow_redirects=False,
        event_hooks={"request": [_enforce_readonly]},
    )


def extract_oauth_code_and_state(callback_input: str) -> tuple[str, str | None, bool]:
    """Parse raw code or pasted callback URL; returns (code, state, was_url)."""
    text = callback_input.strip()
    if text.startswith(("http://", "https://")):
        params = parse_qs(urlparse(text).query)
        codes, states = params.get("code"), params.get("state")
        if not codes or not codes[0]:
            raise ValueError("Callback URL does not contain a 'code' query parameter")
        return codes[0], (states[0] if states else None), True
    if not text:
        raise ValueError("Authorization code cannot be empty")
    return text, None, False


def load_fresh_vault_map(
    vault: SecretVault, namespace: str, ttl: timedelta
) -> dict[str, dict[str, Any]]:
    """Load a vault JSON map of timestamped pending flows and prune entries older than ttl."""
    raw = dict(vault.get_json(namespace) or {})
    cutoff = datetime.now(UTC) - ttl
    fresh: dict[str, dict[str, Any]] = {}
    for key, item in raw.items():
        if not isinstance(item, dict):
            continue
        try:
            created = datetime.fromisoformat(str(item.get("created_at", "")))
            if created.tzinfo is None:
                created = created.replace(tzinfo=UTC)
            if created >= cutoff:
                fresh[key] = item
        except ValueError:
            continue
    if len(fresh) != len(raw):
        vault.set_json(namespace, fresh)
    return fresh


@runtime_checkable
class FinancialConnector(Protocol):
    """Pluggable strictly read-only connector contract."""

    provider_name: str

    async def auth_status(self) -> list[AuthStatus]: ...
    async def fetch_accounts(self) -> list[CanonicalAccount]: ...
    async def fetch_balances(self) -> list[BalanceSnapshot]: ...
    async def fetch_transactions(
        self, *, account_external_id: str, date_from: date, date_to: date
    ) -> list[CanonicalTransaction]: ...
