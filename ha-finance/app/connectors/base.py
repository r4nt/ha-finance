"""Pluggable read-only FinancialConnector protocol, HTTP request hook guard, and OAuth helpers."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import date
from typing import Protocol, runtime_checkable
from urllib.parse import parse_qs, urlparse

import httpx

from app.domain.models import (
    AuthStatus,
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalTransaction,
)


class WriteMethodBlockedError(PermissionError):
    """Raised if any connector ever attempts a non-allowlisted mutating HTTP request."""


def readonly_http_client(
    *,
    base_url: str = "",
    allowed_post_urls: Iterable[str] = (),
    allowed_hosts: Iterable[str] = (),
    timeout: float = 30.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> httpx.AsyncClient:
    """Return an httpx.AsyncClient enforcing GET-only + exact normalized POST allowlist."""
    host_allowlist: set[str] = {h.lower() for h in allowed_hosts}
    allowed_targets: set[tuple[str, str]] = set()
    base = httpx.URL(base_url) if base_url else None
    if base and base.host:
        host_allowlist.add(base.host.lower())

    for target in allowed_post_urls:
        resolved = (
            base.join(target) if (base and not target.startswith("http")) else httpx.URL(target)
        )
        allowed_targets.add((resolved.host.lower(), resolved.path))
        if resolved.host:
            host_allowlist.add(resolved.host.lower())

    async def _enforce_readonly(request: httpx.Request) -> None:
        raw_path = request.url.raw_path.decode("ascii", errors="ignore").lower()
        if ".." in raw_path or "%2e" in raw_path:
            raise WriteMethodBlockedError(f"Path traversal blocked: {request.url}")
        if host_allowlist and request.url.host.lower() not in host_allowlist:
            raise WriteMethodBlockedError(f"Unexpected host blocked: {request.url.host}")
        if request.method == "GET":
            return
        if request.method == "POST":
            key = (request.url.host.lower(), request.url.path)
            if key in allowed_targets:
                return
        raise WriteMethodBlockedError(
            f"{request.method} to {request.url} blocked by readonly_http_client allowlist"
        )

    return httpx.AsyncClient(
        base_url=base_url,
        timeout=timeout,
        transport=transport,
        follow_redirects=False,
        event_hooks={"request": [_enforce_readonly]},
    )


def extract_oauth_code_and_state(callback_input: str) -> tuple[str, str | None, bool]:
    """Parse raw code or pasted callback URL; returns (code, state, was_url)."""
    text = callback_input.strip()
    if text.startswith(("http://", "https://")):
        parsed = urlparse(text)
        params = parse_qs(parsed.query)
        codes = params.get("code")
        states = params.get("state")
        if not codes or not codes[0]:
            raise ValueError("Callback URL does not contain a 'code' query parameter")
        return codes[0], (states[0] if states else None), True
    if not text:
        raise ValueError("Authorization code cannot be empty")
    return text, None, False


@runtime_checkable
class FinancialConnector(Protocol):
    """Pluggable strictly read-only connector contract implemented by every provider."""

    provider_name: str

    async def auth_status(self) -> list[AuthStatus]:
        """Return current authentication / consent health for all configured connections."""
        ...

    async def fetch_accounts(self) -> list[CanonicalAccount]:
        """Return normalized accounts using stable external IDs (e.g. IBAN)."""
        ...

    async def fetch_balances(self) -> list[BalanceSnapshot]:
        """Return point-in-time account balances."""
        ...

    async def fetch_transactions(
        self,
        *,
        account_external_id: str,
        date_from: date,
        date_to: date,
    ) -> list[CanonicalTransaction]:
        """Return normalized booked transactions in the inclusive date window."""
        ...
