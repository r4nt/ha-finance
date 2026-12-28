"""Pluggable read-only FinancialConnector protocol, HTTP guard, and shared vault/OAuth helpers."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any, Protocol, runtime_checkable
from urllib.parse import parse_qs, urlencode, urlparse

import httpx
from fastapi import APIRouter, Request, status
from fastapi.responses import RedirectResponse

from app.domain.models import (
    AuthStatus,
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalBrokerageEvent,
    CanonicalTransaction,
    PositionSnapshot,
)
from app.security.auth import sanitize_ingress_base_path
from app.security.vault import SecretVault

ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9_\-]{0,47}$")
ATTENDED_PSU_IP: ContextVar[str | None] = ContextVar("attended_psu_ip", default=None)
_HA_INGRESS_PROXY_IP = "172.30.32.2"
PLACEHOLDER_TX_IDS = frozenset(
    {"", "NOTPROVIDED", "NONREF", "NOREF", "NONE", "N/A", "NA", "NULL", "0", "-"}
)


class ConnectorError(RuntimeError):
    """Base error for connector configuration, auth, or protocol failures."""


class ConnectorAuthRequiredError(ConnectorError):
    """Raised when bank consent/SCA/PIN re-authorization is required."""


class WriteMethodBlockedError(PermissionError):
    """Raised if any connector attempts a non-allowlisted mutating request or HBCI segment."""


def _safe_url(url: httpx.URL) -> str:
    return f"{url.scheme}://{url.host}{url.path}"


def _https_443_origin(url: httpx.URL) -> tuple[str, str, int]:
    scheme, host = url.scheme.lower(), (url.host or "").lower()
    if scheme != "https" or not host:
        raise WriteMethodBlockedError(
            f"Only https:// endpoints with a host are permitted: {_safe_url(url)}"
        )
    if url.userinfo:
        raise WriteMethodBlockedError(f"URL userinfo blocked: {_safe_url(url)}")
    port = 443 if url.port is None else int(url.port)
    if port != 443:
        raise WriteMethodBlockedError(f"Non-443 HTTPS port blocked: {port}")
    return (scheme, host, port)


def readonly_http_client(
    *,
    base_url: str = "",
    allowed_post_urls: Iterable[str] = (),
    allowed_patch_urls: Iterable[str] = (),
    allowed_delete_urls: Iterable[str] = (),
    allowed_hosts: Iterable[str] = (),
    timeout: float = 30.0,
) -> httpx.AsyncClient:
    """Return an httpx.AsyncClient enforcing HTTPS:443, GET-only + exact auth allowlists."""
    host_allowlist = {("https", h.strip().lower(), 443) for h in allowed_hosts if h.strip()}
    allowed_targets: dict[str, set[tuple[str, str, int, str]]] = {
        "POST": set(),
        "PATCH": set(),
        "DELETE": set(),
    }
    base = httpx.URL(base_url) if base_url else None
    if base is not None:
        host_allowlist.add(_https_443_origin(base))

    for method, urls in (
        ("POST", allowed_post_urls),
        ("PATCH", allowed_patch_urls),
        ("DELETE", allowed_delete_urls),
    ):
        for target in urls:
            resolved = (
                base.join(target) if (base and not target.startswith("http")) else httpx.URL(target)
            )
            origin = _https_443_origin(resolved)
            host_allowlist.add(origin)
            raw_target = resolved.raw_path.split(b"?", 1)[0].decode("ascii")
            allowed_targets[method].add((*origin, raw_target))

    if not host_allowlist:
        raise ValueError("readonly_http_client requires at least one allowed host or base_url")

    async def _enforce_readonly(request: httpx.Request) -> None:
        try:
            raw_path_only = request.url.raw_path.split(b"?", 1)[0].decode("ascii")
        except UnicodeDecodeError as exc:
            raise WriteMethodBlockedError("Non-ASCII path blocked") from exc
        raw_lower = raw_path_only.lower()
        if ".." in raw_lower or "%2e" in raw_lower:
            raise WriteMethodBlockedError(f"Path traversal blocked: {_safe_url(request.url)}")
        origin = _https_443_origin(request.url)
        if origin not in host_allowlist:
            raise WriteMethodBlockedError(f"Unexpected host blocked: {request.url.host}")
        if request.method == "GET":
            return
        if (
            request.method in allowed_targets
            and not request.url.query
            and (*origin, raw_path_only) in allowed_targets[request.method]
        ):
            return
        raise WriteMethodBlockedError(
            f"{request.method} to {_safe_url(request.url)} blocked by readonly_http_client"
        )

    return httpx.AsyncClient(
        base_url=base_url,
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        event_hooks={"request": [_enforce_readonly]},
    )


def parse_finite_decimal(raw: object) -> Decimal | None:
    """Parse a scalar value into a finite Decimal, returning None for empty/invalid inputs."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, Decimal):
        return raw if raw.is_finite() else None
    text = str(raw).strip()
    if not text:
        return None
    try:
        dec = Decimal(text)
    except InvalidOperation:
        return None
    return dec if dec.is_finite() else None


def parse_iso_utc(raw: object) -> datetime | None:
    """Parse an ISO-8601 string into a UTC-aware datetime, returning None on invalid input."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw.strip())
    except ValueError:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def validate_https_url(url: str, *, allow_query: bool = False, max_len: int = 4096) -> str:
    """Validate a strict HTTPS:443 URL with no userinfo, whitespace, or control chars."""
    cleaned = url.strip()
    if (
        not cleaned
        or len(cleaned) > max_len
        or any(ch.isspace() or not ch.isprintable() for ch in cleaned)
    ):
        raise ValueError("URL contains invalid characters or exceeds maximum length")
    parsed = urlparse(cleaned)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("URL has an invalid port") from exc
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
    ):
        raise ValueError("URL must be a valid https:// endpoint on port 443 without userinfo")
    if not allow_query and (parsed.query or parsed.fragment or "?" in cleaned or "#" in cleaned):
        raise ValueError("Redirect URL must not contain query parameters or fragments")
    return cleaned


def extract_oauth_code_and_state(callback_input: str) -> tuple[str, str | None, bool]:
    """Parse raw code or pasted callback URL; returns (code, state, was_url)."""
    text = callback_input.strip()
    if not text or any(ch.isspace() or not ch.isprintable() for ch in text):
        raise ValueError("Authorization code cannot be empty or contain control characters")
    if text.startswith(("http://", "https://")):
        params = parse_qs(urlparse(text).query, keep_blank_values=True)
        codes, states = params.get("code"), params.get("state")
        if not codes or len(codes) != 1 or not codes[0]:
            raise ValueError("Callback URL must contain a single non-empty 'code' parameter")
        if states is not None and (len(states) != 1 or not states[0]):
            raise ValueError("Callback URL contains invalid or duplicate 'state' parameter")
        code = codes[0]
        state = states[0] if states else None
        if len(code) > 2048 or (state is not None and len(state) > 2048):
            raise ValueError("Callback parameter exceeds maximum length")
        return code, state, True
    if len(text) > 2048:
        raise ValueError("Authorization code exceeds maximum length")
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
        created = parse_iso_utc(item.get("created_at"))
        if created is not None and created >= cutoff:
            fresh[key] = item
    if len(fresh) != len(raw):
        vault.set_json(namespace, fresh)
    return fresh


def latest_pending_oauth(
    vault: SecretVault, namespace: str, ttl: timedelta
) -> dict[str, Any] | None:
    """Return the newest unexpired pending OAuth flow carrying a valid https:// URL."""
    pending = load_fresh_vault_map(vault, namespace, ttl)
    for item in sorted(pending.values(), key=lambda x: str(x.get("created_at", "")), reverse=True):
        raw_url = str(item.get("url") or "")
        try:
            validate_https_url(raw_url, allow_query=True)
        except ValueError:
            continue
        return item
    return None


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


@runtime_checkable
class BrokerageConnector(Protocol):
    """Optional extension implemented by brokerage connectors (holdings + security/tax events)."""

    async def fetch_positions(self) -> list[PositionSnapshot]: ...
    async def fetch_brokerage_events(
        self, *, account_external_id: str, date_from: date, date_to: date
    ) -> list[CanonicalBrokerageEvent]: ...


def clean_banner(text: object | None) -> str | None:
    if text is None:
        return None
    cleaned = " ".join(str(text).replace("\r", " ").replace("\n", " ").split())[:240]
    return cleaned or None


def extract_attended_psu_ip(request: Request) -> str | None:
    """Return a validated client IP for attended PSD2 requests (ignoring spoofed XFF)."""
    peer = request.client.host if request.client else ""
    candidates: list[str] = []
    if peer == _HA_INGRESS_PROXY_IP:
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            candidates.append(xff.split(",", 1)[0].strip())
    if peer:
        candidates.append(peer.strip())
    for raw in candidates:
        try:
            return str(ipaddress.ip_address(raw))
        except ValueError:
            continue
    return None


def ingress_redirect(
    request: Request, path: str, *, msg: str | None = None, err: str | None = None
) -> RedirectResponse:
    base = sanitize_ingress_base_path(request.headers.get("X-Ingress-Path"))
    params: dict[str, str] = {}
    if clean_msg := clean_banner(msg):
        params["msg"] = clean_msg
    if clean_err := clean_banner(err):
        params["err"] = clean_err
    qs = f"?{urlencode(params)}" if params else ""
    return RedirectResponse(url=f"{base}{path}{qs}", status_code=status.HTTP_303_SEE_OTHER)


@dataclass(frozen=True)
class ReauthPlugin:
    """Self-contained Ingress UI plugin exported by each connector subdir."""

    provider_name: str
    card_template: str
    router: APIRouter
    card_context: Callable[[], dict[str, Any]]
