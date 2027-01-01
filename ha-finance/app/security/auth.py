"""Authentication guards and header validators for Ingress UI (:8099) and Agent API (:8080)."""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
from urllib.parse import urlparse

from fastapi import HTTPException, Request, status
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse, Response

from app.config import Settings
from app.security.vault import AgentTokenManager

logger = logging.getLogger(__name__)
HA_INGRESS_PROXY_IP = "172.30.32.2"
_SAFE_INGRESS_PATH_RE = re.compile(r"^/[A-Za-z0-9/_\-]+$")


def extract_bearer_token(authorization_header: str | None) -> str | None:
    if not authorization_header:
        return None
    parts = authorization_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    return parts[1].strip() or None


def sanitize_ingress_base_path(raw: str | None) -> str:
    """Validate X-Ingress-Path to prevent open redirects or form action hijacking."""
    if not raw:
        return ""
    cleaned = raw.strip().rstrip("/")
    if not cleaned or "//" in cleaned or ".." in cleaned:
        return ""
    if not _SAFE_INGRESS_PATH_RE.match(cleaned):
        return ""
    return cleaned


class AgentBearerAuthMiddleware(BaseHTTPMiddleware):
    """Protects the entire :8080 Agent ASGI app (REST + MCP), allowing only /health unauthed."""

    def __init__(self, app, token_manager: AgentTokenManager) -> None:  # type: ignore[no-untyped-def]
        super().__init__(app)
        self._token_manager = token_manager

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.url.path == "/health":
            return await call_next(request)

        token = extract_bearer_token(request.headers.get("Authorization"))
        if not token or not self._token_manager.verify(token):
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Valid Bearer AGENT_TOKEN required"},
            )
        return await call_next(request)


def ensure_ingress_origin(request: Request, settings: Settings) -> None:
    """Enforce that Ingress routes accept requests only from HA Ingress proxy (or dev mode)."""
    if settings.dev_mode:
        return
    client_host = request.client.host if request.client else ""
    if client_host != HA_INGRESS_PROXY_IP:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin UI is accessible only via Home Assistant Ingress",
        )


def _normalize_hostport(raw: str, *, default_port: int | None = None) -> str | None:
    text = raw.strip().lower()
    if not text:
        return None
    parsed = urlparse(f"http://{text}")
    if not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    if port is None or port == default_port:
        return host
    return f"{host}:{port}"


def _origin_scheme_hostport(origin: str) -> tuple[str, str] | None:
    parsed = urlparse(origin.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    default_port = 443 if parsed.scheme == "https" else 80
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    hp = host if (port is None or port == default_port) else f"{host}:{port}"
    return parsed.scheme, hp


def _allowed_hosts(request: Request, *, default_port: int) -> set[str]:
    hosts: set[str] = set()
    for hdr in (request.headers.get("Host"), request.headers.get("X-Forwarded-Host")):
        if hdr:
            first = hdr.split(",", 1)[0].strip()
            norm = _normalize_hostport(first, default_port=default_port)
            if norm:
                hosts.add(norm)
    return hosts


def _referer_matches_same_origin(request: Request) -> bool:
    """Validate same-origin Referer (+ X-Ingress-Path prefix when present) for WebKit/HA apps."""
    referer = (request.headers.get("Referer") or "").strip()
    if not referer:
        return False
    parsed_ref = _origin_scheme_hostport(referer)
    if parsed_ref is None:
        return False
    ref_scheme, ref_hp = parsed_ref
    default_port = 443 if ref_scheme == "https" else 80
    if ref_hp not in _allowed_hosts(request, default_port=default_port):
        return False
    ingress_base = sanitize_ingress_base_path(request.headers.get("X-Ingress-Path"))
    if ingress_base:
        ref_path = urlparse(referer).path or ""
        if ref_path != ingress_base and not ref_path.startswith(f"{ingress_base}/"):
            return False
    return True


def make_csrf_token(secret: bytes, ingress_path: str) -> str:
    """Derive a per-process, per-Ingress-session HMAC CSRF token (never stored in cookies)."""
    msg = f"ha-finance-csrf:{ingress_path}".encode()
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()[:32]


def _extract_csrf_token(request: Request) -> str:
    header_tok = (request.headers.get("X-CSRF-Token") or "").strip()
    if header_tok:
        return header_tok
    if "query_string" in request.scope:
        return (request.query_params.get("_csrf") or "").strip()
    return ""


def verify_csrf_token(request: Request, secret: bytes) -> bool:
    """Verify X-CSRF-Token header or ?_csrf= query parameter against current X-Ingress-Path."""
    candidate = _extract_csrf_token(request)
    if not candidate:
        return False
    ingress_base = sanitize_ingress_base_path(request.headers.get("X-Ingress-Path"))
    expected = make_csrf_token(secret, ingress_base)
    return hmac.compare_digest(candidate, expected)


def ensure_same_origin_post(request: Request, *, csrf_secret: bytes | None = None) -> None:
    """Reject cross-origin / same-site / headerless browser POSTs while preserving HA Ingress.

    - If Sec-Fetch-Site is present: allow ONLY exact 'same-origin' (unforgeable Fetch Metadata;
      handles privacy extensions or no-referrer policies that send Origin: null).
    - If Sec-Fetch-Site is absent (e.g. non-HTTPS LAN HA OS or iOS/Safari WKWebView):
      * Non-null Origin: must match Host or X-Forwarded-Host (never overridden by CSRF token).
      * Opaque Origin ('null') or missing Origin: allow if a valid server-signed CSRF token
        (X-CSRF-Token or ?_csrf= bound to X-Ingress-Path) is present OR if Referer matches Host
        or X-Forwarded-Host (+ X-Ingress-Path prefix when set).
    - Otherwise fail closed (403).
    """
    fetch_site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
    if fetch_site:
        if fetch_site != "same-origin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-origin POST requests are forbidden",
            )
        return

    origin = (request.headers.get("Origin") or "").strip()
    if origin:
        if origin.lower() == "null":
            if (csrf_secret and verify_csrf_token(request, csrf_secret)) or (
                _referer_matches_same_origin(request)
            ):
                return
            logger.warning(
                "Blocked opaque-Origin POST on %s (has_referer=%s, has_x_fwd_host=%s, "
                "has_ingress_path=%s, has_csrf=%s)",
                request.url.path,
                bool(request.headers.get("Referer")),
                bool(request.headers.get("X-Forwarded-Host")),
                bool(request.headers.get("X-Ingress-Path")),
                bool(_extract_csrf_token(request)),
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Opaque Origin POST requests are forbidden",
            )
        parsed_origin = _origin_scheme_hostport(origin)
        if parsed_origin is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Origin mismatch on POST request",
            )
        origin_scheme, origin_hp = parsed_origin
        default_port = 443 if origin_scheme == "https" else 80
        if origin_hp not in _allowed_hosts(request, default_port=default_port):
            if csrf_secret and verify_csrf_token(request, csrf_secret):
                return
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Origin mismatch on POST request",
            )
        return

    if (csrf_secret and verify_csrf_token(request, csrf_secret)) or (
        _referer_matches_same_origin(request)
    ):
        return

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Missing Origin or Sec-Fetch-Site header on POST request",
    )
