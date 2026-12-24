"""Authentication guards and header validators for Ingress UI (:8099) and Agent API (:8080)."""

from __future__ import annotations

import re

from fastapi import HTTPException, Request, status
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse, Response

from app.config import Settings
from app.security.vault import AgentTokenManager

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


def ensure_same_origin_post(request: Request) -> None:
    """Reject cross-site browser POSTs via Sec-Fetch-Site (protects dev_mode & defense-in-depth)."""
    fetch_site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
    if fetch_site == "cross-site":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-site POST requests are forbidden",
        )
