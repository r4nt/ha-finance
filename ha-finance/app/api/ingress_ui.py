"""Isolated Home Assistant Ingress Admin & Re-Auth UI (:8099, Jinja2 server-rendered HTML).

Provider-specific /reauth/<provider>/* routes and cards live inside each connector's own
self-contained package (app/connectors/<provider>/) and mount dynamically via ReauthPlugin.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from uuid import UUID

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from jinja2 import ChoiceLoader, DictLoader, Environment, FileSystemLoader
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from app.config import Settings
from app.connectors.base import (
    ConnectorError,
    ReauthPlugin,
    clean_banner,
    extract_attended_psu_ip,
    ingress_redirect,
)
from app.db.repositories import IngestorRepository
from app.evidence.kv_store import EvidenceKVStore
from app.scheduler.runner import SyncOrchestrator
from app.security.auth import (
    ensure_ingress_origin,
    ensure_same_origin_post,
    sanitize_ingress_base_path,
)
from app.security.vault import AgentTokenManager, VaultError

APP_DIR = Path(__file__).resolve().parents[1]
TEMPLATES_DIR = APP_DIR / "templates"
CONNECTORS_DIR = APP_DIR / "connectors"

_CARD_TEMPLATE_RE = re.compile(r"\A[a-z0-9_]+/reauth_card\.html\Z")
_GMAIL_ID_RE = re.compile(r"\A[A-Za-z0-9]{1,64}\Z", re.ASCII)
_INGRESS_CSP = (
    "default-src 'self'; script-src 'none'; style-src 'unsafe-inline'; "
    "img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
)


def _apply_security_headers(resp: Response) -> Response:
    resp.headers["Cache-Control"] = "no-store, private"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = _INGRESS_CSP
    return resp


class _IngressSecurityMiddleware(BaseHTTPMiddleware):
    """Fail-closed Ingress origin + same-origin POST CSRF + security headers for every route."""

    def __init__(self, app: Any, *, settings: Settings) -> None:
        super().__init__(app)
        self._settings = settings

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.url.path != "/health":
            try:
                ensure_ingress_origin(request, self._settings)
                if request.method not in {"GET", "HEAD", "OPTIONS"}:
                    ensure_same_origin_post(request)
            except HTTPException as exc:
                return _apply_security_headers(
                    JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
                )
        try:
            return _apply_security_headers(await call_next(request))
        except Exception as exc:
            if request.url.path.startswith("/reauth/"):
                return _apply_security_headers(
                    ingress_redirect(
                        request, "/reauth", err=f"Operation failed ({type(exc).__name__})"
                    )
                )
            raise


def _base_path(request: Request) -> str:
    return sanitize_ingress_base_path(request.headers.get("X-Ingress-Path"))


def install_reauth_error_handlers(app: FastAPI) -> None:
    """Register centralized fail-closed error redirects for /reauth/* actions."""

    @app.exception_handler(ConnectorError)
    async def _handle_connector_error(request: Request, exc: ConnectorError) -> Response:
        if request.url.path.startswith("/reauth/"):
            return ingress_redirect(request, "/reauth", err=str(exc))
        return JSONResponse(status_code=500, content={"detail": str(exc)})

    @app.exception_handler(VaultError)
    async def _handle_vault_error(request: Request, exc: VaultError) -> Response:
        if request.url.path.startswith("/reauth/"):
            return ingress_redirect(request, "/reauth", err=f"Vault error ({type(exc).__name__})")
        return JSONResponse(
            status_code=500, content={"detail": f"Vault error ({type(exc).__name__})"}
        )


def create_ingress_app(
    *,
    settings: Settings,
    ingestor_repo: IngestorRepository,
    kv_store: EvidenceKVStore,
    orchestrator: SyncOrchestrator,
    token_manager: AgentTokenManager,
    reauth_plugins: Sequence[ReauthPlugin],
) -> FastAPI:
    card_sources: dict[str, str] = {}
    seen_providers: set[str] = set()
    connectors_root = CONNECTORS_DIR.resolve()
    for plugin in reauth_plugins:
        if plugin.provider_name in seen_providers:
            raise ValueError(f"Duplicate reauth plugin provider: {plugin.provider_name!r}")
        if not _CARD_TEMPLATE_RE.fullmatch(plugin.card_template):
            raise ValueError(f"Invalid plugin card template path: {plugin.card_template!r}")
        card_path = (CONNECTORS_DIR / plugin.card_template).resolve()
        if not card_path.is_relative_to(connectors_root) or not card_path.is_file():
            raise ValueError(f"Plugin card template not found: {plugin.card_template!r}")
        expected_prefix = f"/reauth/{plugin.provider_name.replace('_', '-')}/"
        for route in plugin.router.routes:
            route_path = str(getattr(route, "path", ""))
            if not route_path.startswith(expected_prefix):
                raise ValueError(
                    f"Plugin {plugin.provider_name!r} route {route_path!r} "
                    f"must start with {expected_prefix!r}"
                )
        card_sources[plugin.card_template] = card_path.read_text(encoding="utf-8")
        seen_providers.add(plugin.provider_name)

    jinja_env = Environment(
        loader=ChoiceLoader([FileSystemLoader(TEMPLATES_DIR), DictLoader(card_sources)]),
        autoescape=True,
    )
    templates = Jinja2Templates(env=jinja_env)

    app = FastAPI(
        title="ha-finance Ingress Admin UI", version="0.1.0", docs_url=None, redoc_url=None
    )
    app.add_middleware(_IngressSecurityMiddleware, settings=settings)
    install_reauth_error_handlers(app)

    mounted_plugins = list(reauth_plugins)
    for plugin in mounted_plugins:
        app.include_router(plugin.router)

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "surface": "ingress_admin"}

    @app.get("/", response_class=HTMLResponse)
    async def dashboard(
        request: Request, msg: str | None = None, err: str | None = None
    ) -> HTMLResponse:
        dash = await ingestor_repo.get_dashboard_summary()
        auth_statuses = await orchestrator.collect_auth_statuses()
        plugins_ctx = {p.provider_name: p.card_context() for p in mounted_plugins}
        tr_pending = bool(
            (plugins_ctx.get("trade_republic") or {}).get("status", {}).get("pending_2fa")
        )
        return templates.TemplateResponse(
            request,
            "dashboard.html",
            {
                "base": _base_path(request),
                "page": "dashboard",
                "dash": dash,
                "auth_statuses": auth_statuses,
                "plugins": plugins_ctx,
                "auto_refresh": orchestrator.is_sync_running or tr_pending,
                "kv_count": kv_store.count(),
                "msg": clean_banner(msg),
                "err": clean_banner(err),
            },
        )

    @app.post("/sync/now")
    async def sync_now(request: Request, lookback_days: int = Form(default=30)) -> RedirectResponse:
        days = max(1, min(lookback_days, 3650))
        started = orchestrator.trigger_background_sync(
            lookback_days=days, psu_ip=extract_attended_psu_ip(request)
        )
        label = "max available history" if days >= 3650 else f"{days}d lookback"
        msg = (
            f"Background sync started ({label})."
            if started
            else "A sync is already running — refresh shortly for results."
        )
        return ingress_redirect(request, "/", msg=msg)

    @app.get("/reauth", response_class=HTMLResponse)
    async def reauth_page(
        request: Request, msg: str | None = None, err: str | None = None
    ) -> HTMLResponse:
        base = _base_path(request)
        plugin_cards = [
            (p.card_template, {p.provider_name: p.card_context()}) for p in mounted_plugins
        ]
        tr_pending = any(
            bool(ctx.get("trade_republic", {}).get("status", {}).get("pending_2fa"))
            for _, ctx in plugin_cards
        )
        return templates.TemplateResponse(
            request,
            "reauth.html",
            {
                "base": base,
                "page": "reauth",
                "plugin_cards": plugin_cards,
                "auto_refresh": orchestrator.is_sync_running or tr_pending,
                "msg": clean_banner(msg),
                "err": clean_banner(err),
            },
        )

    @app.get("/inspector", response_class=HTMLResponse)
    async def inspector_page(request: Request) -> HTMLResponse:
        brokerage = await ingestor_repo.get_brokerage_inspector_data(limit=100)
        return templates.TemplateResponse(
            request,
            "inspector.html",
            {
                "base": _base_path(request),
                "page": "inspector",
                "recent_transactions": await ingestor_repo.get_recent_transactions(limit=50),
                **brokerage,
            },
        )

    @app.get("/inspector/tx/{tx_id}", response_class=HTMLResponse)
    async def inspector_tx_evidence(request: Request, tx_id: UUID) -> HTMLResponse:
        tx = await ingestor_repo.get_transaction_evidence_keys(tx_id)
        if tx is None:
            raise HTTPException(status_code=404, detail="Transaction not found")
        gmail_keys = [k for k in tx["evidence_keys"] if k.startswith("gmail:")]
        raw_items = kv_store.get_many(gmail_keys, source_type="gmail_receipt")
        evidence_items = []
        for item in raw_items:
            msg_id = str(item.get("gmail_message_id") or "")
            gmail_url = (
                f"https://mail.google.com/mail/u/0/#all/{msg_id}"
                if _GMAIL_ID_RE.fullmatch(msg_id)
                else None
            )
            evidence_items.append({**item, "gmail_url": gmail_url})
        return templates.TemplateResponse(
            request,
            "inspector_evidence.html",
            {
                "base": _base_path(request),
                "page": "inspector",
                "tx": tx,
                "evidence_items": evidence_items,
            },
        )

    async def _render_agent_admin(
        request: Request,
        *,
        new_token: str | None = None,
        msg: str | None = None,
        err: str | None = None,
    ) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            "agent.html",
            {
                "base": _base_path(request),
                "page": "agent",
                "token_configured": token_manager.is_configured(),
                "token_prefix": token_manager.get_token_prefix(),
                "new_token": new_token,
                "agent_port": settings.agent_port,
                "audit_batches": await ingestor_repo.get_audit_batches(limit=20),
                "msg": clean_banner(msg),
                "err": clean_banner(err),
            },
        )

    @app.get("/agent", response_class=HTMLResponse)
    async def agent_admin_page(
        request: Request, msg: str | None = None, err: str | None = None
    ) -> HTMLResponse:
        return await _render_agent_admin(request, msg=msg, err=err)

    @app.post("/admin/agent-token/rotate", response_class=HTMLResponse)
    async def rotate_agent_token(request: Request) -> HTMLResponse:
        token = token_manager.rotate_token()
        return await _render_agent_admin(
            request,
            new_token=token,
            msg="New AGENT_TOKEN generated. Copy it now — it will never be displayed again.",
        )

    @app.post("/admin/rollback/{batch_id}")
    async def rollback_batch(request: Request, batch_id: UUID) -> RedirectResponse:
        try:
            res = await ingestor_repo.rollback_batch(batch_id)
            return ingress_redirect(
                request,
                "/agent",
                msg=f"Rolled back batch {batch_id} ({res['restored_transactions']} txs)",
            )
        except (LookupError, ValueError) as exc:
            return ingress_redirect(request, "/agent", err=str(exc))

    return app
