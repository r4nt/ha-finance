"""Isolated Home Assistant Ingress Admin & Re-Auth UI (:8099, Jinja2 server-rendered HTML)."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlencode
from uuid import UUID

from fastapi import Depends, FastAPI, Form, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from app.config import Settings
from app.connectors.enable_banking import EnableBankingConnector, EnableBankingError
from app.connectors.gmail import GmailConnectorError, GmailReadOnlyConnector
from app.db.repositories import IngestorRepository
from app.evidence.kv_store import EvidenceKVStore
from app.scheduler.runner import SyncOrchestrator
from app.security.auth import (
    ensure_ingress_origin,
    ensure_same_origin_post,
    sanitize_ingress_base_path,
)
from app.security.vault import AgentTokenManager

TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "templates"

_INGRESS_CSP = (
    "default-src 'self'; script-src 'none'; style-src 'unsafe-inline'; "
    "object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
)


class _IngressSecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        resp = await call_next(request)
        resp.headers["Cache-Control"] = "no-store, private"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = _INGRESS_CSP
        return resp


def _base_path(request: Request) -> str:
    return sanitize_ingress_base_path(request.headers.get("X-Ingress-Path"))


def _clean_banner(text: object) -> str:
    return " ".join(str(text).replace("\r", " ").replace("\n", " ").split())[:240]


def _redirect(
    base: str, path: str, *, msg: str | None = None, err: str | None = None
) -> RedirectResponse:
    params: dict[str, str] = {}
    if msg:
        params["msg"] = _clean_banner(msg)
    if err:
        params["err"] = _clean_banner(err)
    qs = f"?{urlencode(params)}" if params else ""
    return RedirectResponse(url=f"{base}{path}{qs}", status_code=status.HTTP_303_SEE_OTHER)


def create_ingress_app(
    *,
    settings: Settings,
    ingestor_repo: IngestorRepository,
    enable_banking: EnableBankingConnector,
    gmail: GmailReadOnlyConnector,
    kv_store: EvidenceKVStore,
    orchestrator: SyncOrchestrator,
    token_manager: AgentTokenManager,
) -> FastAPI:
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    def _guard_get(request: Request) -> None:
        ensure_ingress_origin(request, settings)

    def _guard_post(request: Request) -> None:
        ensure_ingress_origin(request, settings)
        ensure_same_origin_post(request)

    app = FastAPI(
        title="ha-finance Ingress Admin UI",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
    )
    app.add_middleware(_IngressSecurityHeadersMiddleware)

    async def _render_reauth(
        request: Request,
        *,
        auth_url: str | None = None,
        msg: str | None = None,
        err: str | None = None,
    ) -> HTMLResponse:
        safe_auth_url = auth_url if (auth_url and auth_url.startswith("https://")) else None
        eb_cfg = enable_banking.get_app_config()
        gmail_cfg = gmail.get_oauth_client()
        auth_statuses = await orchestrator.collect_auth_statuses()
        return templates.TemplateResponse(
            request,
            "reauth.html",
            {
                "base": _base_path(request),
                "page": "reauth",
                "eb_configured": bool(eb_cfg),
                "eb_app_id": eb_cfg.get("application_id", "") if eb_cfg else "",
                "eb_redirect_url": (
                    eb_cfg.get("redirect_url", "https://localhost/callback")
                    if eb_cfg
                    else "https://localhost/callback"
                ),
                "gmail_configured": bool(gmail_cfg),
                "gmail_client_id": gmail_cfg.get("client_id", "") if gmail_cfg else "",
                "gmail_redirect_url": (
                    gmail_cfg.get("redirect_url", "https://localhost/gmail-callback")
                    if gmail_cfg
                    else "https://localhost/gmail-callback"
                ),
                "gmail_aliases": gmail.list_account_aliases(),
                "auth_statuses": auth_statuses,
                "auth_url": safe_auth_url,
                "msg": msg,
                "err": err,
            },
        )

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "surface": "ingress_admin"}

    @app.get("/", response_class=HTMLResponse, dependencies=[Depends(_guard_get)])
    async def dashboard(
        request: Request, msg: str | None = None, err: str | None = None
    ) -> HTMLResponse:
        dash = await ingestor_repo.get_dashboard_summary()
        auth_statuses = await orchestrator.collect_auth_statuses()
        return templates.TemplateResponse(
            request,
            "dashboard.html",
            {
                "base": _base_path(request),
                "page": "dashboard",
                "dash": dash,
                "auth_statuses": auth_statuses,
                "kv_count": kv_store.count(),
                "msg": msg,
                "err": err,
            },
        )

    @app.post("/sync/now", dependencies=[Depends(_guard_post)])
    async def sync_now(
        request: Request,
        lookback_days: int = Form(default=30),
    ) -> RedirectResponse:
        started = orchestrator.trigger_background_sync(
            lookback_days=max(1, min(lookback_days, 365))
        )
        msg = (
            f"Background sync started ({max(1, min(lookback_days, 365))}d lookback)."
            if started
            else "A sync is already running — refresh shortly for results."
        )
        return _redirect(_base_path(request), "/", msg=msg)

    @app.get("/reauth", response_class=HTMLResponse, dependencies=[Depends(_guard_get)])
    async def reauth_page(
        request: Request,
        msg: str | None = None,
        err: str | None = None,
    ) -> HTMLResponse:
        # auth_url is intentionally NOT accepted as a GET query parameter (prevents XSS/phishing)
        return await _render_reauth(request, auth_url=None, msg=msg, err=err)

    @app.post("/reauth/enable-banking/config", dependencies=[Depends(_guard_post)])
    async def save_eb_config(
        request: Request,
        application_id: str = Form(...),
        private_key_pem: str = Form(...),
        redirect_url: str = Form(default="https://localhost/callback"),
    ) -> RedirectResponse:
        base = _base_path(request)
        try:
            enable_banking.configure_app(
                application_id=application_id,
                private_key_pem=private_key_pem,
                redirect_url=redirect_url,
            )
            return _redirect(
                base, "/reauth", msg="Enable Banking credentials saved to encrypted vault"
            )
        except EnableBankingError as exc:
            return _redirect(base, "/reauth", err=str(exc))

    @app.post(
        "/reauth/enable-banking/start",
        response_class=HTMLResponse,
        dependencies=[Depends(_guard_post)],
    )
    async def start_eb_auth(
        request: Request,
        aspsp_name: str = Form(...),
        aspsp_country: str = Form(default="DE"),
        valid_days: int = Form(default=180),
    ) -> HTMLResponse:
        try:
            res = await enable_banking.start_authorization(
                aspsp_name=aspsp_name,
                aspsp_country=aspsp_country,
                valid_days=valid_days,
            )
            return await _render_reauth(
                request,
                auth_url=res["url"],
                msg=(
                    f"Open the link below to authorize {aspsp_name}, "
                    "then paste the final callback URL."
                ),
            )
        except EnableBankingError as exc:
            return await _render_reauth(request, err=str(exc))

    @app.post("/reauth/enable-banking/complete", dependencies=[Depends(_guard_post)])
    async def complete_eb_auth(
        request: Request,
        callback_input: str = Form(...),
    ) -> RedirectResponse:
        base = _base_path(request)
        try:
            sess = await enable_banking.complete_authorization(callback_input)
            count = len(sess.get("accounts") or {})
            return _redirect(
                base, "/reauth", msg=f"Connected {sess.get('aspsp_name')} ({count} accounts)"
            )
        except EnableBankingError as exc:
            return _redirect(base, "/reauth", err=str(exc))

    @app.post("/reauth/gmail/config", dependencies=[Depends(_guard_post)])
    async def save_gmail_config(
        request: Request,
        client_id: str = Form(...),
        client_secret: str = Form(...),
        redirect_url: str = Form(default="https://localhost/gmail-callback"),
    ) -> RedirectResponse:
        base = _base_path(request)
        gmail.configure_oauth_client(
            client_id=client_id,
            client_secret=client_secret,
            redirect_url=redirect_url,
        )
        return _redirect(base, "/reauth", msg="Gmail OAuth client saved to encrypted vault")

    @app.post(
        "/reauth/gmail/start",
        response_class=HTMLResponse,
        dependencies=[Depends(_guard_post)],
    )
    async def start_gmail_auth(
        request: Request,
        account_alias: str = Form(...),
    ) -> HTMLResponse:
        try:
            res = gmail.start_authorization(account_alias=account_alias)
            return await _render_reauth(
                request,
                auth_url=res["url"],
                msg=(
                    f"Authorize Gmail account '{account_alias}' (gmail.readonly only), "
                    "then paste the callback URL."
                ),
            )
        except GmailConnectorError as exc:
            return await _render_reauth(request, err=str(exc))

    @app.post("/reauth/gmail/complete", dependencies=[Depends(_guard_post)])
    async def complete_gmail_auth(
        request: Request,
        callback_input: str = Form(...),
        fallback_alias: str = Form(default=""),
    ) -> RedirectResponse:
        base = _base_path(request)
        try:
            res = await gmail.complete_authorization(
                callback_input, fallback_alias=fallback_alias or None
            )
            return _redirect(
                base,
                "/reauth",
                msg=f"Connected Gmail account {res['account_alias']} (gmail.readonly)",
            )
        except GmailConnectorError as exc:
            return _redirect(base, "/reauth", err=str(exc))

    @app.get("/inspector", response_class=HTMLResponse, dependencies=[Depends(_guard_get)])
    async def inspector_page(request: Request) -> HTMLResponse:
        recent_txs = await ingestor_repo.get_recent_transactions(limit=50)
        return templates.TemplateResponse(
            request,
            "inspector.html",
            {
                "base": _base_path(request),
                "page": "inspector",
                "recent_transactions": recent_txs,
            },
        )

    async def _render_agent_admin(
        request: Request,
        *,
        new_token: str | None = None,
        msg: str | None = None,
        err: str | None = None,
    ) -> HTMLResponse:
        audit_batches = await ingestor_repo.get_audit_batches(limit=20)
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
                "audit_batches": audit_batches,
                "msg": msg,
                "err": err,
            },
        )

    @app.get("/agent", response_class=HTMLResponse, dependencies=[Depends(_guard_get)])
    async def agent_admin_page(
        request: Request,
        msg: str | None = None,
        err: str | None = None,
    ) -> HTMLResponse:
        return await _render_agent_admin(request, msg=msg, err=err)

    @app.post(
        "/admin/agent-token/rotate",
        response_class=HTMLResponse,
        dependencies=[Depends(_guard_post)],
    )
    async def rotate_agent_token(request: Request) -> HTMLResponse:
        token = token_manager.rotate_token()
        return await _render_agent_admin(
            request,
            new_token=token,
            msg="New AGENT_TOKEN generated. Copy it now — it will never be displayed again.",
        )

    @app.post("/admin/rollback/{batch_id}", dependencies=[Depends(_guard_post)])
    async def rollback_batch(request: Request, batch_id: UUID) -> RedirectResponse:
        base = _base_path(request)
        try:
            res = await ingestor_repo.rollback_batch(batch_id)
            return _redirect(
                base,
                "/agent",
                msg=f"Rolled back batch {batch_id} ({res['restored_transactions']} txs)",
            )
        except (LookupError, ValueError) as exc:
            return _redirect(base, "/agent", err=str(exc))

    return app
