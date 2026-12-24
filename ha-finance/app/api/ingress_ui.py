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
from app.connectors.fints import FinTSConnector, FinTSError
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
    "img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
)


class _IngressSecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        resp = await call_next(request)
        resp.headers["Cache-Control"] = "no-store, private"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Content-Security-Policy"] = _INGRESS_CSP
        return resp


def _base_path(request: Request) -> str:
    return sanitize_ingress_base_path(request.headers.get("X-Ingress-Path"))


def _clean_banner(text: object | None) -> str | None:
    if text is None:
        return None
    cleaned = " ".join(str(text).replace("\r", " ").replace("\n", " ").split())[:240]
    return cleaned or None


def _redirect(
    base: str, path: str, *, msg: str | None = None, err: str | None = None
) -> RedirectResponse:
    params: dict[str, str] = {}
    if clean_msg := _clean_banner(msg):
        params["msg"] = clean_msg
    if clean_err := _clean_banner(err):
        params["err"] = clean_err
    qs = f"?{urlencode(params)}" if params else ""
    return RedirectResponse(url=f"{base}{path}{qs}", status_code=status.HTTP_303_SEE_OTHER)


def create_ingress_app(
    *,
    settings: Settings,
    ingestor_repo: IngestorRepository,
    fints: FinTSConnector,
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
        title="ha-finance Ingress Admin UI", version="0.1.0", docs_url=None, redoc_url=None
    )
    app.add_middleware(_IngressSecurityHeadersMiddleware)

    def _render_reauth(
        request: Request,
        *,
        auth_url: str | None = None,
        msg: str | None = None,
        err: str | None = None,
    ) -> HTMLResponse:
        safe_auth_url = auth_url if (auth_url and auth_url.startswith("https://")) else None
        gmail_cfg = gmail.get_oauth_client()
        return templates.TemplateResponse(
            request,
            "reauth.html",
            {
                "base": _base_path(request),
                "page": "reauth",
                "gmail_configured": bool(gmail_cfg),
                "gmail_client_id": gmail_cfg.get("client_id", "") if gmail_cfg else "",
                "gmail_redirect_url": (
                    gmail_cfg.get("redirect_url", "https://localhost/gmail-callback")
                    if gmail_cfg
                    else "https://localhost/gmail-callback"
                ),
                "gmail_accounts": gmail.list_accounts_summary(),
                "fints_connections": fints.list_connections_summary(),
                "fints_pending_tan": fints.get_pending_tan(),
                "auth_url": safe_auth_url,
                "msg": _clean_banner(msg),
                "err": _clean_banner(err),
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
                "msg": _clean_banner(msg),
                "err": _clean_banner(err),
            },
        )

    @app.post("/sync/now", dependencies=[Depends(_guard_post)])
    async def sync_now(request: Request, lookback_days: int = Form(default=30)) -> RedirectResponse:
        days = max(1, min(lookback_days, 365))
        started = orchestrator.trigger_background_sync(lookback_days=days)
        msg = (
            f"Background sync started ({days}d lookback)."
            if started
            else "A sync is already running — refresh shortly for results."
        )
        return _redirect(_base_path(request), "/", msg=msg)

    @app.get("/reauth", response_class=HTMLResponse, dependencies=[Depends(_guard_get)])
    async def reauth_page(
        request: Request, msg: str | None = None, err: str | None = None
    ) -> HTMLResponse:
        return _render_reauth(request, auth_url=None, msg=msg, err=err)

    @app.post("/reauth/fints/config", dependencies=[Depends(_guard_post)])
    async def save_fints_config(
        request: Request,
        preset: str = Form(default="dkb"),
        conn_id: str = Form(...),
        user_id: str = Form(...),
        pin: str = Form(...),
        product_id: str = Form(...),
        customer_id: str = Form(default=""),
        tan_mechanism: str = Form(default=""),
        tan_medium: str = Form(default=""),
    ) -> RedirectResponse:
        base = _base_path(request)
        try:
            saved = fints.configure_connection(
                preset=preset,
                conn_id=conn_id,
                user_id=user_id,
                pin=pin,
                product_id=product_id,
                customer_id=customer_id,
                tan_mechanism=tan_mechanism,
                tan_medium=tan_medium,
            )
            return _redirect(
                base,
                "/reauth",
                msg=(
                    f"Saved FinTS '{saved['conn_id']}' ({saved['institution_name']}, "
                    f"BLZ {saved['blz']}). Click Connect / Re-Auth."
                ),
            )
        except FinTSError as exc:
            return _redirect(base, "/reauth", err=str(exc))

    @app.post("/reauth/fints/connect", dependencies=[Depends(_guard_post)])
    async def connect_fints(request: Request, conn_id: str = Form(...)) -> RedirectResponse:
        base = _base_path(request)
        try:
            res = await fints.connect_and_discover(conn_id)
            if res["status"] == "tan_required":
                return _redirect(
                    base,
                    "/reauth",
                    msg=f"FinTS 2FA/SCA required for '{conn_id}' — complete approval below.",
                )
            return _redirect(
                base,
                "/reauth",
                msg=f"Connected FinTS {res['institution_name']} ({res['account_count']} accounts)",
            )
        except FinTSError as exc:
            return _redirect(base, "/reauth", err=str(exc))
        except Exception as exc:
            return _redirect(base, "/reauth", err=f"FinTS connect failed ({type(exc).__name__})")

    @app.post("/reauth/fints/tan", dependencies=[Depends(_guard_post)])
    async def submit_fints_tan(
        request: Request, conn_id: str = Form(...), tan_code: str = Form(default="")
    ) -> RedirectResponse:
        base = _base_path(request)
        try:
            res = await fints.submit_tan(conn_id, tan_code)
            if res["status"] == "tan_required":
                return _redirect(
                    base,
                    "/reauth",
                    msg="Still waiting for approval — check your banking app and confirm again.",
                )
            return _redirect(
                base,
                "/reauth",
                msg=f"Connected FinTS {res['institution_name']} ({res['account_count']} accounts)",
            )
        except FinTSError as exc:
            return _redirect(base, "/reauth", err=str(exc))
        except Exception as exc:
            return _redirect(base, "/reauth", err=f"FinTS TAN failed ({type(exc).__name__})")

    @app.post("/reauth/fints/disconnect", dependencies=[Depends(_guard_post)])
    async def disconnect_fints(request: Request, conn_id: str = Form(...)) -> RedirectResponse:
        base = _base_path(request)
        if await fints.remove_connection(conn_id):
            return _redirect(
                base, "/reauth", msg=f"Removed FinTS connection '{conn_id}' from vault"
            )
        return _redirect(base, "/reauth", err=f"FinTS connection '{conn_id}' not found")

    @app.post("/reauth/gmail/config", dependencies=[Depends(_guard_post)])
    async def save_gmail_config(
        request: Request,
        client_id: str = Form(...),
        client_secret: str = Form(...),
        redirect_url: str = Form(default="https://localhost/gmail-callback"),
    ) -> RedirectResponse:
        gmail.configure_oauth_client(
            client_id=client_id, client_secret=client_secret, redirect_url=redirect_url
        )
        return _redirect(_base_path(request), "/reauth", msg="Gmail OAuth client saved to vault")

    @app.post(
        "/reauth/gmail/start", response_class=HTMLResponse, dependencies=[Depends(_guard_post)]
    )
    async def start_gmail_auth(request: Request, account_alias: str = Form(...)) -> HTMLResponse:
        try:
            res = gmail.start_authorization(account_alias=account_alias)
            return _render_reauth(
                request,
                auth_url=res["url"],
                msg=(
                    f"Authorize Gmail '{account_alias}' (gmail.readonly only), "
                    "then paste the callback URL."
                ),
            )
        except GmailConnectorError as exc:
            return _render_reauth(request, err=str(exc))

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

    @app.post("/reauth/gmail/disconnect", dependencies=[Depends(_guard_post)])
    async def disconnect_gmail(
        request: Request, account_alias: str = Form(...)
    ) -> RedirectResponse:
        base = _base_path(request)
        if await gmail.disconnect_account(account_alias):
            return _redirect(
                base,
                "/reauth",
                msg=f"Disconnected Gmail account '{account_alias}' from vault",
            )
        return _redirect(base, "/reauth", err=f"Gmail account '{account_alias}' not found")

    @app.get("/inspector", response_class=HTMLResponse, dependencies=[Depends(_guard_get)])
    async def inspector_page(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            "inspector.html",
            {
                "base": _base_path(request),
                "page": "inspector",
                "recent_transactions": await ingestor_repo.get_recent_transactions(limit=50),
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
                "msg": _clean_banner(msg),
                "err": _clean_banner(err),
            },
        )

    @app.get("/agent", response_class=HTMLResponse, dependencies=[Depends(_guard_get)])
    async def agent_admin_page(
        request: Request, msg: str | None = None, err: str | None = None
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
