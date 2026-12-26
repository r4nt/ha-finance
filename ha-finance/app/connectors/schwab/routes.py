"""Ingress UI Re-Auth router & card plugin for the Charles Schwab read-only connector."""

from __future__ import annotations

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from app.connectors.base import ReauthPlugin, ingress_redirect
from app.connectors.schwab.connector import SCHWAB_DEFAULT_REDIRECT_URL, SchwabConnector


def build_schwab_plugin(schwab: SchwabConnector) -> ReauthPlugin:
    router = APIRouter()

    @router.post("/reauth/schwab/config")
    async def save_schwab_config(
        request: Request,
        app_key: str = Form(...),
        app_secret: str = Form(...),
        redirect_url: str = Form(default=SCHWAB_DEFAULT_REDIRECT_URL),
    ) -> RedirectResponse:
        schwab.configure_oauth_client(
            app_key=app_key, app_secret=app_secret, redirect_url=redirect_url
        )
        return ingress_redirect(
            request, "/reauth", msg="Schwab OAuth App credentials saved to vault"
        )

    @router.post("/reauth/schwab/start")
    async def start_schwab_auth(request: Request) -> RedirectResponse:
        schwab.start_authorization()
        return ingress_redirect(
            request,
            "/reauth",
            msg=(
                "Sign in to Charles Schwab to authorize read-only account access, "
                "then paste the callback URL into Step B."
            ),
        )

    @router.post("/reauth/schwab/complete")
    async def complete_schwab_auth(
        request: Request, callback_input: str = Form(...)
    ) -> RedirectResponse:
        res = await schwab.complete_authorization(callback_input)
        return ingress_redirect(
            request,
            "/reauth",
            msg=(
                "Connected Charles Schwab (read-only). "
                f"Refresh token valid until {res['refresh_expires_at'][:10]}."
            ),
        )

    @router.post("/reauth/schwab/disconnect")
    async def disconnect_schwab(request: Request) -> RedirectResponse:
        if await schwab.disconnect():
            return ingress_redirect(
                request, "/reauth", msg="Disconnected Charles Schwab session from vault"
            )
        return ingress_redirect(request, "/reauth", err="No active Charles Schwab session found")

    def _context() -> dict[str, object]:
        cfg = schwab.get_oauth_client()
        status = schwab.session_status()
        return {
            "configured": bool(cfg),
            "app_key": cfg.get("app_key", "") if cfg else "",
            "redirect_url": (
                cfg.get("redirect_url", SCHWAB_DEFAULT_REDIRECT_URL)
                if cfg
                else SCHWAB_DEFAULT_REDIRECT_URL
            ),
            "status": status,
            "connected": status.days_remaining is not None,
            "valid_until": (
                status.valid_until.strftime("%Y-%m-%d %H:%M UTC") if status.valid_until else ""
            ),
            "pending_auth_url": schwab.get_pending_auth(),
        }

    return ReauthPlugin(
        provider_name=schwab.provider_name,
        card_template="schwab/reauth_card.html",
        router=router,
        card_context=_context,
    )
