"""Ingress UI Re-Auth router & card plugin for the Gmail read-only connector."""

from __future__ import annotations

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from app.connectors.base import ReauthPlugin, ingress_redirect
from app.connectors.gmail.connector import GmailReadOnlyConnector

GMAIL_DEFAULT_REDIRECT_URL = "https://localhost/gmail-callback"


def build_gmail_plugin(gmail: GmailReadOnlyConnector) -> ReauthPlugin:
    router = APIRouter()

    @router.post("/reauth/gmail/config")
    async def save_gmail_config(
        request: Request,
        client_id: str = Form(...),
        client_secret: str = Form(...),
        redirect_url: str = Form(default=GMAIL_DEFAULT_REDIRECT_URL),
    ) -> RedirectResponse:
        gmail.configure_oauth_client(
            client_id=client_id, client_secret=client_secret, redirect_url=redirect_url
        )
        return ingress_redirect(request, "/reauth", msg="Gmail OAuth client saved to vault")

    @router.post("/reauth/gmail/start")
    async def start_gmail_auth(
        request: Request, account_alias: str = Form(...)
    ) -> RedirectResponse:
        gmail.start_authorization(account_alias=account_alias)
        return ingress_redirect(
            request,
            "/reauth",
            msg=(
                f"Authorize Gmail '{account_alias}' (gmail.readonly only) below, "
                "then paste the callback URL."
            ),
        )

    @router.post("/reauth/gmail/complete")
    async def complete_gmail_auth(
        request: Request,
        callback_input: str = Form(...),
        fallback_alias: str = Form(default=""),
    ) -> RedirectResponse:
        res = await gmail.complete_authorization(
            callback_input, fallback_alias=fallback_alias or None
        )
        return ingress_redirect(
            request,
            "/reauth",
            msg=f"Connected Gmail account {res['account_alias']} (gmail.readonly)",
        )

    @router.post("/reauth/gmail/disconnect")
    async def disconnect_gmail(
        request: Request, account_alias: str = Form(...)
    ) -> RedirectResponse:
        if await gmail.disconnect_account(account_alias):
            return ingress_redirect(
                request,
                "/reauth",
                msg=f"Disconnected Gmail account '{account_alias}' from vault",
            )
        return ingress_redirect(
            request, "/reauth", err=f"Gmail account '{account_alias}' not found"
        )

    def _context() -> dict[str, object]:
        cfg = gmail.get_oauth_client()
        return {
            "configured": bool(cfg),
            "client_id": cfg.get("client_id", "") if cfg else "",
            "redirect_url": (
                cfg.get("redirect_url", GMAIL_DEFAULT_REDIRECT_URL)
                if cfg
                else GMAIL_DEFAULT_REDIRECT_URL
            ),
            "accounts": gmail.list_accounts_summary(),
            "pending_auth": gmail.get_pending_auth(),
        }

    return ReauthPlugin(
        provider_name=gmail.provider_name,
        card_template="gmail/reauth_card.html",
        router=router,
        card_context=_context,
    )
