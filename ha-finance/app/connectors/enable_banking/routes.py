"""Ingress UI Re-Auth router & card plugin for Enable Banking (PSD2 AISP)."""

from __future__ import annotations

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from app.connectors.base import (
    ATTENDED_PSU_IP,
    ReauthPlugin,
    extract_attended_psu_ip,
    ingress_redirect,
)
from app.connectors.enable_banking.connector import (
    EB_DEFAULT_REDIRECT_URL,
    EnableBankingConnector,
)


def build_enable_banking_plugin(eb: EnableBankingConnector) -> ReauthPlugin:
    router = APIRouter()

    @router.post("/reauth/enable-banking/config")
    async def save_eb_config(
        request: Request,
        app_id: str = Form(...),
        private_key_pem: str = Form(...),
        redirect_url: str = Form(default=EB_DEFAULT_REDIRECT_URL),
    ) -> RedirectResponse:
        eb.configure_app(app_id=app_id, private_key_pem=private_key_pem, redirect_url=redirect_url)
        return ingress_redirect(
            request, "/reauth", msg="Saved Enable Banking application credentials to vault."
        )

    @router.post("/reauth/enable-banking/start")
    async def start_eb_auth(
        request: Request,
        aspsp_preset: str = Form(default="PayPal|DE"),
        custom_aspsp_name: str = Form(default=""),
        custom_aspsp_country: str = Form(default="DE"),
    ) -> RedirectResponse:
        if aspsp_preset == "custom":
            name, country = custom_aspsp_name, custom_aspsp_country
        else:
            name, _, country = aspsp_preset.partition("|")
        tok = ATTENDED_PSU_IP.set(extract_attended_psu_ip(request))
        try:
            await eb.start_authorization(aspsp_name=name, aspsp_country=country or "DE")
        finally:
            ATTENDED_PSU_IP.reset(tok)
        return ingress_redirect(
            request,
            "/reauth",
            msg=f"Consent link ready for {name.strip()} — open below and paste callback URL.",
        )

    @router.post("/reauth/enable-banking/complete")
    async def complete_eb_auth(
        request: Request, callback_input: str = Form(...)
    ) -> RedirectResponse:
        res = await eb.complete_authorization(callback_input)
        return ingress_redirect(
            request,
            "/reauth",
            msg=(
                f"Connected {res['aspsp_name']} via Enable Banking "
                f"({res['account_count']} accounts)."
            ),
        )

    @router.post("/reauth/enable-banking/disconnect")
    async def disconnect_eb(request: Request, session_id: str = Form(...)) -> RedirectResponse:
        if eb.disconnect_session(session_id):
            return ingress_redirect(request, "/reauth", msg="Disconnected Enable Banking session.")
        return ingress_redirect(request, "/reauth", err="Enable Banking session not found.")

    return ReauthPlugin(
        provider_name=eb.provider_name,
        card_template="enable_banking/reauth_card.html",
        router=router,
        card_context=lambda: {
            **eb.get_app_config_summary(),
            "sessions": eb.list_sessions_summary(),
            "pending_auth": eb.get_pending_auth(),
        },
    )
