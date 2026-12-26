"""Ingress UI Re-Auth router & card plugin for the Direct FinTS 3.0 connector."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from app.connectors.base import ReauthPlugin, ingress_redirect
from app.connectors.fints.connector import FinTSConnector


def _fints_result_redirect(
    request: Request, res: dict[str, Any], *, pending_msg: str
) -> RedirectResponse:
    if res["status"] == "tan_required":
        return ingress_redirect(request, "/reauth", msg=pending_msg)
    return ingress_redirect(
        request,
        "/reauth",
        msg=f"Connected FinTS {res['institution_name']} ({res['account_count']} accounts)",
    )


def build_fints_plugin(fints: FinTSConnector) -> ReauthPlugin:
    router = APIRouter()

    @router.post("/reauth/fints/config")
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
        return ingress_redirect(
            request,
            "/reauth",
            msg=(
                f"Saved FinTS '{saved['conn_id']}' ({saved['institution_name']}, "
                f"BLZ {saved['blz']}). Click Connect / Re-Auth."
            ),
        )

    @router.post("/reauth/fints/connect")
    async def connect_fints(request: Request, conn_id: str = Form(...)) -> RedirectResponse:
        res = await fints.connect_and_discover(conn_id)
        return _fints_result_redirect(
            request,
            res,
            pending_msg=f"FinTS 2FA/SCA required for '{conn_id}' — complete approval below.",
        )

    @router.post("/reauth/fints/tan")
    async def submit_fints_tan(
        request: Request, conn_id: str = Form(...), tan_code: str = Form(default="")
    ) -> RedirectResponse:
        res = await fints.submit_tan(conn_id, tan_code)
        return _fints_result_redirect(
            request,
            res,
            pending_msg="Still waiting for approval — check your banking app and confirm again.",
        )

    @router.post("/reauth/fints/disconnect")
    async def disconnect_fints(request: Request, conn_id: str = Form(...)) -> RedirectResponse:
        if await fints.remove_connection(conn_id):
            return ingress_redirect(
                request, "/reauth", msg=f"Removed FinTS connection '{conn_id}' from vault"
            )
        return ingress_redirect(request, "/reauth", err=f"FinTS connection '{conn_id}' not found")

    return ReauthPlugin(
        provider_name=fints.provider_name,
        card_template="fints/reauth_card.html",
        router=router,
        card_context=lambda: {
            "connections": fints.list_connections_summary(),
            "pending_tan": fints.get_pending_tan(),
        },
    )
