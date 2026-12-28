"""Ingress UI Re-Auth router & card plugin for the Direct FinTS 3.0 connector."""

from __future__ import annotations

import asyncio
import time
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from app.connectors.base import ReauthPlugin, ingress_redirect
from app.connectors.fints.connector import FinTSConnector

if TYPE_CHECKING:
    from app.scheduler.runner import SyncOrchestrator


def _fints_result_redirect(
    request: Request, res: dict[str, Any], *, pending_msg: str
) -> RedirectResponse:
    if res["status"] == "tan_required":
        return ingress_redirect(request, "/reauth", msg=pending_msg)
    cards = int(res.get("card_count") or 0)
    card_note = f", including {cards} credit card(s)" if cards else ""
    return ingress_redirect(
        request,
        "/reauth",
        msg=(
            f"Connected FinTS {res['institution_name']} "
            f"({res['account_count']} account(s){card_note})"
        ),
    )


def build_fints_plugin(
    fints: FinTSConnector, *, orchestrator: SyncOrchestrator | None = None
) -> ReauthPlugin:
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
        credit_cards_only: bool = Form(default=False),
        archive_statements: bool = Form(default=False),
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
            credit_cards_only=credit_cards_only,
            archive_statements=archive_statements,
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
        if res["status"] == "tan_required" and res.get("decoupled") and orchestrator is not None:
            orch = orchestrator
            fints.mark_auto_polling(conn_id, True)

            async def _await_decoupled_and_sync() -> None:
                deadline = time.monotonic() + 120.0
                connected = False
                try:
                    while time.monotonic() < deadline:
                        await asyncio.sleep(3.0)
                        if fints.get_pending_tan(conn_id) is None:
                            return
                        try:
                            poll_res = await fints.submit_tan(conn_id, "")
                        except Exception:
                            return
                        if poll_res.get("status") == "connected":
                            connected = True
                            break
                        if not poll_res.get("decoupled"):
                            return
                    if connected:
                        await orch.sync_provider("fints")
                finally:
                    fints.mark_auto_polling(conn_id, False)

            if orch.start_background_job(_await_decoupled_and_sync):
                return ingress_redirect(
                    request,
                    "/reauth",
                    msg=(
                        f"FinTS App-Push sent for '{conn_id}' (~120s) — tap Approve in your "
                        "banking app; accounts & Visa cards will sync automatically."
                    ),
                )
            fints.mark_auto_polling(conn_id, False)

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
        if res["status"] == "connected" and orchestrator is not None:
            orchestrator.trigger_background_sync(lookback_days=90, provider="fints")
        return _fints_result_redirect(
            request,
            res,
            pending_msg="Still waiting for approval — check your banking app and confirm again.",
        )

    @router.post("/reauth/fints/disconnect")
    async def disconnect_fints(request: Request, conn_id: str = Form(...)) -> RedirectResponse:
        fints.mark_auto_polling(conn_id, False)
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
