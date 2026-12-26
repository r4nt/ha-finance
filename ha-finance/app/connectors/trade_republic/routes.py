"""Ingress UI Re-Auth & on-demand v2 sync plugin for Trade Republic."""

from __future__ import annotations

from typing import TYPE_CHECKING

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from app.connectors.base import ReauthPlugin, ingress_redirect
from app.connectors.trade_republic.connector import TradeRepublicConnector

if TYPE_CHECKING:
    from app.scheduler.runner import SyncOrchestrator

_ALLOWED_NEXT = frozenset({"/", "/reauth"})


def _safe_next(raw: str) -> str:
    return raw if raw in _ALLOWED_NEXT else "/reauth"


def build_trade_republic_plugin(
    tr: TradeRepublicConnector, *, orchestrator: SyncOrchestrator | None = None
) -> ReauthPlugin:
    router = APIRouter()

    @router.post("/reauth/trade-republic/login")
    async def tr_login(
        request: Request,
        phone_number: str = Form(default=""),
        pin: str = Form(...),
        depot_only: bool = Form(default=False),
        full_backfill: bool = Form(default=False),
        next_path: str = Form(default="/reauth"),
    ) -> RedirectResponse:
        target = _safe_next(next_path)
        res = await tr.configure_and_start_login(
            phone_number=phone_number,
            pin=pin,
            depot_only=depot_only,
            lookback_days=3650 if full_backfill else None,
        )
        if res.get("required_action") == "AUTHENTICATOR_VERIFICATION":
            msg = "Enter the authenticator code below to complete Trade Republic sync."
        elif orchestrator is not None:
            orch = orchestrator
            countdown = int(res.get("countdown_in_seconds") or 120)

            async def _await_and_sync() -> None:
                synced_ok = False
                try:
                    conn_res = await tr.complete_2fa(poll_timeout_seconds=float(countdown))
                    raw_days = conn_res.get("lookback_days")
                    days: int | None = (
                        max(1, min(int(raw_days), 3650)) if raw_days is not None else None
                    )
                    sync_res = await orch.sync_provider("trade_republic", lookback_days=days)
                    synced_ok = sync_res.get("status") == "ok"
                finally:
                    tr.clear_pending_login()
                    tr.clear_ephemeral_session(synced_ok=synced_ok)

            if orch.start_background_job(_await_and_sync):
                msg = (
                    f"Push approval sent to your Trade Republic app (~{countdown}s) — "
                    "tap Approve on your phone; sync will run automatically in the background."
                )
            else:
                msg = (
                    "Push approval sent — another sync is already running; "
                    "approve on your phone, then click Confirm & Sync."
                )
        else:
            msg = (
                "Push approval sent to your Trade Republic app "
                f"(~{res['countdown_in_seconds']}s) — approve on your phone, then click Confirm."
            )
        return ingress_redirect(request, target, msg=msg)

    @router.post("/reauth/trade-republic/2fa")
    async def tr_complete_2fa(
        request: Request,
        code: str = Form(default=""),
        next_path: str = Form(default="/reauth"),
    ) -> RedirectResponse:
        target = _safe_next(next_path)
        conn_res = await tr.complete_2fa(code or None)
        if orchestrator is None:
            return ingress_redirect(
                request, target, msg="Connected Trade Republic (read-only). Click Sync Now."
            )
        orch = orchestrator
        raw_days = conn_res.get("lookback_days")
        days: int | None = max(1, min(int(raw_days), 3650)) if raw_days is not None else None

        async def _sync_only() -> None:
            synced_ok = False
            try:
                res = await orch.sync_provider("trade_republic", lookback_days=days)
                synced_ok = res.get("status") == "ok"
            finally:
                tr.clear_ephemeral_session(synced_ok=synced_ok)

        started = orch.start_background_job(_sync_only)
        if not started:
            tr.clear_ephemeral_session(synced_ok=False)
            return ingress_redirect(
                request, target, err="Another sync is already running — try again shortly."
            )
        return ingress_redirect(
            request,
            target,
            msg=(
                "Trade Republic approved — syncing holdings, cash & PDFs in background. "
                "Refresh shortly."
            ),
        )

    @router.post("/reauth/trade-republic/disconnect")
    async def tr_disconnect(
        request: Request, next_path: str = Form(default="/reauth")
    ) -> RedirectResponse:
        target = _safe_next(next_path)
        if await tr.disconnect():
            return ingress_redirect(request, target, msg="Disconnected Trade Republic.")
        return ingress_redirect(request, target, err="Trade Republic is not configured.")

    return ReauthPlugin(
        provider_name=tr.provider_name,
        card_template="trade_republic/reauth_card.html",
        router=router,
        card_context=lambda: {"status": tr.get_ui_status()},
    )
