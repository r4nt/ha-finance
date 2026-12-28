"""Ingress UI Re-Auth, Session-TAN sync, and Finanzreport PDF backfill plugin for comdirect."""

from __future__ import annotations

import asyncio
import secrets
import time
from dataclasses import dataclass, field
from decimal import Decimal
from typing import TYPE_CHECKING, Any
from uuid import UUID

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse
from starlette.responses import Response

from app.connectors.banking4.importer import ExistingTxView
from app.connectors.base import ReauthPlugin, clean_banner, ingress_redirect
from app.connectors.comdirect.connector import ComdirectConnector
from app.connectors.comdirect.finanzreport_backfill import (
    FinanzreportBundle,
    FinanzreportOverlapAnalysis,
    analyze_finanzreport_overlap,
    build_closing_balance_snapshot,
    build_new_finanzreport_account,
    scan_vaulted_finanzreports,
    suggest_finanzreport_target,
)
from app.domain.models import BalanceSnapshot
from app.security.auth import sanitize_ingress_base_path
from app.security.doc_vault import DocumentVault

if TYPE_CHECKING:
    from app.db.repositories import IngestorRepository
    from app.scheduler.runner import SyncOrchestrator

_ALLOWED_NEXT = frozenset({"/", "/reauth", "/vault"})
_PREVIEW_TTL_SEC = 1200
_MAX_PENDING_PREVIEWS = 2


def _safe_next(raw: str) -> str:
    return raw if raw in _ALLOWED_NEXT else "/reauth"


@dataclass(slots=True)
class _PendingFinanzreportPreview:
    token: str
    created_at: float
    bundle: FinanzreportBundle
    mappings: dict[str, str] = field(default_factory=dict)
    include_unmatched: set[str] = field(default_factory=set)


def build_comdirect_plugin(
    comdirect: ComdirectConnector,
    *,
    orchestrator: SyncOrchestrator | None = None,
    ingestor_repo: IngestorRepository | None = None,
    doc_vault: DocumentVault | None = None,
) -> ReauthPlugin:
    router = APIRouter()
    previews: dict[str, _PendingFinanzreportPreview] = {}

    def _prune_previews() -> None:
        now = time.monotonic()
        expired = [k for k, v in previews.items() if now - v.created_at > _PREVIEW_TTL_SEC]
        for k in expired:
            previews.pop(k, None)
        while len(previews) > _MAX_PENDING_PREVIEWS:
            oldest = min(previews, key=lambda k: previews[k].created_at)
            previews.pop(oldest, None)

    def _count_vaulted_finanzreports() -> int:
        if doc_vault is None:
            return 0
        return sum(
            1
            for d in doc_vault.list_docs("comdirect")
            if "finanzreport" in str((d.get("metadata") or {}).get("title") or "").lower()
            or "finanzreport" in str(d.get("filename") or "").lower()
        )

    async def _build_analyses(
        preview: _PendingFinanzreportPreview,
    ) -> tuple[list[FinanzreportOverlapAnalysis], list[dict[str, Any]]]:
        assert ingestor_repo is not None
        existing_accounts = await ingestor_repo.list_accounts_with_tx_bounds()
        by_id: dict[str, dict[str, Any]] = {str(a["id"]): a for a in existing_accounts}
        tx_cache: dict[str, list[ExistingTxView]] = {}

        async def _get_existing_txs(target_id: str) -> list[ExistingTxView]:
            if target_id not in tx_cache:
                rows = await ingestor_repo.list_account_transactions_for_overlap(UUID(target_id))
                tx_cache[target_id] = [
                    ExistingTxView(
                        booked_date=r["booked_date"],
                        value_date=r["value_date"],
                        amount=Decimal(str(r["amount"])),
                        currency=str(r["currency"] or "EUR"),
                        counterparty_name=str(r.get("counterparty_name") or ""),
                        description=str(r.get("description") or ""),
                        dedup_key=str(r["dedup_key"]),
                    )
                    for r in rows
                ]
            return tx_cache[target_id]

        analyses: list[FinanzreportOverlapAnalysis] = []
        for agg in preview.bundle.accounts:
            if agg.account_key not in preview.mappings:
                sug_id, sug_label, sug_reason = suggest_finanzreport_target(agg, existing_accounts)
                preview.mappings[agg.account_key] = sug_id
                target_id, target_label, match_reason = sug_id, sug_label, sug_reason
            else:
                target_id = preview.mappings[agg.account_key]
                if target_id == "skip":
                    target_label, match_reason = "Skip (do not import)", "Manual selection"
                elif target_id == "create_new":
                    target_label, match_reason = (
                        f"New account: {agg.display_label}",
                        "Create historical account",
                    )
                elif target_id in by_id:
                    target_label = str(by_id[target_id]["alias"])
                    match_reason = "Selected account"
                else:
                    target_id = "skip"
                    preview.mappings[agg.account_key] = "skip"
                    target_label, match_reason = "Skip (do not import)", "Account unavailable"

            existing_txs: list[ExistingTxView] = []
            if target_id in by_id:
                existing_txs = await _get_existing_txs(target_id)

            analyses.append(
                analyze_finanzreport_overlap(
                    aggregate=agg,
                    target_account_id=target_id,
                    target_label=target_label,
                    match_reason=match_reason,
                    existing_txs=existing_txs,
                )
            )
        return analyses, existing_accounts

    @router.post("/reauth/comdirect/config")
    async def comdirect_save_config(
        request: Request,
        client_id: str = Form(...),
        client_secret: str = Form(...),
        username: str = Form(...),
        next_path: str = Form(default="/reauth"),
    ) -> RedirectResponse:
        target = _safe_next(next_path)
        comdirect.save_credentials(
            client_id=client_id, client_secret=client_secret, username=username
        )
        return ingress_redirect(
            request,
            target,
            msg=(
                "Saved comdirect API credentials (encrypted). "
                "Enter your PIN below to sync Depot & PostBox PDFs."
            ),
        )

    @router.post("/reauth/comdirect/login")
    async def comdirect_login(
        request: Request,
        pin: str = Form(...),
        client_id: str = Form(default=""),
        client_secret: str = Form(default=""),
        username: str = Form(default=""),
        full_backfill: bool = Form(default=False),
        next_path: str = Form(default="/reauth"),
    ) -> RedirectResponse:
        target = _safe_next(next_path)
        res = await comdirect.start_login(
            pin=pin,
            client_id=client_id,
            client_secret=client_secret,
            username=username,
            full_backfill=full_backfill,
        )
        tan_type = str(res.get("tan_type") or "")
        if tan_type == "P_TAN_PUSH" and orchestrator is not None:
            orch = orchestrator
            comdirect.mark_auto_polling(True)

            async def _await_and_sync() -> None:
                synced_ok = False
                try:
                    conn_res = await comdirect.complete_2fa(
                        poll_timeout_seconds=120.0, poll_interval_seconds=3.0
                    )
                    raw_days = conn_res.get("lookback_days")
                    days: int | None = (
                        max(1, min(int(raw_days), 3650)) if raw_days is not None else None
                    )
                    sync_res = await orch.sync_provider("comdirect", lookback_days=days)
                    synced_ok = sync_res.get("status") == "ok"
                finally:
                    comdirect.clear_pending_login()
                    await comdirect.close_ephemeral_session(synced_ok=synced_ok)

            if orch.start_background_job(_await_and_sync):
                msg = (
                    "photoTAN Push sent to your comdirect photoTAN app (~120s) — "
                    "tap Approve on your phone; sync will start automatically in the background."
                )
            else:
                comdirect.mark_auto_polling(False)
                msg = (
                    "photoTAN Push sent — another sync is already running; "
                    "approve on your phone, then click Confirm & Sync."
                )
        elif tan_type == "P_TAN_PUSH":
            msg = (
                "photoTAN Push sent to your comdirect photoTAN app — tap Approve on your phone, "
                "then click Confirm & Sync below."
            )
        elif tan_type == "P_TAN":
            msg = (
                "Scan the photoTAN graphic below with your photoTAN app and enter the 6-digit TAN."
            )
        else:
            msg = "Enter the mobile TAN (SMS) below to complete comdirect login."
        return ingress_redirect(request, target, msg=msg)

    @router.post("/reauth/comdirect/2fa")
    async def comdirect_complete_2fa(
        request: Request,
        tan: str = Form(default=""),
        next_path: str = Form(default="/reauth"),
    ) -> RedirectResponse:
        target = _safe_next(next_path)
        conn_res = await comdirect.complete_2fa(tan=tan or None)
        if orchestrator is None:
            return ingress_redirect(
                request, target, msg="Connected comdirect Depot (read-only). Click Sync Now."
            )
        orch = orchestrator
        raw_days = conn_res.get("lookback_days")
        days: int | None = max(1, min(int(raw_days), 3650)) if raw_days is not None else None

        async def _sync_and_revoke() -> None:
            synced_ok = False
            try:
                res = await orch.sync_provider("comdirect", lookback_days=days)
                synced_ok = res.get("status") == "ok"
            finally:
                await comdirect.close_ephemeral_session(synced_ok=synced_ok)

        started = orch.start_background_job(_sync_and_revoke)
        if not started:
            await comdirect.close_ephemeral_session(synced_ok=False)
            return ingress_redirect(
                request, target, err="Another sync is already running — try again shortly."
            )
        return ingress_redirect(
            request,
            target,
            msg=(
                "comdirect Session-TAN active — syncing Depot positions & PostBox PDFs "
                "in the background. Refresh shortly."
            ),
        )

    @router.post("/reauth/comdirect/cancel")
    async def comdirect_cancel(
        request: Request, next_path: str = Form(default="/reauth")
    ) -> RedirectResponse:
        target = _safe_next(next_path)
        comdirect.clear_pending_login()
        return ingress_redirect(request, target, msg="Cancelled pending comdirect 2FA challenge.")

    @router.post("/reauth/comdirect/disconnect")
    async def comdirect_disconnect(
        request: Request, next_path: str = Form(default="/reauth")
    ) -> RedirectResponse:
        target = _safe_next(next_path)
        if await comdirect.disconnect():
            return ingress_redirect(request, target, msg="Disconnected comdirect REST API.")
        return ingress_redirect(request, target, err="comdirect REST API is not configured.")

    # ---- Finanzreport PDF Historical Cash & Visa Backfill (2-step overlap review) ----

    @router.post("/reauth/comdirect/finanzreport/preview")
    async def finanzreport_preview(
        request: Request,
        next_path: str = Form(default="/vault"),
    ) -> RedirectResponse:
        fallback = _safe_next(next_path)
        if doc_vault is None or ingestor_repo is None:
            return ingress_redirect(
                request, fallback, err="Document Vault or DB unavailable for Finanzreport backfill."
            )
        bundle = await asyncio.to_thread(scan_vaulted_finanzreports, doc_vault)
        if bundle.pdf_count == 0 or not bundle.accounts:
            return ingress_redirect(
                request,
                fallback,
                err="No comdirect Finanzreport PDFs with transactions found in the vault yet.",
            )
        _prune_previews()
        token = secrets.token_urlsafe(24)
        previews[token] = _PendingFinanzreportPreview(
            token=token,
            created_at=time.monotonic(),
            bundle=bundle,
        )
        return ingress_redirect(request, f"/reauth/comdirect/finanzreport/review/{token}")

    @router.get("/reauth/comdirect/finanzreport/review/{token}", response_model=None)
    async def finanzreport_review(
        request: Request,
        token: str,
        msg: str | None = None,
        err: str | None = None,
    ) -> Response:
        _prune_previews()
        preview = previews.get(token)
        if preview is None or ingestor_repo is None:
            return ingress_redirect(
                request,
                "/vault",
                err="Finanzreport backfill preview expired — start it again from Vault or Re-Auth.",
            )
        analyses, existing_accounts = await _build_analyses(preview)
        templates = request.app.state.templates
        base = sanitize_ingress_base_path(request.headers.get("X-Ingress-Path"))
        total_new_hist = sum(
            a.historical_to_import_count for a in analyses if a.target_account_id != "skip"
        )
        gap_count = sum(
            1 for a in analyses if a.target_account_id != "skip" and a.status == "gap_detected"
        )
        resp: Response = templates.TemplateResponse(
            request,
            "comdirect/finanzreport_review.html",
            {
                "base": base,
                "page": "vault",
                "token": token,
                "bundle": preview.bundle,
                "analyses": analyses,
                "existing_accounts": existing_accounts,
                "include_unmatched": preview.include_unmatched,
                "total_new_hist": total_new_hist,
                "gap_count": gap_count,
                "msg": clean_banner(msg),
                "err": clean_banner(err),
            },
        )
        return resp

    async def _apply_form_mappings(request: Request, preview: _PendingFinanzreportPreview) -> None:
        form = await request.form()
        valid_keys = {a.account_key for a in preview.bundle.accounts}
        new_inc: set[str] = set()
        for key in valid_keys:
            val = str(form.get(f"map_{key}", "skip")).strip()
            preview.mappings[key] = val or "skip"
            if str(form.get(f"inc_unmatched_{key}", "")).strip() == "1":
                new_inc.add(key)
        preview.include_unmatched = new_inc

    @router.post("/reauth/comdirect/finanzreport/review/{token}/recheck")
    async def finanzreport_recheck(request: Request, token: str) -> RedirectResponse:
        _prune_previews()
        preview = previews.get(token)
        if preview is None:
            return ingress_redirect(request, "/vault", err="Finanzreport preview expired.")
        await _apply_form_mappings(request, preview)
        return ingress_redirect(
            request,
            f"/reauth/comdirect/finanzreport/review/{token}",
            msg="Recalculated overlap verification for your selected target accounts.",
        )

    @router.post("/reauth/comdirect/finanzreport/review/{token}/merge")
    async def finanzreport_merge(request: Request, token: str) -> RedirectResponse:
        _prune_previews()
        preview = previews.get(token)
        if preview is None or ingestor_repo is None:
            return ingress_redirect(request, "/vault", err="Finanzreport preview expired.")
        await _apply_form_mappings(request, preview)
        analyses, existing_accounts = await _build_analyses(preview)
        by_id: dict[str, dict[str, Any]] = {str(a["id"]): a for a in existing_accounts}

        total_inserted = 0
        accounts_updated = 0
        accounts_created = 0

        for a in analyses:
            if a.target_account_id == "skip":
                continue
            agg = a.aggregate
            chosen_indices = list(a.historical_indices)
            if agg.account_key in preview.include_unmatched:
                chosen_indices.extend(a.overlap_unmatched_indices)
            if not chosen_indices and a.target_account_id != "create_new":
                continue

            if a.target_account_id == "create_new":
                new_acct = build_new_finanzreport_account(agg)
                acct_id = await ingestor_repo.upsert_account(new_acct)
                target_ext_id = new_acct.external_id
                accounts_created += 1
                bal_kwargs = build_closing_balance_snapshot(agg, account_external_id=target_ext_id)
                if bal_kwargs is not None:
                    await ingestor_repo.insert_balance_snapshot(
                        acct_id, BalanceSnapshot(**bal_kwargs)
                    )
            elif a.target_account_id in by_id:
                acct_id = UUID(a.target_account_id)
                target_ext_id = str(by_id[a.target_account_id]["external_id"])
                # Refresh closing balance on Finanzreport-backed accounts (monthly Visa updates)
                if target_ext_id.startswith("comdirect:finanzreport:"):
                    bal_kwargs = build_closing_balance_snapshot(
                        agg, account_external_id=target_ext_id
                    )
                    if bal_kwargs is not None:
                        await ingestor_repo.insert_balance_snapshot(
                            acct_id, BalanceSnapshot(**bal_kwargs)
                        )
            else:
                continue

            txs_to_insert = [
                agg.transactions[idx].model_copy(update={"account_external_id": target_ext_id})
                for idx in sorted(set(chosen_indices))
            ]
            if txs_to_insert:
                inserted = await ingestor_repo.insert_transactions(acct_id, txs_to_insert)
                total_inserted += len(inserted)
                accounts_updated += 1

        previews.pop(token, None)
        created_note = f", created {accounts_created} new account(s)" if accounts_created else ""
        return ingress_redirect(
            request,
            "/",
            msg=(
                f"Finanzreport PDF backfill complete: imported {total_inserted} historical "
                f"transaction(s) across {accounts_updated} account(s){created_note}."
            ),
        )

    return ReauthPlugin(
        provider_name=comdirect.provider_name,
        card_template="comdirect/reauth_card.html",
        router=router,
        card_context=lambda: {
            "status": comdirect.get_ui_status(),
            "finanzreport_count": _count_vaulted_finanzreports(),
        },
    )
