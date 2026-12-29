"""Ingress UI Re-Auth & Historical Backfill plugin for Subsembly Banking4 (.sub) vaults."""

from __future__ import annotations

import asyncio
import secrets
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from typing import TYPE_CHECKING, Annotated, Any
from uuid import UUID

from fastapi import APIRouter, File, Form, Request, UploadFile
from fastapi.responses import RedirectResponse
from starlette.responses import Response

from app.connectors.banking4.importer import (
    ExistingTxView,
    OverlapAnalysis,
    analyze_account_overlap,
    booking_to_canonical_tx,
    build_new_banking4_account,
    is_b4_paypal_passthrough_leg,
    suggest_target_account,
)
from app.connectors.banking4.sub_reader import (
    MAX_VAULT_BYTES,
    Banking4Error,
    Banking4VaultData,
    read_banking4_vault,
)
from app.connectors.base import ReauthPlugin, clean_banner, ingress_redirect
from app.domain.models import BalanceSnapshot
from app.security.auth import sanitize_ingress_base_path

if TYPE_CHECKING:
    from app.db.repositories import IngestorRepository

_PREVIEW_TTL_SEC = 1200  # 20 minutes
_MAX_PENDING_PREVIEWS = 2


@dataclass(slots=True)
class _PendingPreview:
    token: str
    created_at: float
    filename: str
    vault_data: Banking4VaultData
    # account_oid -> target_id ("skip", "create_new", or UUID str)
    mappings: dict[int, str] = field(default_factory=dict)
    custom_aliases: dict[int, str] = field(default_factory=dict)
    include_unmatched: set[int] = field(default_factory=set)


def build_banking4_plugin(*, ingestor_repo: IngestorRepository | None = None) -> ReauthPlugin:
    """Create the Banking4 (.sub) historical backfill & overlap-verification UI plugin."""
    router = APIRouter()
    previews: dict[str, _PendingPreview] = {}

    def _prune_previews() -> None:
        now = time.monotonic()
        expired = [k for k, v in previews.items() if now - v.created_at > _PREVIEW_TTL_SEC]
        for k in expired:
            previews.pop(k, None)
        while len(previews) > _MAX_PENDING_PREVIEWS:
            oldest = min(previews, key=lambda k: previews[k].created_at)
            previews.pop(oldest, None)

    async def _build_analyses(
        preview: _PendingPreview,
    ) -> tuple[list[OverlapAnalysis], list[dict[str, Any]]]:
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

        analyses: list[OverlapAnalysis] = []
        for acct in preview.vault_data.accounts:
            bookings = preview.vault_data.bookings_by_account.get(acct.oid, [])
            if acct.oid not in preview.mappings:
                sug_id, sug_label, sug_reason = suggest_target_account(
                    acct, existing_accounts, vault_guid=preview.vault_data.file_guid
                )
                preview.mappings[acct.oid] = sug_id
                target_id, target_label, match_reason = sug_id, sug_label, sug_reason
            else:
                target_id = preview.mappings[acct.oid]
                if target_id == "skip":
                    target_label, match_reason = "Skip (do not import)", "Manual selection"
                elif target_id == "create_new":
                    target_label, match_reason = (
                        f"New account: {acct.name}",
                        "Create historical account",
                    )
                elif target_id in by_id:
                    target_label = str(by_id[target_id]["alias"])
                    match_reason = "Selected account"
                else:
                    target_id = "skip"
                    preview.mappings[acct.oid] = "skip"
                    target_label, match_reason = "Skip (do not import)", "Account unavailable"

            existing_txs: list[ExistingTxView] = []
            if target_id in by_id:
                existing_txs = await _get_existing_txs(target_id)

            analyses.append(
                analyze_account_overlap(
                    vault_guid=preview.vault_data.file_guid,
                    b4_account=acct,
                    b4_bookings=bookings,
                    target_account_id=target_id,
                    target_label=target_label,
                    match_reason=match_reason,
                    existing_txs=existing_txs,
                )
            )
        return analyses, existing_accounts

    @router.post("/reauth/banking4/preview")
    async def preview_banking4_vault(
        request: Request,
        vault_file: Annotated[UploadFile, File()],
        password: str = Form(default=""),
        device_guid: str = Form(default=""),
    ) -> RedirectResponse:
        if ingestor_repo is None:
            return ingress_redirect(
                request, "/reauth", err="Database repository unavailable for Banking4 import."
            )
        raw = await vault_file.read(MAX_VAULT_BYTES + 1)
        if not raw:
            return ingress_redirect(
                request, "/reauth", err="Uploaded Banking4 vault file is empty."
            )
        if len(raw) > MAX_VAULT_BYTES:
            return ingress_redirect(
                request, "/reauth", err="Banking4 vault file exceeds 64 MiB limit."
            )
        try:
            vault_data = await asyncio.to_thread(
                read_banking4_vault,
                raw,
                password=password,
                device_guid=device_guid.strip() or None,
            )
        except Banking4Error as exc:
            return ingress_redirect(request, "/reauth", err=str(exc))
        finally:
            # Drop references to raw vault bytes and password immediately
            del raw
            password = ""  # noqa: S105

        _prune_previews()
        token = secrets.token_urlsafe(24)
        fname = (vault_file.filename or "vault.sub").split("/")[-1].split("\\")[-1][:120]
        previews[token] = _PendingPreview(
            token=token,
            created_at=time.monotonic(),
            filename=fname,
            vault_data=vault_data,
        )
        return ingress_redirect(request, f"/reauth/banking4/review/{token}")

    @router.get("/reauth/banking4/review/{token}", response_model=None)
    async def review_banking4_vault(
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
                "/reauth",
                err="Banking4 preview expired or not found — please upload the .sub vault again.",
            )
        analyses, existing_accounts = await _build_analyses(preview)
        templates = request.app.state.templates
        base = sanitize_ingress_base_path(request.headers.get("X-Ingress-Path"))
        total_new_hist = sum(
            a.historical_to_import_count
            for a in analyses
            if a.target_account_id != "skip" and a.b4_booked_count > 0
        )
        gap_count = sum(
            1 for a in analyses if a.target_account_id != "skip" and a.status == "gap_detected"
        )
        resp: Response = templates.TemplateResponse(
            request,
            "banking4/review.html",
            {
                "base": base,
                "page": "reauth",
                "token": token,
                "filename": preview.filename,
                "vault_guid": preview.vault_data.file_guid,
                "warnings": preview.vault_data.warnings,
                "analyses": analyses,
                "existing_accounts": existing_accounts,
                "custom_aliases": preview.custom_aliases,
                "include_unmatched": preview.include_unmatched,
                "total_new_hist": total_new_hist,
                "gap_count": gap_count,
                "msg": clean_banner(msg),
                "err": clean_banner(err),
            },
        )
        return resp

    async def _apply_form_mappings(request: Request, preview: _PendingPreview) -> None:
        form = await request.form()
        valid_oids = {a.oid for a in preview.vault_data.accounts}
        new_inc: set[int] = set()
        for oid in valid_oids:
            val = str(form.get(f"map_{oid}", "skip")).strip()
            preview.mappings[oid] = val or "skip"
            raw_alias = str(form.get(f"alias_{oid}", "")).strip()[:120]
            if raw_alias:
                preview.custom_aliases[oid] = raw_alias
            if str(form.get(f"inc_unmatched_{oid}", "")).strip() == "1":
                new_inc.add(oid)
        preview.include_unmatched = new_inc

    @router.post("/reauth/banking4/review/{token}/recheck")
    async def recheck_banking4_overlap(request: Request, token: str) -> RedirectResponse:
        _prune_previews()
        preview = previews.get(token)
        if preview is None:
            return ingress_redirect(
                request, "/reauth", err="Banking4 preview expired — upload the .sub vault again."
            )
        await _apply_form_mappings(request, preview)
        return ingress_redirect(
            request,
            f"/reauth/banking4/review/{token}",
            msg="Overlap verification updated for selected account mappings.",
        )

    @router.post("/reauth/banking4/review/{token}/merge")
    async def merge_banking4_vault(request: Request, token: str) -> RedirectResponse:
        _prune_previews()
        preview = previews.get(token)
        if preview is None or ingestor_repo is None:
            return ingress_redirect(
                request, "/reauth", err="Banking4 preview expired — upload the .sub vault again."
            )
        await _apply_form_mappings(request, preview)
        analyses, existing_accounts = await _build_analyses(preview)
        by_id: dict[str, dict[str, Any]] = {str(a["id"]): a for a in existing_accounts}

        run_id = await ingestor_repo.start_sync_run("banking4")
        fetched_total = 0
        inserted_total = 0
        merged_accounts = 0
        try:
            for a in analyses:
                tid = a.target_account_id
                if tid == "skip" or a.b4_booked_count == 0:
                    continue
                acct = a.b4_account
                is_pp = acct.kind_name == "paypal" or "paypal" in acct.name.lower()
                booked = [
                    b
                    for b in preview.vault_data.bookings_by_account.get(acct.oid, [])
                    if b.is_counted
                    and b.is_booked
                    and b.booking_date is not None
                    and not (is_pp and is_b4_paypal_passthrough_leg(b))
                ]
                indices = list(a.historical_indices)
                if acct.oid in preview.include_unmatched:
                    indices.extend(a.overlap_unmatched_b4_indices)
                if not indices and tid != "create_new":
                    continue

                if tid == "create_new":
                    canon_acct = build_new_banking4_account(
                        preview.vault_data.file_guid,
                        acct,
                        custom_alias=preview.custom_aliases.get(acct.oid),
                    )
                    db_acct_id = await ingestor_repo.upsert_account(canon_acct)
                    target_ext_id = canon_acct.external_id
                    if acct.statement_balance_date is not None:
                        bal_dt = datetime(
                            acct.statement_balance_date.year,
                            acct.statement_balance_date.month,
                            acct.statement_balance_date.day,
                            tzinfo=UTC,
                        )
                        await ingestor_repo.insert_balance_snapshot(
                            db_acct_id,
                            BalanceSnapshot(
                                captured_at=bal_dt,
                                account_external_id=target_ext_id,
                                balance=acct.statement_balance,
                                currency=acct.currency[:3],
                                source="banking4_sub",
                            ),
                        )
                elif tid in by_id:
                    db_acct_id = UUID(tid)
                    target_ext_id = str(by_id[tid]["external_id"])
                else:
                    continue

                txs = [
                    booking_to_canonical_tx(
                        vault_guid=preview.vault_data.file_guid,
                        b4_account=acct,
                        booking=booked[idx],
                        target_external_id=target_ext_id,
                    )
                    for idx in indices
                ]
                fetched_total += len(txs)
                if txs:
                    newly = await ingestor_repo.insert_transactions(db_acct_id, txs)
                    inserted_total += len(newly)
                merged_accounts += 1

            await ingestor_repo.finish_sync_run(
                run_id,
                status="ok",
                fetched_count=fetched_total,
                inserted_count=inserted_total,
            )
        except Exception as exc:
            await ingestor_repo.finish_sync_run(
                run_id,
                status="error",
                fetched_count=fetched_total,
                inserted_count=inserted_total,
                error_summary=type(exc).__name__,
            )
            return ingress_redirect(
                request,
                f"/reauth/banking4/review/{token}",
                err=f"Banking4 merge failed ({type(exc).__name__}).",
            )
        finally:
            previews.pop(token, None)

        return ingress_redirect(
            request,
            "/",
            msg=(
                f"Merged Banking4 backfill across {merged_accounts} account(s): "
                f"{inserted_total} new historical transaction(s) inserted "
                f"({fetched_total - inserted_total} already present)."
            ),
        )

    @router.post("/reauth/banking4/review/{token}/cancel")
    async def cancel_banking4_preview(request: Request, token: str) -> RedirectResponse:
        previews.pop(token, None)
        return ingress_redirect(request, "/reauth", msg="Banking4 preview discarded from memory.")

    return ReauthPlugin(
        provider_name="banking4",
        card_template="banking4/reauth_card.html",
        router=router,
        card_context=lambda: {"active_previews": len(previews)},
    )
