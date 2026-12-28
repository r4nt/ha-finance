"""Ingress UI Re-Auth & JSON import plugin for the Charles Schwab read-only connector."""

from __future__ import annotations

from typing import TYPE_CHECKING, Annotated

from fastapi import APIRouter, File, Form, Request, UploadFile
from fastapi.responses import RedirectResponse

from app.connectors.base import ReauthPlugin, ingress_redirect
from app.connectors.schwab.connector import SCHWAB_DEFAULT_REDIRECT_URL, SchwabConnector
from app.connectors.schwab.json_import import MAX_SCHWAB_JSON_BYTES, parse_schwab_json_export
from app.domain.models import AccountType, CanonicalAccount

if TYPE_CHECKING:
    from app.db.repositories import IngestorRepository
    from app.security.doc_vault import DocumentVault

_MAX_UPLOAD_FILES = 20


def build_schwab_plugin(
    schwab: SchwabConnector,
    *,
    ingestor_repo: IngestorRepository | None = None,
    doc_vault: DocumentVault | None = None,
) -> ReauthPlugin:
    router = APIRouter()

    @router.post("/reauth/schwab/import-json")
    async def import_schwab_json(
        request: Request,
        files: Annotated[list[UploadFile], File()],
        account_external_id: str = Form(default="__new__"),
        new_account_label: str = Form(default=""),
    ) -> RedirectResponse:
        if ingestor_repo is None:
            return ingress_redirect(
                request, "/reauth", err="Database repository unavailable for Schwab JSON import."
            )
        if not files or len(files) > _MAX_UPLOAD_FILES:
            return ingress_redirect(
                request,
                "/reauth",
                err=f"Select between 1 and {_MAX_UPLOAD_FILES} Schwab export file(s).",
            )

        selected = account_external_id.strip()
        new_label = new_account_label.strip()
        account_override: CanonicalAccount | None = None
        if selected == "__new__":
            if not new_label:
                return ingress_redirect(
                    request,
                    "/reauth",
                    err="Enter a name to create a new Schwab account, or pick an existing account.",
                )
        else:
            existing = (await ingestor_repo.list_accounts_by_provider("schwab")).get("schwab", [])
            match = next((a for a in existing if a["external_id"] == selected), None)
            if match is None:
                return ingress_redirect(
                    request, "/reauth", err="Selected Schwab account was not found."
                )
            account_override = CanonicalAccount(
                provider="schwab",
                institution_name="Charles Schwab",
                institution_country="US",
                external_id=str(match["external_id"]),
                alias=str(match["alias"]),
                account_type=AccountType(str(match["account_type"])),
                currency=str(match["currency"]),
            )

        run_id = await ingestor_repo.start_sync_run("schwab")
        raw_rows_total = 0
        fetched_total = 0
        inserted_tx = 0
        inserted_pos = 0
        inserted_ev = 0
        multi_lot_rows = 0
        multi_lot_price_diffs = 0
        multi_lot_qty_mismatches = 0
        multi_lot_tax_rows = 0
        skipped_summary: list[str] = []
        try:
            for upload in files:
                raw = await upload.read(MAX_SCHWAB_JSON_BYTES + 1)
                if len(raw) > MAX_SCHWAB_JSON_BYTES:
                    raise ValueError("Uploaded Schwab export file exceeds 10 MiB limit")
                bundle = parse_schwab_json_export(
                    raw,
                    filename=str(upload.filename or ""),
                    account_label=new_label if account_override is None else "",
                    account_override=account_override,
                )
                doc_key: str | None = None
                if doc_vault is not None:
                    ctype = str(upload.content_type or "application/octet-stream")
                    doc_key = doc_vault.put(
                        "schwab",
                        raw,
                        filename=str(upload.filename or "schwab_export.json"),
                        content_type=ctype,
                        account_external_id=bundle.account.external_id,
                        metadata={"account_alias": bundle.account.alias},
                    )
                raw_rows_total += bundle.raw_row_count
                multi_lot_rows += bundle.multi_lot_rows
                multi_lot_price_diffs += bundle.multi_lot_price_diffs
                multi_lot_qty_mismatches += bundle.multi_lot_qty_mismatches
                multi_lot_tax_rows += bundle.multi_lot_tax_rows
                for act, cnt in bundle.skipped_actions.items():
                    skipped_summary.append(f"{act}×{cnt}")
                acct_id = await ingestor_repo.upsert_account(bundle.account)
                for bal in bundle.balances:
                    await ingestor_repo.insert_balance_snapshot(acct_id, bal)
                if bundle.positions:
                    inserted_pos += await ingestor_repo.insert_position_snapshots(
                        acct_id, bundle.positions
                    )
                if bundle.transactions:
                    fetched_total += len(bundle.transactions)
                    inserted_tx += len(
                        await ingestor_repo.insert_transactions(acct_id, bundle.transactions)
                    )
                if bundle.brokerage_events:
                    events_to_save = (
                        [
                            e.model_copy(update={"source_doc_key": doc_key})
                            for e in bundle.brokerage_events
                        ]
                        if doc_key
                        else bundle.brokerage_events
                    )
                    inserted_ev += await ingestor_repo.insert_brokerage_events(
                        acct_id, events_to_save, replace_on_conflict=True
                    )
                await ingestor_repo.mark_account_synced(acct_id)

            await ingestor_repo.finish_sync_run(
                run_id, status="ok", fetched_count=fetched_total, inserted_count=inserted_tx
            )
        except ValueError as exc:
            await ingestor_repo.finish_sync_run(
                run_id, status="error", error_summary=str(exc)[:240]
            )
            return ingress_redirect(request, "/reauth", err=str(exc))

        notes: list[str] = []
        if multi_lot_rows:
            notes.append(
                f"multi-lot details: {multi_lot_rows} rows "
                f"(price diffs={multi_lot_price_diffs}, qty mismatches={multi_lot_qty_mismatches}, "
                f"with lot taxes={multi_lot_tax_rows})"
            )
        if skipped_summary:
            notes.append(f"unmapped: {', '.join(skipped_summary[:5])}")
        extra = f" [{'; '.join(notes)}]" if notes else ""
        return ingress_redirect(
            request,
            "/reauth",
            msg=(
                f"Imported Schwab export ({raw_rows_total} rows in file): "
                f"{inserted_tx} new tx, {inserted_pos} positions, "
                f"{inserted_ev} new brokerage/tax events{extra}."
            ),
        )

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
