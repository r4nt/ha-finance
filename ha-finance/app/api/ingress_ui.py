"""Isolated Home Assistant Ingress Admin & Re-Auth UI (:8099, Jinja2 server-rendered HTML).

Provider-specific /reauth/<provider>/* routes and cards live inside each connector's own
self-contained package (app/connectors/<provider>/) and mount dynamically via ReauthPlugin.
"""

from __future__ import annotations

import asyncio
import csv
import io
import re
from collections.abc import Sequence
from datetime import UTC, date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Any
from uuid import UUID

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from jinja2 import ChoiceLoader, DictLoader, Environment, FileSystemLoader
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from app.config import Settings
from app.connectors.base import (
    ConnectorError,
    ReauthPlugin,
    clean_banner,
    extract_attended_psu_ip,
    ingress_redirect,
)
from app.connectors.comdirect.pdf_parser import (
    COMDIRECT_DEFAULT_DEPOT_ACCOUNT_ID,
    combine_comdirect_pdf_events,
    parse_comdirect_pdf,
)
from app.connectors.schwab.json_import import parse_schwab_json_export
from app.connectors.trade_republic.pdf_parser import (
    TR_DEPOT_ACCOUNT_ID,
    combine_trade_republic_pdf_events,
    parse_trade_republic_pdf,
)
from app.db.repositories import IngestorRepository
from app.domain.models import AccountType, AuthState, CanonicalAccount, CanonicalBrokerageEvent
from app.evidence.kv_store import EvidenceKVStore
from app.fx.bundesbank import SUPPORTED_FX_CURRENCIES, BundesbankFxStore, FxRateError
from app.ledger.fifo import FifoLedgerReport, compute_fifo_ledger
from app.ledger.irr import IrrVsFifoReport, IrrVsFifoRow, compute_irr_vs_fifo
from app.ledger.tax_pdf import render_anlage_kap_pdf
from app.scheduler.runner import SyncOrchestrator
from app.security.auth import (
    ensure_ingress_origin,
    ensure_same_origin_post,
    sanitize_ingress_base_path,
)
from app.security.doc_vault import (
    MAX_DOC_BYTES,
    DocumentVault,
    parse_doc_key,
    sanitize_doc_filename,
)
from app.security.vault import AgentTokenManager, VaultError

APP_DIR = Path(__file__).resolve().parents[1]
TEMPLATES_DIR = APP_DIR / "templates"
CONNECTORS_DIR = APP_DIR / "connectors"

_CARD_TEMPLATE_RE = re.compile(r"\A[a-z0-9_]+/reauth_card\.html\Z")
_GMAIL_ID_RE = re.compile(r"\A[A-Za-z0-9]{1,64}\Z", re.ASCII)
_VAULT_UPLOAD_PROVIDERS: frozenset[str] = frozenset(
    {"trade_republic", "schwab", "comdirect", "dkb", "gmail", "manual"}
)
_SAFE_DOWNLOAD_MIMES: frozenset[str] = frozenset(
    {
        "application/pdf",
        "application/json",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "text/plain",
        "text/csv",
    }
)
_MAX_VAULT_UPLOAD_FILES = 20
_INGRESS_CSP = (
    "default-src 'self'; script-src 'none'; style-src 'unsafe-inline'; "
    "img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
)


def _apply_security_headers(resp: Response) -> Response:
    resp.headers["Cache-Control"] = "no-store, private"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = _INGRESS_CSP
    return resp


class _IngressSecurityMiddleware(BaseHTTPMiddleware):
    """Fail-closed Ingress origin + same-origin POST CSRF + security headers for every route."""

    def __init__(self, app: Any, *, settings: Settings) -> None:
        super().__init__(app)
        self._settings = settings

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.url.path != "/health":
            try:
                ensure_ingress_origin(request, self._settings)
                if request.method not in {"GET", "HEAD", "OPTIONS"}:
                    ensure_same_origin_post(request)
            except HTTPException as exc:
                return _apply_security_headers(
                    JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
                )
        try:
            return _apply_security_headers(await call_next(request))
        except Exception as exc:
            if request.url.path.startswith("/reauth/"):
                return _apply_security_headers(
                    ingress_redirect(
                        request, "/reauth", err=f"Operation failed ({type(exc).__name__})"
                    )
                )
            if request.url.path.startswith("/vault/"):
                return _apply_security_headers(
                    ingress_redirect(
                        request, "/vault", err=f"Operation failed ({type(exc).__name__})"
                    )
                )
            raise


def _base_path(request: Request) -> str:
    return sanitize_ingress_base_path(request.headers.get("X-Ingress-Path"))


def install_reauth_error_handlers(app: FastAPI) -> None:
    """Register centralized fail-closed error redirects for /reauth/* actions."""

    @app.exception_handler(ConnectorError)
    async def _handle_connector_error(request: Request, exc: ConnectorError) -> Response:
        if request.url.path.startswith("/reauth/"):
            return ingress_redirect(request, "/reauth", err=str(exc))
        return JSONResponse(status_code=500, content={"detail": str(exc)})

    @app.exception_handler(VaultError)
    async def _handle_vault_error(request: Request, exc: VaultError) -> Response:
        if request.url.path.startswith("/reauth/"):
            return ingress_redirect(request, "/reauth", err=f"Vault error ({type(exc).__name__})")
        if request.url.path.startswith("/vault/"):
            return ingress_redirect(request, "/vault", err=str(exc))
        return JSONResponse(
            status_code=500, content={"detail": f"Vault error ({type(exc).__name__})"}
        )


def _infer_upload_content_type(raw: bytes, filename: str, declared: str | None) -> str:
    lower = filename.lower()
    if raw.startswith(b"%PDF-") or lower.endswith(".pdf"):
        return "application/pdf"
    if lower.endswith(".xlsx") or raw.startswith(b"PK\x03\x04"):
        return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    if lower.endswith(".json"):
        return "application/json"
    if lower.endswith(".csv"):
        return "text/csv"
    clean = (declared or "").split(";", 1)[0].strip().lower()
    return clean if clean in _SAFE_DOWNLOAD_MIMES else "application/octet-stream"


async def _reanalyze_vault_document(
    ingestor_repo: IngestorRepository,
    *,
    raw: bytes,
    meta: dict[str, Any],
    schwab_accounts_by_ext: dict[str, CanonicalAccount],
    schwab_override: CanonicalAccount | None = None,
) -> tuple[str, int]:
    """Re-run deterministic parsers on an archived document and upsert upgraded records."""
    provider = str(meta.get("provider") or "")
    doc_key = str(meta.get("doc_key") or "")
    filename = str(meta.get("filename") or "")
    raw_extra = meta.get("metadata")
    extra: dict[str, Any] = raw_extra if isinstance(raw_extra, dict) else {}

    if provider == "trade_republic" and raw.startswith(b"%PDF-"):
        ev = await asyncio.to_thread(parse_trade_republic_pdf, raw)
        if ev is None:
            return "unparsed", 0
        item_id = str(extra.get("timeline_item_id") or "").strip()
        updates: dict[str, Any] = {
            "source_doc_key": doc_key,
            "raw_payload": {
                "source": "trade_republic_api_pdf" if item_id else "trade_republic_vault_pdf"
            },
        }
        if item_id:
            updates["dedup_key"] = f"tr:ws:{item_id}"
            updates["raw_external_id"] = item_id
        ev = ev.model_copy(update=updates)
        acct = CanonicalAccount(
            provider="trade_republic",
            institution_name="Trade Republic",
            institution_country="DE",
            external_id=TR_DEPOT_ACCOUNT_ID,
            alias="trade_republic_depot",
            account_type=AccountType.BROKERAGE,
            currency="EUR",
        )
        acct_id = await ingestor_repo.upsert_account(acct)
        updated = await ingestor_repo.insert_brokerage_events(
            acct_id, [ev], replace_on_conflict=True
        )
        return "parsed", updated

    if provider == "comdirect" and raw.startswith(b"%PDF-"):
        ext_id = (
            str(meta.get("account_external_id") or "").strip() or COMDIRECT_DEFAULT_DEPOT_ACCOUNT_ID
        )
        ev = await asyncio.to_thread(parse_comdirect_pdf, raw, account_external_id=ext_id)
        doc_id = str(extra.get("comdirect_doc_id") or "").strip()
        ev = ev.model_copy(
            update={
                "source_doc_key": doc_key,
                "raw_payload": {
                    **ev.raw_payload,
                    **({"comdirect_doc_id": doc_id} if doc_id else {}),
                },
            }
        )
        acct = CanonicalAccount(
            provider="comdirect",
            institution_name="comdirect",
            institution_country="DE",
            external_id=ext_id,
            alias="comdirect_depot",
            account_type=AccountType.BROKERAGE,
            currency="EUR",
        )
        acct_id = await ingestor_repo.upsert_account(acct)
        updated = await ingestor_repo.insert_brokerage_events(
            acct_id, [ev], replace_on_conflict=True
        )
        return "parsed", updated

    if provider == "schwab" and (
        filename.lower().endswith((".json", ".xlsx"))
        or raw.startswith(b"PK\x03\x04")
        or raw.lstrip()[:1] in {b"{", b"["}
    ):
        ext_id = str(meta.get("account_external_id") or "").strip()
        override = schwab_override or schwab_accounts_by_ext.get(ext_id)
        alias_hint = str(extra.get("account_alias") or "").strip()
        bundle = await asyncio.to_thread(
            parse_schwab_json_export,
            raw,
            filename=filename,
            account_label="" if override is not None else alias_hint,
            account_override=override,
        )
        acct_id = await ingestor_repo.upsert_account(bundle.account)
        for bal in bundle.balances:
            await ingestor_repo.insert_balance_snapshot(acct_id, bal)
        if bundle.positions:
            await ingestor_repo.insert_position_snapshots(acct_id, bundle.positions)
        if bundle.transactions:
            await ingestor_repo.insert_transactions(acct_id, bundle.transactions)
        updated = 0
        if bundle.brokerage_events:
            events_to_save = [
                e.model_copy(update={"source_doc_key": doc_key}) for e in bundle.brokerage_events
            ]
            updated = await ingestor_repo.insert_brokerage_events(
                acct_id, events_to_save, replace_on_conflict=True
            )
        return "parsed", updated

    return "unsupported", 0


def _csv_safe_text(val: object) -> str:
    """Prevent CSV formula injection on user/broker text cells."""
    text = str(val if val is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def create_ingress_app(
    *,
    settings: Settings,
    ingestor_repo: IngestorRepository,
    kv_store: EvidenceKVStore,
    orchestrator: SyncOrchestrator,
    token_manager: AgentTokenManager,
    reauth_plugins: Sequence[ReauthPlugin],
    doc_vault: DocumentVault | None = None,
    fx_store: BundesbankFxStore | None = None,
) -> FastAPI:
    card_sources: dict[str, str] = {}
    seen_providers: set[str] = set()
    connectors_root = CONNECTORS_DIR.resolve()
    for plugin in reauth_plugins:
        if plugin.provider_name in seen_providers:
            raise ValueError(f"Duplicate reauth plugin provider: {plugin.provider_name!r}")
        if not _CARD_TEMPLATE_RE.fullmatch(plugin.card_template):
            raise ValueError(f"Invalid plugin card template path: {plugin.card_template!r}")
        card_path = (CONNECTORS_DIR / plugin.card_template).resolve()
        if not card_path.is_relative_to(connectors_root) or not card_path.is_file():
            raise ValueError(f"Plugin card template not found: {plugin.card_template!r}")
        expected_prefix = f"/reauth/{plugin.provider_name.replace('_', '-')}/"
        for route in plugin.router.routes:
            route_path = str(getattr(route, "path", ""))
            if not route_path.startswith(expected_prefix):
                raise ValueError(
                    f"Plugin {plugin.provider_name!r} route {route_path!r} "
                    f"must start with {expected_prefix!r}"
                )
        card_sources[plugin.card_template] = card_path.read_text(encoding="utf-8")
        # Load sibling plugin HTML templates (e.g. review pages)
        plugin_dir = card_path.parent
        for extra_tpl in plugin_dir.glob("*.html"):
            if extra_tpl.is_file() and extra_tpl.resolve().is_relative_to(connectors_root):
                rel_name = f"{plugin_dir.name}/{extra_tpl.name}"
                card_sources.setdefault(rel_name, extra_tpl.read_text(encoding="utf-8"))
        seen_providers.add(plugin.provider_name)

    jinja_env = Environment(
        loader=ChoiceLoader([FileSystemLoader(TEMPLATES_DIR), DictLoader(card_sources)]),
        autoescape=True,
    )
    templates = Jinja2Templates(env=jinja_env)

    app = FastAPI(
        title="ha-finance Ingress Admin UI", version="0.3.0", docs_url=None, redoc_url=None
    )
    app.state.templates = templates
    app.add_middleware(_IngressSecurityMiddleware, settings=settings)
    install_reauth_error_handlers(app)

    mounted_plugins = list(reauth_plugins)
    for plugin in mounted_plugins:
        app.include_router(plugin.router)
    active_fx_store = fx_store or BundesbankFxStore(settings.fx_cache_dir)

    async def _build_fifo_report() -> tuple[
        FifoLedgerReport | None, list[dict[str, object]], str | None
    ]:
        events = await ingestor_repo.get_fifo_brokerage_events()
        income_events = await ingestor_repo.get_income_tax_events_for_fifo()
        latest_positions = await ingestor_repo.get_latest_positions_for_fifo()
        needed_ccys: dict[str, date] = {}
        for ev in (*events, *income_events):
            ccy = str(ev.get("settlement_currency") or ev.get("trade_currency") or "EUR").upper()
            if ccy != "EUR" and ccy in SUPPORTED_FX_CURRENCIES:
                td = ev["trade_date"]
                if ccy not in needed_ccys or td > needed_ccys[ccy]:
                    needed_ccys[ccy] = td
        if not needed_ccys:
            needed_ccys["USD"] = date.today()

        fx_err: str | None = None
        for ccy, max_dt in sorted(needed_ccys.items()):
            try:
                await active_fx_store.ensure_loaded(ccy, max_needed_date=max_dt)
            except FxRateError as exc:
                fx_err = str(exc)

        fx_infos = [
            info
            for ccy in sorted(needed_ccys)
            if (info := active_fx_store.get_cache_info(ccy)) is not None
        ]
        if fx_err is not None:
            return None, fx_infos, fx_err
        try:
            report = compute_fifo_ledger(
                events,
                fx_lookup=active_fx_store.lookup_rate,
                latest_positions=latest_positions,
                income_events=income_events,
            )
            return report, fx_infos, None
        except FxRateError as exc:
            return None, fx_infos, str(exc)

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "surface": "ingress_admin"}

    @app.get("/", response_class=HTMLResponse)
    async def dashboard(
        request: Request, msg: str | None = None, err: str | None = None
    ) -> HTMLResponse:
        dash = await ingestor_repo.get_dashboard_summary()
        auth_statuses = await orchestrator.collect_auth_statuses()
        plugins_ctx = {p.provider_name: p.card_context() for p in mounted_plugins}
        tr_pending = bool(
            (plugins_ctx.get("trade_republic") or {}).get("status", {}).get("pending_2fa")
        )
        cd_pending = bool((plugins_ctx.get("comdirect") or {}).get("status", {}).get("pending_2fa"))
        configured_providers = {
            st.provider for st in auth_statuses if st.state != AuthState.NOT_CONFIGURED
        }
        eur_summary: dict[str, Any] | None = None
        totals = dash.get("totals_by_currency") or []
        if len(totals) > 1 or any(t["currency"] != "EUR" for t in totals):
            try:
                fx_today = date.today()
                cash_eur = Decimal("0")
                brok_eur = Decimal("0")
                fx_notes: list[str] = []
                all_converted = True
                for t in totals:
                    ccy = str(t["currency"]).upper()
                    c_val = Decimal(str(t["cash_total"]))
                    b_val = Decimal(str(t["brokerage_total"]))
                    if ccy == "EUR":
                        cash_eur += c_val
                        brok_eur += b_val
                    elif ccy in SUPPORTED_FX_CURRENCIES and active_fx_store.get_cache_info(ccy):
                        rate, fx_d = active_fx_store.lookup_rate(ccy, fx_today)
                        cash_eur += c_val / rate
                        brok_eur += b_val / rate
                        fx_notes.append(f"1 EUR = {rate} {ccy} ({fx_d})")
                    else:
                        all_converted = False
                if all_converted:
                    eur_summary = {
                        "cash_eur": cash_eur.quantize(Decimal("0.01")),
                        "brokerage_eur": brok_eur.quantize(Decimal("0.01")),
                        "combined_eur": (cash_eur + brok_eur).quantize(Decimal("0.01")),
                        "fx_note": ", ".join(fx_notes),
                    }
            except FxRateError:
                eur_summary = None

        return templates.TemplateResponse(
            request,
            "dashboard.html",
            {
                "base": _base_path(request),
                "page": "dashboard",
                "dash": dash,
                "eur_summary": eur_summary,
                "auth_statuses": auth_statuses,
                "plugins": plugins_ctx,
                "sync_providers": [
                    p
                    for p in orchestrator.available_providers()
                    if p not in {"trade_republic", "comdirect"} and p in configured_providers
                ],
                "auto_refresh": orchestrator.is_sync_running or tr_pending or cd_pending,
                "kv_count": kv_store.count(),
                "vault_doc_count": doc_vault.count() if doc_vault is not None else 0,
                "msg": clean_banner(msg),
                "err": clean_banner(err),
            },
        )

    @app.post("/prices/refresh")
    async def refresh_live_prices(
        request: Request, next_path: str = Form(default="/")
    ) -> RedirectResponse:
        dest = next_path if next_path in {"/", "/inspector"} else "/"
        try:
            res = await orchestrator.refresh_live_prices(force=True)
        except Exception as exc:
            return ingress_redirect(
                request, dest, err=f"Live price refresh failed ({type(exc).__name__})."
            )
        if res["positions"] == 0:
            return ingress_redirect(request, dest, msg="No open brokerage positions to price.")
        if res["updated"] == 0:
            return ingress_redirect(
                request,
                dest,
                err=f"Could not fetch live quotes for any of {res['positions']} position(s).",
            )
        suffix = f" ({res['failed']} unavailable)" if res["failed"] else ""
        return ingress_redirect(
            request,
            dest,
            msg=(
                f"Refreshed live prices for {res['updated']}/{res['positions']} position(s) "
                f"(Tradegate + Yahoo Finance){suffix}."
            ),
        )

    @app.post("/sync/now")
    async def sync_now(
        request: Request,
        lookback_days: int = Form(default=30),
        provider: str = Form(default=""),
        account_id: str = Form(default=""),
    ) -> RedirectResponse:
        days = max(1, min(lookback_days, 3650))
        clean_provider = provider.strip() or None
        if clean_provider is not None and clean_provider not in orchestrator.available_providers():
            return ingress_redirect(request, "/", err="Unknown sync provider.")
        parsed_acct: UUID | None = None
        if account_id.strip():
            if clean_provider is None:
                return ingress_redirect(
                    request, "/", err="Provider is required when syncing a single account."
                )
            try:
                parsed_acct = UUID(account_id.strip())
            except ValueError:
                return ingress_redirect(request, "/", err="Invalid account ID.")
        started = orchestrator.trigger_background_sync(
            lookback_days=days,
            psu_ip=extract_attended_psu_ip(request),
            provider=clean_provider,
            account_id=parsed_acct,
        )
        label = "max available history" if days >= 3650 else f"{days}d lookback"
        target = (
            f"{clean_provider} (selected account)"
            if parsed_acct is not None
            else (clean_provider or "all providers")
        )
        msg = (
            f"Background sync started for {target} ({label})."
            if started
            else "A sync is already running — refresh shortly for results."
        )
        return ingress_redirect(request, "/", msg=msg)

    @app.get("/reauth", response_class=HTMLResponse)
    async def reauth_page(
        request: Request, msg: str | None = None, err: str | None = None
    ) -> HTMLResponse:
        base = _base_path(request)
        plugin_cards = [
            (p.card_template, {p.provider_name: p.card_context()}) for p in mounted_plugins
        ]
        tr_pending = any(
            bool(ctx.get("trade_republic", {}).get("status", {}).get("pending_2fa"))
            for _, ctx in plugin_cards
        )
        cd_pending = any(
            bool(ctx.get("comdirect", {}).get("status", {}).get("pending_2fa"))
            for _, ctx in plugin_cards
        )
        fints_pending = any(
            bool((ctx.get("fints", {}).get("pending_tan") or {}).get("auto_polling"))
            for _, ctx in plugin_cards
        )
        return templates.TemplateResponse(
            request,
            "reauth.html",
            {
                "base": base,
                "page": "reauth",
                "plugin_cards": plugin_cards,
                "accounts_by_provider": await ingestor_repo.list_accounts_by_provider(),
                "auto_refresh": (
                    orchestrator.is_sync_running or tr_pending or cd_pending or fints_pending
                ),
                "msg": clean_banner(msg),
                "err": clean_banner(err),
            },
        )

    @app.get("/inspector", response_class=HTMLResponse)
    async def inspector_page(
        request: Request, msg: str | None = None, err: str | None = None
    ) -> HTMLResponse:
        brokerage = await ingestor_repo.get_brokerage_inspector_data(limit=100)
        return templates.TemplateResponse(
            request,
            "inspector.html",
            {
                "base": _base_path(request),
                "page": "inspector",
                "recent_transactions": await ingestor_repo.get_recent_transactions(limit=50),
                "msg": clean_banner(msg),
                "err": clean_banner(err),
                **brokerage,
            },
        )

    @app.get("/inspector/tx/{tx_id}", response_class=HTMLResponse)
    async def inspector_tx_evidence(request: Request, tx_id: UUID) -> HTMLResponse:
        tx = await ingestor_repo.get_transaction_evidence_keys(tx_id)
        if tx is None:
            raise HTTPException(status_code=404, detail="Transaction not found")
        gmail_keys = [k for k in tx["evidence_keys"] if k.startswith("gmail:")]
        raw_items = kv_store.get_many(gmail_keys, source_type="gmail_receipt")
        evidence_items = []
        for item in raw_items:
            msg_id = str(item.get("gmail_message_id") or "")
            gmail_url = (
                f"https://mail.google.com/mail/u/0/#all/{msg_id}"
                if _GMAIL_ID_RE.fullmatch(msg_id)
                else None
            )
            evidence_items.append({**item, "gmail_url": gmail_url})
        return templates.TemplateResponse(
            request,
            "inspector_evidence.html",
            {
                "base": _base_path(request),
                "page": "inspector",
                "tx": tx,
                "evidence_items": evidence_items,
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
                "msg": clean_banner(msg),
                "err": clean_banner(err),
            },
        )

    async def _schwab_accounts_map() -> dict[str, CanonicalAccount]:
        existing = (await ingestor_repo.list_accounts_by_provider("schwab")).get("schwab", [])
        return {
            str(a["external_id"]): CanonicalAccount(
                provider="schwab",
                institution_name="Charles Schwab",
                institution_country="US",
                external_id=str(a["external_id"]),
                alias=str(a["alias"]),
                account_type=AccountType(str(a["account_type"])),
                currency=str(a["currency"]),
            )
            for a in existing
        }

    @app.get("/vault", response_class=HTMLResponse)
    async def vault_page(
        request: Request,
        provider: str | None = None,
        msg: str | None = None,
        err: str | None = None,
    ) -> HTMLResponse:
        active_provider = provider.strip() if provider and provider.strip() else None
        if active_provider is not None and active_provider not in _VAULT_UPLOAD_PROVIDERS:
            active_provider = None
        all_docs = doc_vault.list_docs() if doc_vault is not None else []
        counts_by_provider: dict[str, int] = {}
        for d in all_docs:
            p = str(d.get("provider") or "unknown")
            counts_by_provider[p] = counts_by_provider.get(p, 0) + 1
        docs = (
            [d for d in all_docs if d.get("provider") == active_provider]
            if active_provider
            else all_docs
        )
        schwab_accounts = (await ingestor_repo.list_accounts_by_provider("schwab")).get(
            "schwab", []
        )
        return templates.TemplateResponse(
            request,
            "vault.html",
            {
                "base": _base_path(request),
                "page": "vault",
                "vault_enabled": doc_vault is not None,
                "docs": docs,
                "total_docs": len(all_docs),
                "counts_by_provider": dict(sorted(counts_by_provider.items())),
                "active_provider": active_provider,
                "schwab_accounts": schwab_accounts,
                "msg": clean_banner(msg),
                "err": clean_banner(err),
            },
        )

    @app.get("/vault/download/{doc_key:path}")
    async def vault_download(doc_key: str) -> Response:
        if doc_vault is None:
            raise HTTPException(status_code=404, detail="Document vault not configured")
        try:
            parse_doc_key(doc_key)
        except VaultError as exc:
            raise HTTPException(status_code=400, detail="Invalid document key") from exc
        found = doc_vault.get(doc_key)
        if found is None:
            raise HTTPException(status_code=404, detail="Document not found")
        raw_bytes, meta = found
        safe_name = sanitize_doc_filename(str(meta.get("filename") or ""), fallback="document.bin")
        raw_mime = str(meta.get("content_type") or "").split(";", 1)[0].strip().lower()
        media_type = raw_mime if raw_mime in _SAFE_DOWNLOAD_MIMES else "application/octet-stream"
        return Response(
            content=raw_bytes,
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
        )

    @app.post("/vault/upload")
    async def vault_upload(
        request: Request,
        files: Annotated[list[UploadFile], File()],
        provider: str = Form(default="manual"),
        account_external_id: str = Form(default=""),
        parse_now: bool = Form(default=False),
    ) -> RedirectResponse:
        if doc_vault is None:
            return ingress_redirect(request, "/vault", err="Document vault is not configured.")
        clean_provider = provider.strip().lower()
        if clean_provider not in _VAULT_UPLOAD_PROVIDERS:
            return ingress_redirect(request, "/vault", err="Invalid provider selected.")
        if not files or len(files) > _MAX_VAULT_UPLOAD_FILES:
            return ingress_redirect(
                request,
                "/vault",
                err=f"Select between 1 and {_MAX_VAULT_UPLOAD_FILES} file(s).",
            )

        schwab_map = await _schwab_accounts_map() if clean_provider == "schwab" else {}
        schwab_override = schwab_map.get(account_external_id.strip())
        if clean_provider == "schwab" and account_external_id.strip() and schwab_override is None:
            return ingress_redirect(request, "/vault", err="Selected Schwab account was not found.")

        archived = 0
        parsed_events = 0
        parse_errors = 0
        for upload in files:
            raw = await upload.read(MAX_DOC_BYTES + 1)
            if not raw:
                return ingress_redirect(request, "/vault", err="Uploaded file is empty.")
            if len(raw) > MAX_DOC_BYTES:
                return ingress_redirect(
                    request,
                    "/vault",
                    err=f"Uploaded file exceeds {MAX_DOC_BYTES // (1024 * 1024)} MiB limit.",
                )
            fname = str(upload.filename or "document.bin")
            if fname.lower().endswith(".pdf") and not raw.startswith(b"%PDF-"):
                return ingress_redirect(
                    request, "/vault", err=f"{sanitize_doc_filename(fname)} is not a valid PDF."
                )
            ctype = _infer_upload_content_type(raw, fname, upload.content_type)
            acct_ext = (
                schwab_override.external_id
                if schwab_override is not None
                else (
                    TR_DEPOT_ACCOUNT_ID
                    if clean_provider == "trade_republic"
                    else (
                        COMDIRECT_DEFAULT_DEPOT_ACCOUNT_ID if clean_provider == "comdirect" else ""
                    )
                )
            )
            extra_meta: dict[str, Any] = {"uploaded_manually": True}
            if schwab_override is not None:
                extra_meta["account_alias"] = schwab_override.alias
            doc_key = doc_vault.put(
                clean_provider,
                raw,
                filename=fname,
                content_type=ctype,
                account_external_id=acct_ext,
                metadata=extra_meta,
            )
            archived += 1
            if parse_now:
                found = doc_vault.get(doc_key)
                if found is not None:
                    try:
                        status, ev_count = await _reanalyze_vault_document(
                            ingestor_repo,
                            raw=found[0],
                            meta=found[1],
                            schwab_accounts_by_ext=schwab_map,
                            schwab_override=schwab_override,
                        )
                        if status == "parsed":
                            parsed_events += ev_count
                    except ValueError:
                        parse_errors += 1

        suffix = f" ({parsed_events} brokerage event(s) updated" if parse_now else ""
        if parse_now:
            suffix += f", {parse_errors} parse error(s))" if parse_errors else ")"
        return ingress_redirect(
            request,
            "/vault",
            msg=f"Archived {archived} document(s) under {clean_provider}{suffix}.",
        )

    @app.post("/vault/reanalyze")
    async def vault_reanalyze(
        request: Request,
        provider: str = Form(default="all"),
        doc_key: str = Form(default=""),
    ) -> RedirectResponse:
        if doc_vault is None:
            return ingress_redirect(request, "/vault", err="Document vault is not configured.")
        schwab_map = await _schwab_accounts_map()

        targets: list[str] = []
        clean_key = doc_key.strip()
        if clean_key:
            try:
                parse_doc_key(clean_key)
            except VaultError:
                return ingress_redirect(request, "/vault", err="Invalid document key.")
            targets = [clean_key]
        else:
            clean_provider = provider.strip().lower()
            if clean_provider == "all":
                targets = [str(d["doc_key"]) for d in doc_vault.list_docs()]
            elif clean_provider in _VAULT_UPLOAD_PROVIDERS:
                targets = [str(d["doc_key"]) for d in doc_vault.list_docs(clean_provider)]
            else:
                return ingress_redirect(request, "/vault", err="Invalid provider filter.")

        parsed_docs = 0
        updated_events = 0
        skipped_docs = 0
        failed_docs = 0

        # Group Trade Republic multi-PDF timeline items & comdirect Depot PDFs (so paired
        # Geschäftsabrechnung + Steuermitteilung PDFs merge cleanly)
        tr_groups: dict[str, list[tuple[bytes, dict[str, Any]]]] = {}
        cd_groups: dict[str, list[tuple[bytes, dict[str, Any]]]] = {}
        standalone: list[tuple[bytes, dict[str, Any]]] = []
        for key in targets:
            found = doc_vault.get(key)
            if found is None:
                continue
            raw_b, meta = found
            raw_ex = meta.get("metadata")
            ex: dict[str, Any] = raw_ex if isinstance(raw_ex, dict) else {}
            item_id = str(ex.get("timeline_item_id") or "").strip()
            if meta.get("provider") == "trade_republic" and item_id and not clean_key:
                tr_groups.setdefault(item_id, []).append((raw_b, meta))
            elif meta.get("provider") == "comdirect" and not clean_key:
                cd_ext = (
                    str(meta.get("account_external_id") or "").strip()
                    or COMDIRECT_DEFAULT_DEPOT_ACCOUNT_ID
                )
                cd_groups.setdefault(cd_ext, []).append((raw_b, meta))
            else:
                standalone.append((raw_b, meta))

        if tr_groups:
            tr_acct = CanonicalAccount(
                provider="trade_republic",
                institution_name="Trade Republic",
                institution_country="DE",
                external_id=TR_DEPOT_ACCOUNT_ID,
                alias="trade_republic_depot",
                account_type=AccountType.BROKERAGE,
                currency="EUR",
            )
            tr_acct_id = await ingestor_repo.upsert_account(tr_acct)
            for item_id, group in tr_groups.items():
                group.sort(
                    key=lambda pair: str(
                        (pair[1].get("metadata") or {}).get("doc_title")
                        or pair[1].get("filename")
                        or ""
                    )
                )
                parsed_list: list[CanonicalBrokerageEvent] = []
                for raw_b, meta in group:
                    if not raw_b.startswith(b"%PDF-"):
                        skipped_docs += 1
                        continue
                    try:
                        ev = await asyncio.to_thread(parse_trade_republic_pdf, raw_b)
                        ev = ev.model_copy(
                            update={"source_doc_key": str(meta.get("doc_key") or "")}
                        )
                        parsed_list.append(ev)
                        parsed_docs += 1
                    except ValueError:
                        skipped_docs += 1
                if parsed_list:
                    combined = combine_trade_republic_pdf_events(parsed_list).model_copy(
                        update={
                            "dedup_key": f"tr:ws:{item_id}",
                            "raw_external_id": item_id,
                            "raw_payload": {"source": "trade_republic_api_pdf"},
                        }
                    )
                    updated_events += await ingestor_repo.insert_brokerage_events(
                        tr_acct_id, [combined], replace_on_conflict=True
                    )

        for cd_ext, cd_docs in cd_groups.items():
            cd_acct = CanonicalAccount(
                provider="comdirect",
                institution_name="comdirect",
                institution_country="DE",
                external_id=cd_ext,
                alias="comdirect_depot",
                account_type=AccountType.BROKERAGE,
                currency="EUR",
            )
            cd_acct_id = await ingestor_repo.upsert_account(cd_acct)
            cd_parsed: list[CanonicalBrokerageEvent] = []
            for raw_b, meta in cd_docs:
                if not raw_b.startswith(b"%PDF-"):
                    skipped_docs += 1
                    continue
                try:
                    ev = await asyncio.to_thread(
                        parse_comdirect_pdf, raw_b, account_external_id=cd_ext
                    )
                    raw_ex = meta.get("metadata")
                    ex_d: dict[str, Any] = raw_ex if isinstance(raw_ex, dict) else {}
                    doc_id = str(ex_d.get("comdirect_doc_id") or "").strip()
                    ev = ev.model_copy(
                        update={
                            "source_doc_key": str(meta.get("doc_key") or ""),
                            "raw_payload": {
                                **ev.raw_payload,
                                **({"comdirect_doc_id": doc_id} if doc_id else {}),
                            },
                        }
                    )
                    cd_parsed.append(ev)
                    parsed_docs += 1
                except ValueError:
                    skipped_docs += 1
            if cd_parsed:
                merged_cd = combine_comdirect_pdf_events(cd_parsed)
                updated_events += await ingestor_repo.insert_brokerage_events(
                    cd_acct_id, merged_cd, replace_on_conflict=True
                )

        for raw_b, meta in standalone:
            try:
                status, ev_count = await _reanalyze_vault_document(
                    ingestor_repo,
                    raw=raw_b,
                    meta=meta,
                    schwab_accounts_by_ext=schwab_map,
                )
                if status == "parsed":
                    parsed_docs += 1
                    updated_events += ev_count
                else:
                    skipped_docs += 1
            except ValueError:
                failed_docs += 1

        return ingress_redirect(
            request,
            "/vault",
            msg=(
                f"Re-analyzed {parsed_docs} document(s) → {updated_events} brokerage event(s) "
                f"upserted ({skipped_docs} skipped, {failed_docs} failed)."
            ),
        )

    @app.get("/fifo", response_class=HTMLResponse)
    async def fifo_page(
        request: Request,
        account_id: str | None = None,
        tax_year: str | None = None,
        security: str | None = None,
        only_sales: str | None = None,
        show_all: str | None = None,
        msg: str | None = None,
        err: str | None = None,
    ) -> HTMLResponse:
        report, fx_infos, fx_err = await _build_fifo_report()
        sel_acct = (account_id or "").strip() or None
        sel_sec = (security or "").strip().upper() or None
        sel_year: int | None = None
        if tax_year and tax_year.strip().isdigit():
            sel_year = int(tax_year.strip())
        sales_only = only_sales in {"1", "true", "on", "yes"}
        expand_all = show_all in {"1", "true", "on", "yes"}

        accounts_opts: list[tuple[str, str]] = []
        years_opts: list[int] = []
        sec_opts: list[str] = []
        filtered_entries = []
        total_matching_entries = 0
        entries_truncated = False
        filtered_open = []
        filtered_annual = []
        filtered_totals = []
        filtered_kap = []
        filtered_income = []
        default_report_year = date.today().year - 1
        default_report_acct = ""

        if report is not None:
            accounts_opts = sorted(
                {(e.account_id, e.account_alias) for e in report.entries}
                | {(i.account_id, i.account_alias) for i in report.income_entries},
                key=lambda x: x[1],
            )
            years_opts = sorted(
                {e.tax_year for e in report.entries} | {i.tax_year for i in report.income_entries},
                reverse=True,
            )
            sec_opts = sorted({e.security_key for e in report.entries})
            if years_opts:
                default_report_year = (
                    sel_year
                    if sel_year is not None
                    else (
                        date.today().year - 1
                        if (date.today().year - 1) in years_opts
                        else years_opts[0]
                    )
                )
            foreign_kap = [k for k in report.kap_summary if k.is_foreign]
            if sel_acct:
                default_report_acct = sel_acct
            elif foreign_kap:
                default_report_acct = foreign_kap[0].account_id

            filtered_entries = [
                e
                for e in report.entries
                if (not sel_acct or e.account_id == sel_acct)
                and (sel_year is None or e.tax_year == sel_year)
                and (not sel_sec or e.security_key == sel_sec)
                and (not sales_only or e.kind in {"sell", "exercise_and_sell"})
            ]
            filtered_entries.reverse()  # newest first for reading; CSV export stays chronological
            total_matching_entries = len(filtered_entries)
            # Keep DOM fast (~40 KB instead of >1 MB) unless user picked a year or clicked Show All
            if sel_year is None and not expand_all and total_matching_entries > 100:
                filtered_entries = filtered_entries[:100]
                entries_truncated = True
            filtered_open = [
                p
                for p in report.open_positions
                if (not sel_acct or p.account_id == sel_acct)
                and (not sel_sec or p.security_key == sel_sec)
            ]
            filtered_annual = [
                a
                for a in report.annual_summary
                if (not sel_acct or a.account_id == sel_acct)
                and (sel_year is None or a.tax_year == sel_year)
                and (not sel_sec or a.security_key == sel_sec)
            ]
            filtered_totals = [
                t
                for t in report.annual_totals_eur
                if (sel_year is None or t["tax_year"] == sel_year)
            ]
            filtered_kap = [
                k
                for k in report.kap_summary
                if (not sel_acct or k.account_id == sel_acct)
                and (sel_year is None or k.tax_year == sel_year)
            ]
            filtered_income = [
                i
                for i in report.income_entries
                if (not sel_acct or i.account_id == sel_acct)
                and (sel_year is None or i.tax_year == sel_year)
                and (not sel_sec or i.security_key == sel_sec)
            ]
            filtered_income.reverse()

        irr_report: IrrVsFifoReport | None = None
        irr_rows: list[IrrVsFifoRow] = []
        if report is not None:
            irr_report = compute_irr_vs_fifo(report, fx_lookup=active_fx_store.lookup_rate)
            sec_filtered = [
                r
                for r in irr_report.by_security
                if (not sel_acct or r.account_id == sel_acct)
                and (not sel_sec or r.security_key == sel_sec)
            ]
            acct_filtered = [
                r
                for r in irr_report.by_account
                if (not sel_acct or r.account_id == sel_acct) and not sel_sec
            ]
            irr_rows = sec_filtered + acct_filtered
            if irr_report.portfolio is not None and not sel_acct and not sel_sec:
                irr_rows.append(irr_report.portfolio)

        return templates.TemplateResponse(
            request,
            "fifo.html",
            {
                "base": _base_path(request),
                "page": "fifo",
                "fx_infos": fx_infos,
                "report": report,
                "irr_report": irr_report,
                "irr_rows": irr_rows,
                "entries": filtered_entries,
                "total_matching_entries": total_matching_entries,
                "entries_truncated": entries_truncated,
                "open_positions": filtered_open,
                "annual_summary": filtered_annual,
                "annual_totals": filtered_totals,
                "kap_summary": filtered_kap,
                "income_entries": filtered_income,
                "accounts_opts": accounts_opts,
                "years_opts": years_opts,
                "sec_opts": sec_opts,
                "default_report_year": default_report_year,
                "default_report_acct": default_report_acct,
                "sel_acct": sel_acct or "",
                "sel_year": str(sel_year) if sel_year is not None else "",
                "sel_sec": sel_sec or "",
                "only_sales": sales_only,
                "msg": clean_banner(msg),
                "err": clean_banner(err or fx_err),
            },
        )

    @app.get("/fifo/export.csv")
    async def fifo_export_csv(mode: str = "ledger") -> Response:
        report, _, fx_err = await _build_fifo_report()
        if report is None:
            raise HTTPException(status_code=503, detail=fx_err or "FX rates unavailable")

        buf = io.StringIO()
        writer = csv.writer(buf)
        if mode == "income":
            writer.writerow(
                [
                    "tax_year",
                    "trade_date",
                    "account",
                    "country",
                    "event_type",
                    "security",
                    "currency",
                    "gross_native",
                    "fx_rate_1eur",
                    "fx_date",
                    "gross_eur",
                    "foreign_tax_paid_native",
                    "foreign_tax_paid_eur",
                    "german_tax_paid_eur",
                ]
            )
            for inc in report.income_entries:
                writer.writerow(
                    [
                        inc.tax_year,
                        inc.trade_date.isoformat(),
                        _csv_safe_text(inc.account_alias),
                        inc.institution_country,
                        inc.event_type,
                        _csv_safe_text(inc.security_key),
                        inc.currency,
                        str(inc.gross_native),
                        str(inc.fx_rate),
                        inc.fx_date.isoformat(),
                        str(inc.gross_eur),
                        str(inc.foreign_wht_native),
                        str(inc.foreign_wht_eur),
                        str(inc.german_tax_eur),
                    ]
                )
            fname = "ha_finance_dividends_interest_taxes.csv"
        elif mode == "lots":
            writer.writerow(
                [
                    "tax_year",
                    "sale_date",
                    "account",
                    "security",
                    "currency",
                    "lot_vest_or_buy_date",
                    "qty_consumed",
                    "unit_cost_native",
                    "cost_native",
                    "acq_fx_eur_per_1_eur",
                    "acq_fx_date",
                    "cost_eur",
                    "proceeds_native",
                    "fees_native",
                    "sale_fx_eur_per_1_eur",
                    "sale_fx_date",
                    "proceeds_eur",
                    "fees_eur",
                    "gain_loss_eur_method_a",
                    "gain_loss_eur_method_b",
                    "fx_effect_eur",
                ]
            )
            for e in report.entries:
                if e.kind != "sell":
                    continue
                for sl in e.consumed_lots:
                    writer.writerow(
                        [
                            e.tax_year,
                            e.trade_date.isoformat(),
                            _csv_safe_text(e.account_alias),
                            _csv_safe_text(e.security_key),
                            e.currency,
                            sl.lot_date.isoformat(),
                            str(sl.qty),
                            str(sl.unit_cost_native),
                            str(sl.cost_native),
                            str(sl.acq_fx_rate),
                            sl.acq_fx_date.isoformat(),
                            str(sl.cost_eur),
                            str(sl.proceeds_native),
                            str(sl.fees_native),
                            str(e.fx_rate),
                            e.fx_date.isoformat(),
                            str(sl.proceeds_eur),
                            str(sl.fees_eur),
                            str(sl.gain_loss_eur),
                            str(sl.gain_loss_method_b_eur),
                            str(sl.fx_effect_eur),
                        ]
                    )
            fname = "ha_finance_fifo_sales_lots.csv"
        else:
            writer.writerow(
                [
                    "trade_date",
                    "tax_year",
                    "account",
                    "security",
                    "kind",
                    "event_type",
                    "currency",
                    "quantity",
                    "running_qty",
                    "unit_price_native",
                    "gross_native",
                    "fees_native",
                    "fx_rate_1eur",
                    "fx_date",
                    "gross_eur",
                    "fees_eur",
                    "fifo_cost_basis_eur",
                    "gain_loss_eur_method_a",
                    "gain_loss_eur_method_b",
                    "fx_effect_eur",
                    "lots_consumed",
                    "unmatched_qty",
                    "note",
                ]
            )
            for e in report.entries:
                writer.writerow(
                    [
                        e.trade_date.isoformat(),
                        e.tax_year,
                        _csv_safe_text(e.account_alias),
                        _csv_safe_text(e.security_key),
                        e.kind,
                        e.event_type,
                        e.currency,
                        str(e.quantity),
                        str(e.running_qty),
                        str(e.unit_price_native) if e.unit_price_native is not None else "",
                        str(e.gross_native) if e.gross_native is not None else "",
                        str(e.fees_native),
                        str(e.fx_rate),
                        e.fx_date.isoformat(),
                        str(e.gross_eur) if e.gross_eur is not None else "",
                        str(e.fees_eur),
                        str(e.cost_basis_eur) if e.cost_basis_eur is not None else "",
                        str(e.gain_loss_eur) if e.gain_loss_eur is not None else "",
                        str(e.gain_loss_method_b_eur)
                        if e.gain_loss_method_b_eur is not None
                        else "",
                        str(e.fx_effect_eur) if e.fx_effect_eur is not None else "",
                        len(e.consumed_lots),
                        str(e.unmatched_qty),
                        _csv_safe_text(e.note),
                    ]
                )
            fname = "ha_finance_fifo_running_ledger.csv"

        return Response(
            content=buf.getvalue().encode("utf-8"),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )

    def _filter_tax_report(
        report: FifoLedgerReport,
        *,
        tax_year: int,
        account_id: str | None,
        scope: str,
    ) -> dict[str, Any]:
        sel_acct = (account_id or "").strip() or None
        foreign_only = scope.strip().lower() != "all"
        kap_rows = [
            k
            for k in report.kap_summary
            if k.tax_year == tax_year
            and (not sel_acct or k.account_id == sel_acct)
            and (not foreign_only or k.is_foreign)
        ]
        if not kap_rows and foreign_only and not sel_acct:
            foreign_only = False
            kap_rows = [k for k in report.kap_summary if k.tax_year == tax_year]
        allowed_accts = {k.account_id for k in kap_rows}
        if sel_acct:
            allowed_accts.add(sel_acct)

        sales = [
            e
            for e in report.entries
            if e.tax_year == tax_year
            and e.kind == "sell"
            and (not allowed_accts or e.account_id in allowed_accts)
        ]
        exercises = [
            e
            for e in report.entries
            if e.tax_year == tax_year
            and e.kind == "exercise_and_sell"
            and (not allowed_accts or e.account_id in allowed_accts)
        ]
        incomes = [
            i
            for i in report.income_entries
            if i.tax_year == tax_year and (not allowed_accts or i.account_id in allowed_accts)
        ]

        # Grand totals across selected sales & income rows
        tot_proceeds_eur = sum((e.gross_eur or Decimal("0") for e in sales), Decimal("0"))
        tot_fees_eur = sum((e.fees_eur for e in sales), Decimal("0"))
        tot_cost_eur = sum((e.cost_basis_eur or Decimal("0") for e in sales), Decimal("0"))
        tot_gain_a_eur = sum((e.gain_loss_eur or Decimal("0") for e in sales), Decimal("0"))
        tot_gain_b_eur = sum(
            (e.gain_loss_method_b_eur or Decimal("0") for e in sales), Decimal("0")
        )
        tot_div_eur = sum(
            (i.gross_eur for i in incomes if i.event_type in {"dividend", "distribution"}),
            Decimal("0"),
        )
        tot_int_eur = sum(
            (i.gross_eur for i in incomes if i.event_type == "interest"), Decimal("0")
        )
        tot_vorab_eur = sum(
            (i.gross_eur for i in incomes if i.event_type == "vorabpauschale"), Decimal("0")
        )
        tot_foreign_tax_eur = sum((i.foreign_wht_eur for i in incomes), Decimal("0"))
        tot_german_tax_eur = sum((i.german_tax_eur for i in incomes), Decimal("0"))
        tot_kap_z19 = tot_gain_a_eur + tot_div_eur + tot_int_eur + tot_vorab_eur
        tot_kap_z20 = sum(
            (e.gain_loss_eur for e in sales if e.gain_loss_eur and e.gain_loss_eur > 0),
            Decimal("0"),
        )
        tot_kap_z23 = sum(
            (abs(e.gain_loss_eur) for e in sales if e.gain_loss_eur and e.gain_loss_eur < 0),
            Decimal("0"),
        )
        return {
            "tax_year": tax_year,
            "scope": "foreign" if foreign_only else "all",
            "kap_rows": kap_rows,
            "sales": sales,
            "exercises": exercises,
            "incomes": incomes,
            "totals": {
                "proceeds_eur": tot_proceeds_eur,
                "fees_eur": tot_fees_eur,
                "cost_eur": tot_cost_eur,
                "gain_a_eur": tot_gain_a_eur,
                "gain_b_eur": tot_gain_b_eur,
                "fx_effect_eur": tot_gain_a_eur - tot_gain_b_eur,
                "dividends_eur": tot_div_eur,
                "interest_eur": tot_int_eur,
                "vorabpauschale_eur": tot_vorab_eur,
                "foreign_tax_eur": tot_foreign_tax_eur,
                "german_tax_eur": tot_german_tax_eur,
                "kap_z19_eur": tot_kap_z19,
                "kap_z20_eur": tot_kap_z20,
                "kap_z23_eur": tot_kap_z23,
            },
        }

    @app.get("/fifo/tax-report/{tax_year}", response_class=HTMLResponse)
    async def fifo_tax_report_html(
        request: Request,
        tax_year: int,
        account_id: str | None = None,
        scope: str = "foreign",
    ) -> HTMLResponse:
        if not (1990 <= tax_year <= 2100):
            raise HTTPException(status_code=400, detail="Invalid tax year")
        report, fx_infos, fx_err = await _build_fifo_report()
        if report is None:
            raise HTTPException(status_code=503, detail=fx_err or "FX rates unavailable")
        ctx = _filter_tax_report(report, tax_year=tax_year, account_id=account_id, scope=scope)
        return templates.TemplateResponse(
            request,
            "tax_report.html",
            {
                "base": _base_path(request),
                "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
                "fx_infos": fx_infos,
                "account_id": (account_id or "").strip(),
                **ctx,
            },
        )

    @app.get("/fifo/tax-report/{tax_year}/pdf")
    async def fifo_tax_report_pdf(
        tax_year: int,
        account_id: str | None = None,
        scope: str = "foreign",
    ) -> Response:
        if not (1990 <= tax_year <= 2100):
            raise HTTPException(status_code=400, detail="Invalid tax year")
        report, _, fx_err = await _build_fifo_report()
        if report is None:
            raise HTTPException(status_code=503, detail=fx_err or "FX rates unavailable")
        ctx = _filter_tax_report(report, tax_year=tax_year, account_id=account_id, scope=scope)
        pdf_bytes = await asyncio.to_thread(render_anlage_kap_pdf, ctx)
        fname = f"Anlage_KAP_Berechnungsnachweis_{tax_year}.pdf"
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )

    @app.get("/fifo/tax-report", response_model=None)
    async def fifo_tax_report_dispatch(
        request: Request,
        tax_year: int,
        account_id: str = "",
        fmt: str = "pdf",
    ) -> Response:
        clean_fmt = fmt.strip().lower()
        clean_acct = account_id.strip()
        scope = "all" if clean_acct else "foreign"
        if clean_fmt == "csv":
            return await fifo_tax_report_csv(
                tax_year=tax_year, account_id=clean_acct or None, scope=scope
            )
        if clean_fmt == "html":
            return await fifo_tax_report_html(
                request=request, tax_year=tax_year, account_id=clean_acct or None, scope=scope
            )
        return await fifo_tax_report_pdf(
            tax_year=tax_year, account_id=clean_acct or None, scope=scope
        )

    @app.get("/fifo/tax-report/{tax_year}/csv")
    async def fifo_tax_report_csv(
        tax_year: int,
        account_id: str | None = None,
        scope: str = "foreign",
    ) -> Response:
        if not (1990 <= tax_year <= 2100):
            raise HTTPException(status_code=400, detail="Invalid tax year")
        report, _, fx_err = await _build_fifo_report()
        if report is None:
            raise HTTPException(status_code=503, detail=fx_err or "FX rates unavailable")
        ctx = _filter_tax_report(report, tax_year=tax_year, account_id=account_id, scope=scope)

        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow([f"Anlage KAP Calculation Report — Tax Year {tax_year}"])
        w.writerow(
            [
                "Method: German FIFO (§ 20 Abs. 4 Satz 1 & 7 EStG, separate-date FX conversion); "
                "FX Source: Deutsche Bundesbank / ECB Daily Reference Rates (BBEX3)"
            ]
        )
        w.writerow([])

        # Section 1: Summary
        t = ctx["totals"]
        w.writerow(["SECTION 1: ANLAGE KAP SUMMARY (EUR)"])
        w.writerow(["Line / Metric", "Amount (EUR)"])
        w.writerow(
            [
                "Zeile 19 — Total Capital Income (Stock Net Gain + Dividends + Interest)",
                f"{t['kap_z19_eur']:.2f}",
            ]
        )
        w.writerow(
            ["Zeile 20 — Stock Sale Gains (Aktienveräußerungsgewinne)", f"{t['kap_z20_eur']:.2f}"]
        )
        w.writerow(
            ["Zeile 23 — Stock Sale Losses (Aktienveräußerungsverluste)", f"{t['kap_z23_eur']:.2f}"]
        )
        w.writerow(["Dividends & Distributions (Gross)", f"{t['dividends_eur']:.2f}"])
        w.writerow(
            ["Interest & Vorabpauschale", f"{(t['interest_eur'] + t['vorabpauschale_eur']):.2f}"]
        )
        w.writerow(
            [
                "Zeile 41 — Foreign Tax Paid (Anrechenbare ausländische Quellensteuer)",
                f"{t['foreign_tax_eur']:.2f}",
            ]
        )
        w.writerow([])

        # Section 2: Stock Sales & Consumed FIFO Lots (matching user's spreadsheet layout)
        w.writerow(["SECTION 2: STOCK SALES & FIFO LOT BREAKDOWN"])
        w.writerow(
            [
                "Row Type",
                "Sale Date",
                "Account",
                "Security",
                "Grant / Award ID",
                "Vest / Buy Date",
                "Shares",
                "Price (Native)",
                "Currency",
                "Proceeds (Native)",
                "Fees (Native)",
                "Cost Basis (Native)",
                "Gain/Loss (Native)",
                "Sale FX (1 EUR = X)",
                "Sale FX Date",
                "Acq FX (1 EUR = X)",
                "Acq FX Date",
                "Proceeds (EUR)",
                "Fees (EUR)",
                "Cost Basis (EUR)",
                "Gain/Loss EUR (Method a)",
                "Gain/Loss EUR (Method b)",
            ]
        )
        for e in ctx["sales"]:
            cost_nat = sum((sl.cost_native for sl in e.consumed_lots), Decimal("0"))
            gain_nat = (e.gross_native or Decimal("0")) - e.fees_native - cost_nat
            w.writerow(
                [
                    "SALE",
                    e.trade_date.isoformat(),
                    _csv_safe_text(e.account_alias),
                    _csv_safe_text(e.security_key),
                    "",
                    "",
                    str(e.quantity),
                    str(e.unit_price_native or ""),
                    e.currency,
                    str(e.gross_native or ""),
                    str(e.fees_native),
                    f"{cost_nat:.4f}",
                    f"{gain_nat:.4f}",
                    str(e.fx_rate),
                    e.fx_date.isoformat(),
                    "",
                    "",
                    f"{(e.gross_eur or Decimal('0')):.2f}",
                    f"{e.fees_eur:.2f}",
                    f"{(e.cost_basis_eur or Decimal('0')):.2f}",
                    f"{(e.gain_loss_eur or Decimal('0')):.2f}",
                    f"{(e.gain_loss_method_b_eur or Decimal('0')):.2f}",
                ]
            )
            for sl in e.consumed_lots:
                sl_gain_nat = sl.proceeds_native - sl.fees_native - sl.cost_native
                w.writerow(
                    [
                        "  FIFO LOT",
                        e.trade_date.isoformat(),
                        _csv_safe_text(e.account_alias),
                        _csv_safe_text(e.security_key),
                        _csv_safe_text(sl.award_id or ""),
                        sl.lot_date.isoformat(),
                        str(sl.qty),
                        str(sl.unit_cost_native),
                        e.currency,
                        str(sl.proceeds_native),
                        str(sl.fees_native),
                        str(sl.cost_native),
                        f"{sl_gain_nat:.4f}",
                        str(e.fx_rate),
                        e.fx_date.isoformat(),
                        str(sl.acq_fx_rate),
                        sl.acq_fx_date.isoformat(),
                        f"{sl.proceeds_eur:.2f}",
                        f"{sl.fees_eur:.2f}",
                        f"{sl.cost_eur:.2f}",
                        f"{sl.gain_loss_eur:.2f}",
                        f"{sl.gain_loss_method_b_eur:.2f}",
                    ]
                )
        w.writerow(
            [
                "SALES GRAND TOTAL",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "EUR",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                f"{t['proceeds_eur']:.2f}",
                f"{t['fees_eur']:.2f}",
                f"{t['cost_eur']:.2f}",
                f"{t['gain_a_eur']:.2f}",
                f"{t['gain_b_eur']:.2f}",
            ]
        )
        w.writerow([])

        # Section 3: Dividends, Interest & Foreign Tax Paid
        w.writerow(["SECTION 3: DIVIDENDS, INTEREST & FOREIGN TAX PAID"])
        w.writerow(
            [
                "Date",
                "Account",
                "Type",
                "Security",
                "Currency",
                "Gross (Native)",
                "Foreign Tax Paid (Native)",
                "FX Rate (1 EUR = X)",
                "FX Date",
                "Gross (EUR)",
                "Foreign Tax Paid (EUR)",
            ]
        )
        for inc in ctx["incomes"]:
            w.writerow(
                [
                    inc.trade_date.isoformat(),
                    _csv_safe_text(inc.account_alias),
                    "Foreign Tax Paid" if inc.event_type == "tax_adjustment" else inc.event_type,
                    _csv_safe_text(inc.security_key),
                    inc.currency,
                    str(inc.gross_native),
                    str(inc.foreign_wht_native),
                    str(inc.fx_rate),
                    inc.fx_date.isoformat(),
                    f"{inc.gross_eur:.2f}",
                    f"{inc.foreign_wht_eur:.2f}",
                ]
            )
        w.writerow(
            [
                "INCOME GRAND TOTAL",
                "",
                "",
                "",
                "EUR",
                "",
                "",
                "",
                "",
                f"{(t['dividends_eur'] + t['interest_eur'] + t['vorabpauschale_eur']):.2f}",
                f"{t['foreign_tax_eur']:.2f}",
            ]
        )

        fname = f"Anlage_KAP_Calculation_{tax_year}.csv"
        return Response(
            content=buf.getvalue().encode("utf-8"),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )

    @app.get("/agent", response_class=HTMLResponse)
    async def agent_admin_page(
        request: Request, msg: str | None = None, err: str | None = None
    ) -> HTMLResponse:
        return await _render_agent_admin(request, msg=msg, err=err)

    @app.post("/admin/agent-token/rotate", response_class=HTMLResponse)
    async def rotate_agent_token(request: Request) -> HTMLResponse:
        token = token_manager.rotate_token()
        return await _render_agent_admin(
            request,
            new_token=token,
            msg="New AGENT_TOKEN generated. Copy it now — it will never be displayed again.",
        )

    @app.post("/admin/rollback/{batch_id}")
    async def rollback_batch(request: Request, batch_id: UUID) -> RedirectResponse:
        try:
            res = await ingestor_repo.rollback_batch(batch_id)
            return ingress_redirect(
                request,
                "/agent",
                msg=f"Rolled back batch {batch_id} ({res['restored_transactions']} txs)",
            )
        except (LookupError, ValueError) as exc:
            return ingress_redirect(request, "/agent", err=str(exc))

    return app
