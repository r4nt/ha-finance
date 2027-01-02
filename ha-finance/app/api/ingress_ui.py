"""Isolated Home Assistant Ingress Admin & Re-Auth UI (:8099, Jinja2 server-rendered HTML).

Provider-specific /reauth/<provider>/* routes and cards live inside each connector's own
self-contained package (app/connectors/<provider>/) and mount dynamically via ReauthPlugin.
"""

from __future__ import annotations

import asyncio
import contextlib
import csv
import io
import json
import os
import re
import secrets
import socket
import tempfile
import time
import zipfile
from collections.abc import Sequence
from datetime import UTC, date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlencode
from uuid import UUID

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from jinja2 import ChoiceLoader, DictLoader, Environment, FileSystemLoader
from starlette.background import BackgroundTask
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from app.backup.service import BackupError, export_vault_zip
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
from app.connectors.flatex.pdf_parser import (
    FLATEX_DEFAULT_DEPOT_ACCOUNT_ID,
    combine_flatex_pdf_events,
    parse_flatex_pdf,
)
from app.connectors.schwab.json_import import parse_schwab_json_export
from app.connectors.trade_republic.pdf_parser import (
    TR_DEPOT_ACCOUNT_ID,
    combine_trade_republic_pdf_events,
    parse_trade_republic_pdf,
)
from app.db.repositories import IngestorRepository
from app.domain.models import (
    AccountType,
    AuthState,
    CanonicalAccount,
    CanonicalBrokerageEvent,
    ClassificationRuleUpsertRequest,
    FlowType,
    RuleDirection,
    StaticMatchRunRequest,
    StaticStage,
    TripUpsertRequest,
)
from app.evidence.kv_store import EvidenceKVStore
from app.fx.bundesbank import SUPPORTED_FX_CURRENCIES, BundesbankFxStore, FxRateError
from app.ledger.channel import VALID_TX_CHANNELS
from app.ledger.fifo import FifoLedgerReport, compute_fifo_ledger
from app.ledger.irr import IrrVsFifoReport, IrrVsFifoRow, compute_irr_vs_fifo
from app.ledger.spending import compute_spending_analytics
from app.ledger.tax_pdf import render_anlage_kap_pdf
from app.ledger.trips import ClusterBy, YearMode, compute_trip_analytics
from app.scheduler.runner import SyncOrchestrator
from app.security.auth import (
    ensure_ingress_origin,
    ensure_same_origin_post,
    make_csrf_token,
    sanitize_ingress_base_path,
)
from app.security.doc_vault import (
    MAX_DOC_BYTES,
    DocumentVault,
    parse_doc_key,
    sanitize_doc_filename,
)
from app.security.vault import AgentTokenManager, SecretVault, VaultError

APP_DIR = Path(__file__).resolve().parents[1]
TEMPLATES_DIR = APP_DIR / "templates"
CONNECTORS_DIR = APP_DIR / "connectors"
STATIC_DIR = APP_DIR / "static"

_STATIC_ASSETS: dict[str, str] = {
    "app.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
}

_CARD_TEMPLATE_RE = re.compile(r"\A[a-z0-9_]+/reauth_card\.html\Z")
_GMAIL_ID_RE = re.compile(r"\A[A-Za-z0-9]{1,64}\Z", re.ASCII)
_VAULT_UPLOAD_PROVIDERS: frozenset[str] = frozenset(
    {"trade_republic", "schwab", "comdirect", "flatex", "dkb", "gmail", "manual"}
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
_MAX_VAULT_ZIP_BYTES = 50 * 1024 * 1024  # 50 MiB compressed bulk ZIP upload
_MAX_VAULT_ZIP_MEMBERS = 250
_ALLOWED_ZIP_MEMBER_EXTS: frozenset[str] = frozenset({".pdf", ".json", ".xlsx", ".csv"})
_INGRESS_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
)


def _fmt_money(val: Any, decimals: int = 2) -> str:
    if val is None or val == "":
        return "—"
    try:
        num = Decimal(str(val))
    except Exception:
        return str(val)
    return f"{num:,.{decimals}f}"


def _fmt_signed_money(val: Any, decimals: int = 2) -> str:
    if val is None or val == "":
        return "—"
    try:
        num = Decimal(str(val))
    except Exception:
        return str(val)
    sign = "+" if num > 0 else ""
    return f"{sign}{num:,.{decimals}f}"


def _fmt_qty(val: Any) -> str:
    if val is None or val == "":
        return "—"
    try:
        num = Decimal(str(val))
    except Exception:
        return str(val)
    txt = f"{num:,.4f}".rstrip("0").rstrip(".")
    return txt or "0"


def _fmt_short_dt(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, datetime):
        return val.strftime("%Y-%m-%d %H:%M")
    if isinstance(val, date):
        return val.isoformat()
    s = str(val)
    return s[:16].replace("T", " ")


def _provider_monogram(provider: str | None, institution: str | None = None) -> str:
    label = (institution or provider or "?").strip()
    low = label.lower()
    if "comdirect" in low:
        return "CD"
    if "dkb" in low:
        return "DKB"
    if "trade republic" in low or "trade_republic" in low:
        return "TR"
    if "schwab" in low:
        return "CS"
    if "paypal" in low:
        return "PP"
    if "gmail" in low:
        return "GM"
    if "fints" in low:
        return "FT"
    if "banking4" in low:
        return "B4"
    parts = [p for p in re.split(r"[\s_\-]+", label) if p]
    if len(parts) >= 2:
        return (parts[0][0] + parts[1][0]).upper()
    return label[:2].upper() or "?"


def _apply_security_headers(resp: Response) -> Response:
    resp.headers["Cache-Control"] = "no-store, private"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = _INGRESS_CSP
    return resp


_POST_FORM_TAG_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE)
_FORM_METHOD_POST_RE = re.compile(r"""\bmethod\s*=\s*["']?post["']?\b""", re.IGNORECASE)
_FORM_ACTION_RE = re.compile(r"""(\baction\s*=\s*["'])([^"']*)(["'])""", re.IGNORECASE)


def _inject_csrf_into_html(html: str, token: str) -> str:
    """Attach server-signed _csrf query param to POST forms and meta tag for fetch() calls."""

    def _rewrite_form(match: re.Match[str]) -> str:
        tag = match.group(0)
        if not _FORM_METHOD_POST_RE.search(tag):
            return tag

        def _rewrite_action(am: re.Match[str]) -> str:
            url = am.group(2)
            if "_csrf=" in url:
                return am.group(0)
            base_url, hash_sep, frag = url.partition("#")
            sep = "&" if "?" in base_url else "?"
            return f"{am.group(1)}{base_url}{sep}_csrf={token}{hash_sep}{frag}{am.group(3)}"

        return _FORM_ACTION_RE.sub(_rewrite_action, tag, count=1)

    html = _POST_FORM_TAG_RE.sub(_rewrite_form, html)
    meta = f'<meta name="ha-csrf" content="{token}">'
    if "</head>" in html and 'name="ha-csrf"' not in html:
        html = html.replace("</head>", f"  {meta}\n</head>", 1)
    return html


class _IngressSecurityMiddleware(BaseHTTPMiddleware):
    """Fail-closed Ingress origin + same-origin/HMAC CSRF + security headers for every route."""

    def __init__(self, app: Any, *, settings: Settings, csrf_secret: bytes) -> None:
        super().__init__(app)
        self._settings = settings
        self._csrf_secret = csrf_secret

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.url.path != "/health":
            try:
                ensure_ingress_origin(request, self._settings)
                if request.method not in {"GET", "HEAD", "OPTIONS"}:
                    ensure_same_origin_post(request, csrf_secret=self._csrf_secret)
            except HTTPException as exc:
                return _apply_security_headers(
                    JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
                )
        try:
            resp = await call_next(request)
            ctype = (resp.headers.get("content-type") or "").lower()
            if resp.status_code == 200 and "text/html" in ctype:
                body_iter = getattr(resp, "body_iterator", None)
                if body_iter is not None:
                    chunks = [bytes(c) async for c in body_iter]
                    raw_html = b"".join(chunks).decode("utf-8", errors="replace")
                else:
                    raw_html = bytes(getattr(resp, "body", b"")).decode("utf-8", errors="replace")
                tok = make_csrf_token(self._csrf_secret, _base_path(request))
                rewritten = _inject_csrf_into_html(raw_html, tok).encode("utf-8")
                headers = {k: v for k, v in resp.headers.items() if k.lower() != "content-length"}
                resp = Response(
                    content=rewritten,
                    status_code=resp.status_code,
                    headers=headers,
                    media_type=resp.media_type,
                )
            return _apply_security_headers(resp)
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
            alias="Trade Republic Depot",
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
            alias="comdirect Depot",
            account_type=AccountType.BROKERAGE,
            currency="EUR",
        )
        acct_id = await ingestor_repo.upsert_account(acct)
        updated = await ingestor_repo.insert_brokerage_events(
            acct_id, [ev], replace_on_conflict=True
        )
        return "parsed", updated

    if provider == "flatex" and raw.startswith(b"%PDF-"):
        ext_id = (
            str(meta.get("account_external_id") or "").strip() or FLATEX_DEFAULT_DEPOT_ACCOUNT_ID
        )
        evs = await asyncio.to_thread(parse_flatex_pdf, raw, account_external_id=ext_id)
        evs = [e.model_copy(update={"source_doc_key": doc_key}) for e in evs]
        acct = CanonicalAccount(
            provider="flatex",
            institution_name="flatex",
            institution_country="DE",
            external_id=ext_id,
            alias="flatex Depot",
            account_type=AccountType.BROKERAGE,
            currency="EUR",
        )
        acct_id = await ingestor_repo.upsert_account(acct)
        updated = await ingestor_repo.insert_brokerage_events(
            acct_id, evs, replace_on_conflict=True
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
    secret_vault: SecretVault | None = None,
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
    jinja_env.filters["money"] = _fmt_money
    jinja_env.filters["signed_money"] = _fmt_signed_money
    jinja_env.filters["qty"] = _fmt_qty
    jinja_env.filters["short_dt"] = _fmt_short_dt
    jinja_env.globals["monogram"] = _provider_monogram
    templates = Jinja2Templates(env=jinja_env)

    app = FastAPI(
        title="ha-finance Ingress Admin UI", version="0.4.0", docs_url=None, redoc_url=None
    )
    app.state.templates = templates
    csrf_secret = secrets.token_bytes(32)
    app.add_middleware(_IngressSecurityMiddleware, settings=settings, csrf_secret=csrf_secret)
    install_reauth_error_handlers(app)

    @app.get("/static/{asset_name}")
    async def serve_static_asset(asset_name: str) -> Response:
        media_type = _STATIC_ASSETS.get(asset_name)
        if media_type is None:
            raise HTTPException(status_code=404, detail="Static asset not found")
        asset_path = (STATIC_DIR / asset_name).resolve()
        if not asset_path.is_relative_to(STATIC_DIR.resolve()) or not asset_path.is_file():
            raise HTTPException(status_code=404, detail="Static asset not found")
        return Response(content=asset_path.read_bytes(), media_type=media_type)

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
        if len(totals) > 0:
            try:
                fx_today = date.today()
                cash_eur = Decimal("0")
                brok_eur = Decimal("0")
                cost_eur = Decimal("0")
                has_cost = False
                fx_notes: list[str] = []
                all_converted = True
                for t in totals:
                    ccy = str(t["currency"]).upper()
                    c_val = Decimal(str(t["cash_total"]))
                    b_val = Decimal(str(t["brokerage_total"]))
                    cb_val = Decimal(str(t.get("brokerage_cost_basis") or "0"))
                    if cb_val > 0:
                        has_cost = True
                    if ccy == "EUR":
                        cash_eur += c_val
                        brok_eur += b_val
                        cost_eur += cb_val
                    elif ccy in SUPPORTED_FX_CURRENCIES and active_fx_store.get_cache_info(ccy):
                        rate, fx_d = active_fx_store.lookup_rate(ccy, fx_today)
                        cash_eur += c_val / rate
                        brok_eur += b_val / rate
                        cost_eur += cb_val / rate
                        fx_notes.append(f"1 EUR = {rate} {ccy} ({fx_d})")
                    else:
                        all_converted = False
                if all_converted:
                    combined = cash_eur + brok_eur
                    abs_tot = abs(cash_eur) + abs(brok_eur)
                    cash_pct = (
                        float((max(cash_eur, Decimal("0")) / abs_tot) * Decimal("100"))
                        if abs_tot > 0
                        else 0.0
                    )
                    brok_pct = max(0.0, 100.0 - cash_pct) if abs_tot > 0 else 0.0
                    # Only include accounts that reported cost basis > 0 in unrealized P&L
                    priced_mv_eur = Decimal("0")
                    priced_cb_eur = Decimal("0")
                    for acct in dash.get("accounts") or []:
                        if not acct.get("is_tracked"):
                            continue
                        pv = acct.get("portfolio_value")
                        pcb = acct.get("portfolio_cost_basis")
                        if pv is not None and pcb is not None and Decimal(str(pcb)) > 0:
                            pccy = str(acct.get("portfolio_currency") or acct["currency"]).upper()
                            prate = Decimal("1")
                            if pccy != "EUR" and pccy in SUPPORTED_FX_CURRENCIES:
                                prate, _ = active_fx_store.lookup_rate(pccy, fx_today)
                            priced_mv_eur += Decimal(str(pv)) / prate
                            priced_cb_eur += Decimal(str(pcb)) / prate
                    unreal_eur = (priced_mv_eur - priced_cb_eur) if priced_cb_eur > 0 else None
                    unreal_pct = (
                        float((unreal_eur / priced_cb_eur) * Decimal("100"))
                        if unreal_eur is not None and priced_cb_eur > 0
                        else None
                    )
                    eur_summary = {
                        "cash_eur": cash_eur.quantize(Decimal("0.01")),
                        "brokerage_eur": brok_eur.quantize(Decimal("0.01")),
                        "combined_eur": combined.quantize(Decimal("0.01")),
                        "cost_basis_eur": (
                            priced_cb_eur.quantize(Decimal("0.01")) if has_cost else None
                        ),
                        "unrealized_eur": (
                            unreal_eur.quantize(Decimal("0.01")) if unreal_eur is not None else None
                        ),
                        "unrealized_pct": unreal_pct,
                        "cash_pct": round(cash_pct, 1),
                        "brokerage_pct": round(brok_pct, 1),
                        "fx_note": ", ".join(fx_notes) if fx_notes else "Native EUR",
                    }
            except FxRateError:
                eur_summary = None

        # Group accounts for clean wealth-app display
        cash_accounts: list[dict[str, Any]] = []
        card_accounts: list[dict[str, Any]] = []
        brokerage_accounts: list[dict[str, Any]] = []
        untracked_accounts: list[dict[str, Any]] = []
        for a in dash.get("accounts") or []:
            if not a.get("is_tracked"):
                untracked_accounts.append(a)
                continue
            atype = str(a.get("account_type") or "").lower()
            if atype == "credit_card":
                card_accounts.append(a)
            elif atype == "brokerage" or (
                a.get("portfolio_value") is not None and int(a.get("position_count") or 0) > 0
            ):
                brokerage_accounts.append(a)
            else:
                cash_accounts.append(a)

        def _acct_val_eur(acct: dict[str, Any], *, use_portfolio: bool = False) -> Decimal:
            raw = (
                acct.get("portfolio_value")
                if use_portfolio and acct.get("portfolio_value") is not None
                else acct.get("latest_balance")
            )
            if raw is None:
                return Decimal("-999999999")
            val = Decimal(str(raw))
            ccy = str(
                (acct.get("portfolio_currency") if use_portfolio else acct.get("balance_currency"))
                or acct.get("currency")
                or "EUR"
            ).upper()
            if (
                ccy != "EUR"
                and ccy in SUPPORTED_FX_CURRENCIES
                and active_fx_store.get_cache_info(ccy)
            ):
                with contextlib.suppress(FxRateError):
                    rate, _ = active_fx_store.lookup_rate(ccy, date.today())
                    if rate > 0:
                        val = val / rate
            return val

        cash_accounts.sort(key=lambda a: _acct_val_eur(a), reverse=True)
        card_accounts.sort(key=lambda a: abs(_acct_val_eur(a)), reverse=True)
        brokerage_accounts.sort(key=lambda a: _acct_val_eur(a, use_portfolio=True), reverse=True)

        needs_attention_count = sum(
            1 for st in auth_statuses if st.state not in {AuthState.OK, AuthState.NOT_CONFIGURED}
        )
        has_recent_error = any(
            r.get("status") not in {"ok", "running"} for r in (dash.get("sync_runs") or [])[:5]
        )

        return templates.TemplateResponse(
            request,
            "dashboard.html",
            {
                "base": _base_path(request),
                "page": "dashboard",
                "dash": dash,
                "eur_summary": eur_summary,
                "cash_accounts": cash_accounts,
                "card_accounts": card_accounts,
                "brokerage_accounts": brokerage_accounts,
                "untracked_accounts": untracked_accounts,
                "auth_statuses": auth_statuses,
                "needs_attention_count": needs_attention_count,
                "has_recent_error": has_recent_error,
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
        dest = next_path if next_path in {"/", "/inspector", "/fifo"} else "/"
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
        auth_statuses = await orchestrator.collect_auth_statuses()
        configured_providers = {
            st.provider for st in auth_statuses if st.state != AuthState.NOT_CONFIGURED
        }
        needs_attention_count = sum(
            1 for st in auth_statuses if st.state not in {AuthState.OK, AuthState.NOT_CONFIGURED}
        )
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
        acct_sources = await ingestor_repo.list_accounts_with_sources()
        return templates.TemplateResponse(
            request,
            "reauth.html",
            {
                "base": base,
                "page": "reauth",
                "plugin_cards": plugin_cards,
                "auth_statuses": auth_statuses,
                "needs_attention_count": needs_attention_count,
                "sync_providers": [
                    p
                    for p in orchestrator.available_providers()
                    if p not in {"trade_republic", "comdirect"} and p in configured_providers
                ],
                "accounts_by_provider": await ingestor_repo.list_accounts_by_provider(),
                "linked_accounts": acct_sources["accounts"],
                "merge_suggestions": acct_sources["suggestions"],
                "auto_refresh": (
                    orchestrator.is_sync_running or tr_pending or cd_pending or fints_pending
                ),
                "msg": clean_banner(msg),
                "err": clean_banner(err),
            },
        )

    @app.post("/reauth/accounts/merge")
    async def merge_accounts_route(
        request: Request,
        source_account_id: Annotated[UUID, Form()],
        target_account_id: Annotated[UUID, Form()],
    ) -> RedirectResponse:
        try:
            res = await ingestor_repo.merge_accounts(source_account_id, target_account_id)
        except (ValueError, LookupError) as exc:
            return ingress_redirect(request, "/reauth", err=str(exc))
        return ingress_redirect(
            request,
            "/reauth",
            msg=(
                f"Linked & merged '{res['source_alias']}' into '{res['target_alias']}': "
                f"+{res['moved_transactions']} unique tx(s) moved, "
                f"{res['deduplicated_transactions']} overlapping duplicate(s) skipped. "
                "Future syncs from both sources will route into the same account."
            ),
        )

    @app.get("/inspector", response_class=HTMLResponse)
    async def inspector_page(
        request: Request, msg: str | None = None, err: str | None = None
    ) -> HTMLResponse:
        brokerage = await ingestor_repo.get_brokerage_inspector_data(limit=5000)
        positions = brokerage.get("positions") or []
        fx_today = date.today()
        total_mv_eur = Decimal("0")
        priced_mv_eur = Decimal("0")
        total_cb_eur = Decimal("0")
        has_all_eur = True
        alloc_items: list[dict[str, Any]] = []
        for p in positions:
            ccy = str(p.get("currency") or "EUR").upper()
            mv = (
                Decimal(str(p["market_value"]))
                if p.get("market_value") is not None
                else (Decimal(str(p["cost_basis"])) if p.get("cost_basis") is not None else None)
            )
            cb = Decimal(str(p["cost_basis"])) if p.get("cost_basis") is not None else None
            rate = Decimal("1")
            if ccy != "EUR":
                if ccy in SUPPORTED_FX_CURRENCIES and active_fx_store.get_cache_info(ccy):
                    try:
                        rate, _ = active_fx_store.lookup_rate(ccy, fx_today)
                    except FxRateError:
                        has_all_eur = False
                else:
                    has_all_eur = False
            if mv is not None and has_all_eur:
                mv_eur = mv / rate
                p["_sort_mv_eur"] = mv_eur
                total_mv_eur += mv_eur
                if cb is not None and cb > 0:
                    total_cb_eur += cb / rate
                    priced_mv_eur += mv_eur
                alloc_items.append(
                    {
                        "label": str(p.get("name") or p.get("security_key") or "Security"),
                        "sub": str(p.get("account_alias") or ""),
                        "value_eur": mv_eur,
                    }
                )
            else:
                p["_sort_mv_eur"] = mv if mv is not None else Decimal("-1")

        positions.sort(
            key=lambda p: (Decimal(str(p.get("_sort_mv_eur") or "-1")), str(p.get("name") or "")),
            reverse=True,
        )

        allocation_bar: list[dict[str, Any]] = []
        if has_all_eur and total_mv_eur > 0 and alloc_items:
            alloc_items.sort(key=lambda x: x["value_eur"], reverse=True)
            top = alloc_items[:6]
            if len(alloc_items) > 6:
                other_val = sum((x["value_eur"] for x in alloc_items[6:]), Decimal("0"))
                top.append({"label": "Other holdings", "sub": "", "value_eur": other_val})
            for idx, item in enumerate(top):
                pct = float((item["value_eur"] / total_mv_eur) * Decimal("100"))
                allocation_bar.append(
                    {
                        "label": item["label"],
                        "value_eur": item["value_eur"].quantize(Decimal("0.01")),
                        "pct": round(pct, 1),
                        "color_idx": (idx % 7) + 1,
                    }
                )

        portfolio_kpis: dict[str, Any] | None = None
        if has_all_eur and positions:
            unreal = priced_mv_eur - total_cb_eur
            unreal_pct = (
                float((unreal / total_cb_eur) * Decimal("100")) if total_cb_eur > 0 else None
            )
            portfolio_kpis = {
                "market_value_eur": total_mv_eur.quantize(Decimal("0.01")),
                "cost_basis_eur": total_cb_eur.quantize(Decimal("0.01")),
                "unrealized_eur": unreal.quantize(Decimal("0.01")),
                "unrealized_pct": unreal_pct,
                "positions_count": len(positions),
            }

        return templates.TemplateResponse(
            request,
            "inspector.html",
            {
                "base": _base_path(request),
                "page": "inspector",
                "portfolio_kpis": portfolio_kpis,
                "allocation_bar": allocation_bar,
                "recent_transactions": await ingestor_repo.get_recent_transactions(limit=25),
                "msg": clean_banner(msg),
                "err": clean_banner(err),
                **brokerage,
            },
        )

    @app.get("/transactions", response_class=HTMLResponse)
    async def transactions_page(
        request: Request,
        q: str | None = None,
        account_id: str | None = None,
        trip_id: str | None = None,
        category_id: str | None = None,
        category_direct: str | None = None,
        flow_type: str | None = None,
        direction: str | None = None,
        classified: str | None = None,
        channel: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        sort: str | None = None,
        sort_dir: str | None = None,
        page_num: int = 1,
        msg: str | None = None,
        err: str | None = None,
    ) -> HTMLResponse:
        clean_q = (q or "").strip() or None
        parsed_acct: UUID | None = None
        sel_acct = (account_id or "").strip()
        if sel_acct:
            try:
                parsed_acct = UUID(sel_acct)
            except ValueError:
                sel_acct = ""
        parsed_trip: UUID | None = None
        sel_trip = (trip_id or "").strip()
        if sel_trip:
            try:
                parsed_trip = UUID(sel_trip)
            except ValueError:
                sel_trip = ""
        parsed_cat: UUID | None = None
        sel_cat = (category_id or "").strip()
        sel_uncat = False
        if sel_cat == "uncategorized":
            sel_uncat = True
        elif sel_cat:
            try:
                parsed_cat = UUID(sel_cat)
            except ValueError:
                sel_cat = ""
        sel_cat_direct = bool(
            parsed_cat is not None
            and (category_direct or "").strip().lower() in {"1", "true", "yes"}
        )
        valid_flows = {"real", "spending", *{ft.value for ft in FlowType}}
        clean_flow = flow_type if flow_type in valid_flows else None
        clean_dir = direction if direction in {"in", "out"} else None
        clean_cls = classified if classified in {"yes", "no"} else None
        clean_channel = channel if channel in VALID_TX_CHANNELS else None
        parsed_from: date | None = None
        parsed_to: date | None = None
        if date_from:
            try:
                parsed_from = date.fromisoformat(date_from.strip())
            except ValueError:
                parsed_from = None
        if date_to:
            try:
                parsed_to = date.fromisoformat(date_to.strip())
            except ValueError:
                parsed_to = None

        valid_sorts = {
            "date",
            "counterparty",
            "account",
            "channel",
            "category",
            "receipts",
            "amount",
            "abs_amount",
        }
        clean_sort = sort if sort in valid_sorts else "date"
        clean_sort_dir = sort_dir if sort_dir in {"asc", "desc"} else "desc"

        per_page = 50
        cur_page = max(1, page_num)
        res = await ingestor_repo.search_transactions(
            query=clean_q,
            account_id=parsed_acct,
            trip_id=parsed_trip,
            category_id=parsed_cat,
            category_direct=sel_cat_direct,
            uncategorized=sel_uncat,
            flow_type=clean_flow,
            direction=clean_dir,
            classified=clean_cls,
            channel=clean_channel,
            date_from=parsed_from,
            date_to=parsed_to,
            sort_by=clean_sort,
            sort_dir=clean_sort_dir,
            limit=per_page,
            offset=(cur_page - 1) * per_page,
        )
        total_pages = max(1, (res["total_count"] + per_page - 1) // per_page)
        if cur_page > total_pages:
            cur_page = total_pages
        return templates.TemplateResponse(
            request,
            "transactions.html",
            {
                "base": _base_path(request),
                "page": "transactions",
                "txs": res["items"],
                "total_count": res["total_count"],
                "total_unclassified": res["total_unclassified"],
                "total_transfers": res["total_transfers"],
                "total_investments": res["total_investments"],
                "currency_summary": res["currency_summary"],
                "accounts": res["accounts"],
                "trips": res["trips"],
                "categories": res["categories"],
                "q": clean_q or "",
                "sel_acct": sel_acct,
                "sel_trip": sel_trip,
                "sel_cat": sel_cat,
                "sel_cat_direct": sel_cat_direct,
                "sel_flow": clean_flow or "",
                "sel_dir": clean_dir or "",
                "sel_cls": clean_cls or "",
                "sel_channel": clean_channel or "",
                "date_from": parsed_from.isoformat() if parsed_from else "",
                "date_to": parsed_to.isoformat() if parsed_to else "",
                "sort_by": clean_sort,
                "sort_dir": clean_sort_dir,
                "page_num": cur_page,
                "total_pages": total_pages,
                "per_page": per_page,
                "msg": clean_banner(msg),
                "err": clean_banner(err),
            },
        )

    @app.get("/spending", response_class=HTMLResponse)
    async def spending_page(
        request: Request,
        year: str | None = None,
        msg: str | None = None,
        err: str | None = None,
    ) -> HTMLResponse:
        sel_year: int | None = None
        if year and year.strip().isdigit():
            y_val = int(year.strip())
            if 1990 <= y_val <= 2100:
                sel_year = y_val
        for ccy in await ingestor_repo.list_non_eur_tx_currencies():
            with contextlib.suppress(FxRateError):
                await active_fx_store.ensure_loaded(ccy, max_needed_date=date.today())
        inputs = await ingestor_repo.get_spending_analytics_inputs()
        analytics = compute_spending_analytics(
            categories=inputs["categories"],
            allocations=inputs["allocations"],
            unclassified=inputs["unclassified"],
            fx_lookup=active_fx_store.lookup_rate,
            filter_year=sel_year,
            top_unclassified_limit=100,
        )
        return templates.TemplateResponse(
            request,
            "spending.html",
            {
                "base": _base_path(request),
                "page": "spending",
                "analytics": analytics,
                "msg": clean_banner(msg),
                "err": clean_banner(err),
            },
        )

    @app.get("/vacations", response_class=HTMLResponse)
    async def vacations_page(
        request: Request,
        year_mode: str = "trip_year",
        cluster_by: str = "trip_type",
        year: str | None = None,
        msg: str | None = None,
        err: str | None = None,
    ) -> HTMLResponse:
        clean_mode: YearMode = "payment_year" if year_mode == "payment_year" else "trip_year"
        clean_cluster: ClusterBy = (
            cluster_by  # type: ignore[assignment]
            if cluster_by in {"trip_type", "region", "country", "duration", "tag"}
            else "trip_type"
        )
        sel_year: int | None = None
        if year and year.strip().isdigit():
            sel_year = int(year.strip())

        trips_rows, alloc_rows, has_vac_cats = await ingestor_repo.get_trips_and_spending_for_ui()
        # Ensure ECB FX rates are cached for any supported non-EUR trip currencies
        needed_fx: dict[str, date] = {}
        for al in alloc_rows:
            ccy = str(al.get("currency") or "EUR").strip().upper()
            if ccy != "EUR" and ccy in SUPPORTED_FX_CURRENCIES:
                bd = al["booked_at"]
                dt = bd.date() if isinstance(bd, datetime) else date.fromisoformat(str(bd)[:10])
                if ccy not in needed_fx or dt > needed_fx[ccy]:
                    needed_fx[ccy] = dt
        for ccy, max_dt in sorted(needed_fx.items()):
            with contextlib.suppress(FxRateError):
                await active_fx_store.ensure_loaded(ccy, max_needed_date=max_dt)

        report = compute_trip_analytics(
            trips_rows,
            alloc_rows,
            fx_lookup=active_fx_store.lookup_rate,
            year_mode=clean_mode,
            cluster_by=clean_cluster,
            filter_year=sel_year,
        )
        return templates.TemplateResponse(
            request,
            "vacations.html",
            {
                "base": _base_path(request),
                "page": "vacations",
                "report": report,
                "year_mode": clean_mode,
                "cluster_by": clean_cluster,
                "sel_year": str(sel_year) if sel_year is not None else "",
                "has_vacation_categories": has_vac_cats,
                "msg": clean_banner(msg),
                "err": clean_banner(err),
            },
        )

    @app.post("/vacations/trips")
    async def upsert_vacation_trip(
        request: Request,
        name: str = Form(...),
        slug: str = Form(default=""),
        start_date: str = Form(...),
        end_date: str = Form(...),
        destination: str = Form(default=""),
        country: str = Form(default=""),
        region: str = Form(default=""),
        trip_type: str = Form(default=""),
        travelers_count: int = Form(default=1),
        tags: str = Form(default=""),
        notes: str = Form(default=""),
    ) -> RedirectResponse:
        clean_slug = slug.strip().lower()
        if not clean_slug:
            clean_slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")[:80]
            if not clean_slug:
                clean_slug = f"trip-{start_date.strip()}"
        parsed_tags = [t.strip() for t in re.split(r"[,;\s]+", tags) if t.strip()]
        try:
            req = TripUpsertRequest(
                slug=clean_slug,
                name=name.strip(),
                start_date=date.fromisoformat(start_date.strip()),
                end_date=date.fromisoformat(end_date.strip()),
                destination=destination,
                country=country,
                region=region,
                trip_type=trip_type,
                travelers_count=travelers_count,
                tags=parsed_tags,
                notes=notes,
            )
            saved = await ingestor_repo.upsert_trip_ui(req)
        except Exception as exc:
            return ingress_redirect(request, "/vacations", err=f"Could not save trip: {exc}")
        return ingress_redirect(request, "/vacations", msg=f"Saved vacation '{saved['name']}'.")

    @app.post("/vacations/trips/{trip_id}/archive")
    async def archive_vacation_trip(request: Request, trip_id: UUID) -> RedirectResponse:
        ok = await ingestor_repo.archive_trip_ui(trip_id)
        if not ok:
            return ingress_redirect(request, "/vacations", err="Trip not found.")
        return ingress_redirect(request, "/vacations", msg="Trip archived.")

    @app.post("/vacations/seed-categories")
    async def seed_vacation_categories_route(request: Request) -> RedirectResponse:
        created = await ingestor_repo.seed_vacation_categories()
        return ingress_redirect(
            request,
            "/vacations",
            msg=(
                f"Created {created} Vacation subcategories under 'Vacation & Travel'."
                if created
                else "Vacation & Travel categories are already set up."
            ),
        )

    @app.get("/info", response_class=HTMLResponse)
    async def info_page(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            "info.html",
            {
                "base": _base_path(request),
                "page": "info",
                "sync_interval_hours": settings.sync_interval_hours,
                "auto_refresh": False,
                "msg": None,
                "err": None,
            },
        )

    @app.get("/rules", response_class=HTMLResponse)
    async def rules_page(
        request: Request,
        preview: str | None = None,
        overwrite_agent: str | None = None,
        msg: str | None = None,
        err: str | None = None,
    ) -> HTMLResponse:
        rules = await ingestor_repo.list_rules_ui()
        categories = await ingestor_repo.list_categories_ui()
        unclassified_count = await ingestor_repo.get_unclassified_count()
        new_receipt_review_count = await ingestor_repo.get_new_receipt_review_count()
        sel_overwrite_agent = (overwrite_agent or "").strip().lower() in {"1", "true", "yes", "on"}

        def _lookup_all_evidence(keys: list[str]) -> list[dict[str, Any]]:
            g_keys = [k for k in keys if k.startswith("gmail:")]
            a_keys = [k for k in keys if k.startswith("amazon_csv:")]
            items_out: list[dict[str, Any]] = []
            if g_keys:
                items_out.extend(kv_store.get_many(g_keys, source_type="gmail_receipt"))
            if a_keys:
                items_out.extend(kv_store.get_many(a_keys, source_type="amazon_order_csv"))
            return items_out

        unlinked_amazon_count = len(
            await ingestor_repo.get_unlinked_amazon_order_txs(limit=2000)
        ) + len(await ingestor_repo.get_unlinked_amazon_card_txs(limit=2000))
        accounts = (await ingestor_repo.get_dashboard_summary()).get("accounts") or []
        untracked_own_accounts = await ingestor_repo.list_untracked_own_accounts_ui()
        suggested_own_ibans = await ingestor_repo.suggest_untracked_own_ibans_ui()
        dry_run_report: dict[str, Any] | None = None
        if preview in {"1", "true", "yes"}:
            for ccy in await ingestor_repo.list_non_eur_tx_currencies():
                with contextlib.suppress(FxRateError):
                    await active_fx_store.ensure_loaded(ccy, max_needed_date=date.today())
            dry_run_report = await ingestor_repo.run_static_matcher_ui(
                StaticMatchRunRequest(
                    dry_run=True,
                    overwrite_agent=sel_overwrite_agent,
                    sample_limit=20,
                ),
                fx_lookup=active_fx_store.lookup_rate,
                evidence_lookup=_lookup_all_evidence,
            )
        gmail_backfill = orchestrator.get_gmail_backfill_status()
        return templates.TemplateResponse(
            request,
            "rules.html",
            {
                "base": _base_path(request),
                "page": "rules",
                "rules": rules,
                "categories": categories,
                "accounts": accounts,
                "untracked_own_accounts": untracked_own_accounts,
                "suggested_own_ibans": suggested_own_ibans,
                "unclassified_count": unclassified_count,
                "unlinked_amazon_count": unlinked_amazon_count,
                "new_receipt_review_count": new_receipt_review_count,
                "sel_overwrite_agent": sel_overwrite_agent,
                "bg_job": orchestrator.get_background_job_status(),
                "gmail_backfill": gmail_backfill,
                "auto_refresh": orchestrator.is_sync_running
                or bool(gmail_backfill.get("running_now")),
                "dry_run_report": dry_run_report,
                "flow_types": [ft.value for ft in FlowType],
                "msg": clean_banner(msg),
                "err": clean_banner(err),
            },
        )

    @app.post("/rules/seed-starter")
    async def seed_starter_rules_route(request: Request) -> RedirectResponse:
        res = await ingestor_repo.seed_starter_categories_and_rules()
        return ingress_redirect(
            request,
            "/rules",
            msg=(
                f"Starter catalog ready: +{res['categories_created']} categories, "
                f"+{res['rules_created']} built-in rules."
            ),
        )

    @app.post("/rules/backfill-amazon-receipts")
    async def backfill_amazon_receipts_route(request: Request) -> RedirectResponse:
        started = orchestrator.trigger_amazon_receipt_backfill(
            max_orders=640, include_date_amount=True
        )
        if not started:
            return ingress_redirect(
                request,
                "/rules",
                err="Another sync or backfill job is already running. Please wait a moment.",
            )
        return ingress_redirect(
            request,
            "/rules",
            msg=(
                "Started paced Gmail Amazon receipt backfill (Order IDs + card date/amount) "
                "in the background. Refresh Preview Matches shortly."
            ),
        )

    @app.post("/rules/gmail-backfill/toggle")
    async def toggle_gmail_backfill_route(
        request: Request, enable: str = Form(default="1")
    ) -> RedirectResponse:
        want = enable.strip().lower() in {"1", "true", "yes", "on"}
        if want and not orchestrator.get_gmail_backfill_status()["has_gmail"]:
            return ingress_redirect(
                request,
                "/rules",
                err="Connect a Gmail account on Connections first before enabling backfill.",
            )
        orchestrator.set_gmail_backfill_enabled(want)
        msg_txt = (
            "Continuous Gmail receipt backfill enabled — sweeping recurring merchants first, "
            "then walking backwards through time."
            if want
            else "Continuous Gmail receipt backfill paused (progress & cursor saved)."
        )
        return ingress_redirect(request, "/rules", msg=msg_txt)

    @app.post("/rules/gmail-backfill/step")
    async def step_gmail_backfill_route(request: Request) -> RedirectResponse:
        if not orchestrator.get_gmail_backfill_status()["has_gmail"]:
            return ingress_redirect(
                request,
                "/rules",
                err="Connect a Gmail account on Connections first.",
            )
        started = orchestrator.start_background_job(orchestrator.run_gmail_backfill_step)
        if not started:
            return ingress_redirect(
                request,
                "/rules",
                err="Another sync or backfill job is already running. Please wait a moment.",
            )
        return ingress_redirect(
            request,
            "/rules",
            msg=(
                "Started 1 paced Gmail backfill batch (local KV rematch + recurring merchant bulk "
                "sweep / backwards scan). Page will auto-refresh."
            ),
        )

    @app.post("/rules/gmail-backfill/reset")
    async def reset_gmail_backfill_route(request: Request) -> RedirectResponse:
        orchestrator.reset_gmail_backfill()
        return ingress_redirect(
            request,
            "/rules",
            msg="Reset Gmail backfill scan cursor (cached Gmail emails preserved).",
        )

    @app.post("/rules/import-amazon-csv")
    async def import_amazon_csv_route(
        request: Request,
        amazon_file: Annotated[UploadFile, File()],
        account_alias: str = Form(default="amazon_gdpr"),
    ) -> RedirectResponse:
        max_bytes = 250 * 1024 * 1024
        raw = await amazon_file.read(max_bytes + 1)
        if not raw:
            return ingress_redirect(request, "/rules", err="Uploaded Amazon CSV/ZIP file is empty.")
        if len(raw) > max_bytes:
            return ingress_redirect(
                request,
                "/rules",
                err=(
                    "Amazon CSV/ZIP file exceeds 250 MiB limit. Tip: unzip it and upload "
                    "just Retail.OrderHistory.*.csv (and Digital Items.csv)."
                ),
            )
        try:
            res = await orchestrator.import_amazon_gdpr_orders(
                raw,
                filename=amazon_file.filename or "Retail.OrderHistory.1.csv",
                account_alias=account_alias,
            )
        except Exception as exc:
            return ingress_redirect(request, "/rules", err=f"Amazon GDPR import failed: {exc}")
        return ingress_redirect(
            request,
            "/rules",
            msg=(
                f"Imported {res['orders_parsed']:,} Amazon orders ({res['items_parsed']:,} items): "
                f"matched {res['transactions_matched']:,} txs "
                f"(Order-ID={res['matched_by_order_id']}, "
                f"Amount+Date={res['matched_by_amount_date']})."
            ),
        )

    @app.post("/rules/run")
    async def run_static_matcher_route(
        request: Request,
        mode: str = Form(default="preview"),
        days_window: int = Form(default=5),
        stage_transfers: str | None = Form(default=None),
        stage_paypal: str | None = Form(default=None),
        stage_fx_wires: str | None = Form(default=None),
        stage_refunds: str | None = Form(default=None),
        stage_amazon_evidence: str | None = Form(default=None),
        stage_rules: str | None = Form(default=None),
        overwrite_agent: str | None = Form(default=None),
    ) -> RedirectResponse:
        stages: list[StaticStage] = []
        if stage_transfers:
            stages.append("transfers")
        if stage_paypal:
            stages.append("paypal_passthrough")
        if stage_fx_wires:
            stages.append("fx_wires")
        if stage_refunds:
            stages.append("refunds")
        if stage_amazon_evidence:
            stages.append("amazon_evidence")
        if stage_rules:
            stages.append("rules")
        if not stages:
            stages = [
                "transfers",
                "paypal_passthrough",
                "fx_wires",
                "refunds",
                "amazon_evidence",
                "rules",
            ]
        ow_flag = bool(overwrite_agent)
        if mode == "preview":
            suffix = "&overwrite_agent=1" if ow_flag else ""
            return ingress_redirect(request, f"/rules?preview=1{suffix}#dry-run-preview")
        amz_links_created = 0
        if "amazon_evidence" in stages and orchestrator is not None:
            amz_res = await orchestrator.rematch_stored_amazon_orders()
            amz_links_created = int(amz_res.get("links_created") or 0)
        for ccy in await ingestor_repo.list_non_eur_tx_currencies():
            with contextlib.suppress(FxRateError):
                await active_fx_store.ensure_loaded(ccy, max_needed_date=date.today())
        res = await ingestor_repo.run_static_matcher_ui(
            StaticMatchRunRequest(
                stages=stages,
                days_window=max(1, min(days_window, 14)),
                dry_run=False,
                overwrite_agent=ow_flag,
            ),
            fx_lookup=active_fx_store.lookup_rate,
            evidence_lookup=lambda keys: (
                kv_store.get_many(
                    [k for k in keys if k.startswith("gmail:")], source_type="gmail_receipt"
                )
                + kv_store.get_many(
                    [k for k in keys if k.startswith("amazon_csv:")],
                    source_type="amazon_order_csv",
                )
            ),
        )
        matched = int(res["matched_transactions"])
        amz_prefix = (
            f"Linked {amz_links_created} stored Amazon order(s); " if amz_links_created else ""
        )
        if matched == 0:
            if amz_links_created:
                return ingress_redirect(
                    request,
                    "/rules",
                    msg=(
                        f"Linked {amz_links_created} stored Amazon order(s) to unlinked "
                        "transactions (0 new transactions classified)."
                    ),
                )
            return ingress_redirect(
                request, "/rules", msg="Static matcher ran: 0 new transactions matched."
            )
        sc = res["stage_counts"]
        detail = ", ".join(f"{k}={v}" for k, v in sc.items() if v)
        ow_cnt = int(res.get("overwritten_agent_count") or 0)
        ow_msg = f", replaced {ow_cnt} LLM match(es)" if ow_cnt else ""
        return ingress_redirect(
            request,
            "/rules",
            msg=(
                f"{amz_prefix}Classified {matched} transaction(s) deterministically "
                f"({detail}{ow_msg}). Rollback anytime on Agent & Audit."
            ),
        )

    @app.post("/rules/upsert")
    async def upsert_rule_route(
        request: Request,
        name: str = Form(...),
        slug: str = Form(default=""),
        priority: int = Form(default=100),
        direction: str = Form(default="any"),
        flow_type: str = Form(default="expense"),
        category_id: str = Form(default=""),
        provider: str = Form(default=""),
        account_type: str = Form(default=""),
        counterparty_regex: str = Form(default=""),
        description_regex: str = Form(default=""),
        full_text_regex: str = Form(default=""),
        tags: str = Form(default=""),
        note: str = Form(default=""),
    ) -> RedirectResponse:
        clean_slug = slug.strip().lower()
        if not clean_slug:
            clean_slug = re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_")[:80]
            if not clean_slug:
                clean_slug = "custom_rule"
        parsed_tags = [t.strip() for t in re.split(r"[,;\s]+", tags) if t.strip()]
        clean_dir: RuleDirection = (
            direction  # type: ignore[assignment]
            if direction in {"any", "in", "out"}
            else "any"
        )
        try:
            req = ClassificationRuleUpsertRequest(
                slug=clean_slug,
                name=name.strip(),
                priority=priority,
                direction=clean_dir,
                flow_type=FlowType(flow_type.strip()),
                category_id=UUID(category_id.strip()) if category_id.strip() else None,
                provider=provider.strip() or None,
                account_type=AccountType(account_type.strip()) if account_type.strip() else None,
                counterparty_regex=counterparty_regex.strip() or None,
                description_regex=description_regex.strip() or None,
                full_text_regex=full_text_regex.strip() or None,
                tags=parsed_tags,
                note=note.strip() or None,
            )
            saved = await ingestor_repo.upsert_rule_ui(req)
        except Exception as exc:
            return ingress_redirect(request, "/rules", err=f"Invalid rule: {exc}")
        return ingress_redirect(request, "/rules", msg=f"Saved static rule '{saved['name']}'.")

    @app.post("/rules/{rule_id}/toggle")
    async def toggle_rule_route(request: Request, rule_id: UUID) -> RedirectResponse:
        await ingestor_repo.toggle_rule_ui(rule_id)
        return ingress_redirect(request, "/rules", msg="Rule status updated.")

    @app.post("/rules/{rule_id}/delete")
    async def delete_rule_route(request: Request, rule_id: UUID) -> RedirectResponse:
        await ingestor_repo.delete_rule_ui(rule_id)
        return ingress_redirect(request, "/rules", msg="Rule deleted.")

    @app.post("/rules/untracked-iban/add")
    async def add_untracked_iban_route(
        request: Request,
        alias: str = Form(...),
        iban: str = Form(...),
        institution_name: str = Form(default=""),
    ) -> RedirectResponse:
        try:
            res = await ingestor_repo.upsert_untracked_own_iban_ui(
                alias=alias,
                iban=iban,
                institution_name=institution_name,
            )
        except ValueError as exc:
            return ingress_redirect(request, "/rules", err=str(exc))
        return ingress_redirect(
            request,
            "/rules",
            msg=(
                f"Registered untracked own IBAN '{res['alias']}' ({res['iban_masked']}). "
                "Run Preview / Apply Static Matches to classify its transfers."
            ),
        )

    @app.post("/rules/untracked-iban/{account_id}/delete")
    async def delete_untracked_iban_route(request: Request, account_id: UUID) -> RedirectResponse:
        await ingestor_repo.delete_untracked_own_account_ui(account_id)
        return ingress_redirect(request, "/rules", msg="Untracked own IBAN removed.")

    @app.get("/rules/export.json")
    async def export_portable_config_route() -> Response:
        cfg = await ingestor_repo.export_portable_config()
        raw = json.dumps(cfg, indent=2, ensure_ascii=False).encode("utf-8")
        return Response(
            content=raw,
            media_type="application/json; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="ha_finance_rules_and_trips.json"'
            },
        )

    @app.post("/rules/import")
    async def import_portable_config_route(
        request: Request, config_file: Annotated[UploadFile, File()]
    ) -> RedirectResponse:
        raw = await config_file.read(2 * 1024 * 1024 + 1)
        if not raw or len(raw) > 2 * 1024 * 1024:
            return ingress_redirect(
                request, "/rules", err="Config JSON must be between 1B and 2MiB."
            )
        try:
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Top-level JSON must be an object")
            res = await ingestor_repo.import_portable_config(data)
        except Exception as exc:
            return ingress_redirect(request, "/rules", err=f"Config import failed: {exc}")
        return ingress_redirect(
            request,
            "/rules",
            msg=(
                f"Imported {res['categories']} categories, {res['rules']} rules, "
                f"and {res['trips']} trips."
            ),
        )

    @app.get("/backup", response_class=HTMLResponse)
    async def backup_page(
        request: Request,
        msg: str | None = None,
        err: str | None = None,
    ) -> HTMLResponse:
        all_docs = doc_vault.list_docs() if doc_vault is not None else []
        counts_by_provider: dict[str, int] = {}
        for d in all_docs:
            p = str(d.get("provider") or "unknown")
            counts_by_provider[p] = counts_by_provider.get(p, 0) + 1
        vault_total_docs = len(all_docs)
        vault_gmail_docs = counts_by_provider.get("gmail", 0)
        fx_files_count = (
            sum(
                1
                for p in settings.fx_cache_dir.iterdir()
                if p.is_file() and p.suffix.lower() in {".xml", ".csv", ".json"}
            )
            if settings.fx_cache_dir.is_dir()
            else 0
        )
        cred_ns_count = len(secret_vault.list_namespaces()) if secret_vault is not None else 0
        return templates.TemplateResponse(
            request,
            "backup.html",
            {
                "base": _base_path(request),
                "page": "backup",
                "kv_total_items": kv_store.count(),
                "vault_total_docs": vault_total_docs,
                "vault_non_gmail_docs": max(0, vault_total_docs - vault_gmail_docs),
                "vault_gmail_docs": vault_gmail_docs,
                "vault_counts_by_provider": dict(sorted(counts_by_provider.items())),
                "fx_files_count": fx_files_count,
                "has_secret_vault": secret_vault is not None,
                "credential_namespaces_count": cred_ns_count,
                "auto_refresh": False,
                "msg": clean_banner(msg),
                "err": clean_banner(err),
            },
        )

    @app.post("/backup/export.tar.gz")
    async def export_full_state_route(
        include_kv: str = Form(default=""),
        include_fx_cache: str = Form(default=""),
        include_doc_vault: str = Form(default=""),
        include_gmail_pdfs: str = Form(default=""),
        include_credentials: str = Form(default=""),
    ) -> Response:
        truthy = {"1", "true", "yes", "on"}
        fd, tmp_name = tempfile.mkstemp(prefix="ha_fin_backup_", suffix=".tar.gz")
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            await ingestor_repo.export_full_state(
                tmp_path,
                kv_store=kv_store,
                doc_vault=doc_vault,
                fx_cache_dir=settings.fx_cache_dir,
                secret_vault=secret_vault,
                include_kv=include_kv.strip().lower() in truthy,
                include_fx_cache=include_fx_cache.strip().lower() in truthy,
                include_doc_vault=include_doc_vault.strip().lower() in truthy,
                include_gmail_pdfs=include_gmail_pdfs.strip().lower() in truthy,
                include_credentials=include_credentials.strip().lower() in truthy,
            )
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
        stamp = datetime.now(UTC).strftime("%Y-%m-%d")
        return FileResponse(
            path=tmp_path,
            media_type="application/gzip",
            filename=f"ha_finance_full_backup_{stamp}.tar.gz",
            background=BackgroundTask(tmp_path.unlink, missing_ok=True),
        )

    @app.post("/backup/import")
    async def import_full_state_route(
        request: Request,
        backup_file: Annotated[UploadFile, File()],
        confirm_replace: str = Form(default=""),
        restore_credentials: str = Form(default=""),
    ) -> RedirectResponse:
        if confirm_replace.strip().lower() not in {"1", "true", "yes", "on"}:
            return ingress_redirect(
                request,
                "/backup",
                err="Please check the confirmation box before replacing the current database.",
            )
        if orchestrator.is_sync_running or bool(
            orchestrator.get_gmail_backfill_status().get("running_now")
        ):
            return ingress_redirect(
                request,
                "/backup",
                err="A sync or backfill job is currently running. Wait for it to finish first.",
            )
        want_creds = restore_credentials.strip().lower() in {"1", "true", "yes", "on"}
        max_upload_bytes = 2 * 1024 * 1024 * 1024  # 2 GiB streaming cap
        fd, tmp_name = tempfile.mkstemp(prefix="ha_fin_restore_", suffix=".tar.gz")
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            written = 0
            with tmp_path.open("wb") as out_fh:
                while True:
                    chunk = await backup_file.read(1024 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_upload_bytes:
                        return ingress_redirect(
                            request,
                            "/backup",
                            err=(
                                "Backup file exceeds 2 GiB upload limit. "
                                "Use scripts/backup_restore.py locally."
                            ),
                        )
                    out_fh.write(chunk)
            if written == 0:
                return ingress_redirect(request, "/backup", err="Uploaded backup file is empty.")

            # Pause continuous Gmail backfill while restoring so it cannot race with TRUNCATE
            orchestrator.set_gmail_backfill_enabled(False)
            res = await ingestor_repo.import_full_state(
                tmp_path,
                kv_store=kv_store,
                doc_vault=doc_vault,
                fx_cache_dir=settings.fx_cache_dir,
                secret_vault=secret_vault,
                restore_credentials=want_creds,
            )
        except BackupError as exc:
            return ingress_redirect(request, "/backup", err=f"Full backup import failed: {exc}")
        except Exception as exc:
            return ingress_redirect(
                request,
                "/backup",
                err=f"Full backup import failed ({type(exc).__name__}): {exc}",
            )
        finally:
            tmp_path.unlink(missing_ok=True)

        creds_note = (
            f", {len(res['credentials_restored'])} credential namespace(s)"
            if res["credentials_restored"]
            else ""
        )
        return ingress_redirect(
            request,
            "/backup",
            msg=(
                f"Full backup restored: {res['accounts_restored']} accounts, "
                f"{res['transactions_restored']:,} transactions, "
                f"{res['kv_items_restored']:,} KV receipts, "
                f"{res['docs_restored']:,} vault docs{creds_note}."
            ),
        )

    # Chunked backup restore state (works cleanly through HA Ingress's 16 MiB request cap
    # and avoids 60s gateway timeouts during large vault re-encryption on Raspberry Pi / HA).
    _chunk_upload_sessions: dict[str, dict[str, Any]] = {}
    _restore_job_state: dict[str, Any] = {
        "status": "idle",
        "message": "",
        "redirect": "",
        "started_at": 0.0,
    }
    _restore_task_ref: list[asyncio.Task[None]] = []
    _CHUNK_MAX_BYTES = 10 * 1024 * 1024  # 10 MiB max per chunk (client sends 8 MiB)
    _BACKUP_MAX_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB total cap
    _UPLOAD_ID_RE = re.compile(r"\A[0-9a-f]{32}\Z")

    def _cleanup_stale_chunk_uploads() -> None:
        cutoff = time.monotonic() - 3600.0
        stale = [uid for uid, s in _chunk_upload_sessions.items() if s["updated_at"] < cutoff]
        for uid in stale:
            sess = _chunk_upload_sessions.pop(uid, None)
            if sess is not None:
                Path(sess["path"]).unlink(missing_ok=True)

    @app.post("/backup/import/start")
    async def backup_import_start(
        total_bytes: int = Form(...),
        confirm_replace: str = Form(default=""),
    ) -> JSONResponse:
        if confirm_replace.strip().lower() not in {"1", "true", "yes", "on"}:
            return JSONResponse(
                status_code=400,
                content={
                    "detail": (
                        "Please check the confirmation box before replacing the current database."
                    )
                },
            )
        if _restore_job_state["status"] == "running":
            return JSONResponse(
                status_code=409,
                content={"detail": "A backup restore is already in progress."},
            )
        if orchestrator.is_sync_running or bool(
            orchestrator.get_gmail_backfill_status().get("running_now")
        ):
            return JSONResponse(
                status_code=409,
                content={
                    "detail": (
                        "A sync or backfill job is currently running. Wait for it to finish first."
                    )
                },
            )
        if total_bytes <= 0 or total_bytes > _BACKUP_MAX_BYTES:
            return JSONResponse(
                status_code=400,
                content={"detail": "Backup file size must be between 1 B and 2 GiB."},
            )
        _cleanup_stale_chunk_uploads()
        if len(_chunk_upload_sessions) >= 4:
            # Evict oldest abandoned upload
            oldest_uid = min(
                _chunk_upload_sessions, key=lambda k: _chunk_upload_sessions[k]["updated_at"]
            )
            old = _chunk_upload_sessions.pop(oldest_uid)
            Path(old["path"]).unlink(missing_ok=True)

        fd, tmp_name = tempfile.mkstemp(prefix="ha_fin_chunk_", suffix=".tar.gz")
        os.close(fd)
        upload_id = secrets.token_hex(16)
        _chunk_upload_sessions[upload_id] = {
            "path": Path(tmp_name),
            "total_bytes": total_bytes,
            "received_bytes": 0,
            "next_index": 0,
            "updated_at": time.monotonic(),
        }
        return JSONResponse(
            {"upload_id": upload_id, "chunk_size": 8 * 1024 * 1024},
        )

    @app.post("/backup/import/chunk")
    async def backup_import_chunk(
        chunk: Annotated[UploadFile, File()],
        upload_id: str = Form(...),
        chunk_index: int = Form(...),
    ) -> JSONResponse:
        if not _UPLOAD_ID_RE.fullmatch(upload_id) or upload_id not in _chunk_upload_sessions:
            return JSONResponse(
                status_code=404,
                content={"detail": "Upload session expired or not found. Please retry."},
            )
        sess = _chunk_upload_sessions[upload_id]
        if chunk_index != sess["next_index"]:
            return JSONResponse(
                status_code=409,
                content={"detail": f"Expected chunk {sess['next_index']}, received {chunk_index}."},
            )
        data = await chunk.read(_CHUNK_MAX_BYTES + 1)
        if not data or len(data) > _CHUNK_MAX_BYTES:
            return JSONResponse(
                status_code=400,
                content={"detail": "Chunk size must be between 1 B and 10 MiB."},
            )
        new_total = int(sess["received_bytes"]) + len(data)
        if new_total > _BACKUP_MAX_BYTES:
            _chunk_upload_sessions.pop(upload_id, None)
            Path(sess["path"]).unlink(missing_ok=True)
            return JSONResponse(
                status_code=400,
                content={"detail": "Backup file exceeds 2 GiB upload limit."},
            )
        with Path(sess["path"]).open("ab") as fh:
            fh.write(data)
        sess["received_bytes"] = new_total
        sess["next_index"] = int(sess["next_index"]) + 1
        sess["updated_at"] = time.monotonic()
        return JSONResponse({"ok": True, "received_bytes": new_total})

    @app.post("/backup/import/commit")
    async def backup_import_commit(
        request: Request,
        upload_id: str = Form(...),
        confirm_replace: str = Form(default=""),
        restore_credentials: str = Form(default=""),
    ) -> JSONResponse:
        if confirm_replace.strip().lower() not in {"1", "true", "yes", "on"}:
            return JSONResponse(
                status_code=400,
                content={
                    "detail": (
                        "Please check the confirmation box before replacing the current database."
                    )
                },
            )
        if not _UPLOAD_ID_RE.fullmatch(upload_id) or upload_id not in _chunk_upload_sessions:
            return JSONResponse(
                status_code=404,
                content={"detail": "Upload session expired or not found. Please retry."},
            )
        if _restore_job_state["status"] == "running":
            return JSONResponse(
                status_code=409,
                content={"detail": "A backup restore is already in progress."},
            )
        if orchestrator.is_sync_running or bool(
            orchestrator.get_gmail_backfill_status().get("running_now")
        ):
            return JSONResponse(
                status_code=409,
                content={
                    "detail": (
                        "A sync or backfill job is currently running. Wait for it to finish first."
                    )
                },
            )

        sess = _chunk_upload_sessions.pop(upload_id)
        tmp_path = Path(sess["path"])
        if int(sess["received_bytes"]) <= 0:
            tmp_path.unlink(missing_ok=True)
            return JSONResponse(
                status_code=400, content={"detail": "Uploaded backup file is empty."}
            )

        want_creds = restore_credentials.strip().lower() in {"1", "true", "yes", "on"}
        base_prefix = _base_path(request)
        orchestrator.set_gmail_backfill_enabled(False)
        _restore_job_state.update(
            {
                "status": "running",
                "message": "Restoring database, Evidence KV, and re-encrypting Document Vault...",
                "redirect": "",
                "started_at": time.monotonic(),
            }
        )

        async def _run_restore_bg() -> None:
            try:
                res = await ingestor_repo.import_full_state(
                    tmp_path,
                    kv_store=kv_store,
                    doc_vault=doc_vault,
                    fx_cache_dir=settings.fx_cache_dir,
                    secret_vault=secret_vault,
                    restore_credentials=want_creds,
                )
                creds_note = (
                    f", {len(res['credentials_restored'])} credential namespace(s)"
                    if res["credentials_restored"]
                    else ""
                )
                summary = (
                    f"Full backup restored: {res['accounts_restored']} accounts, "
                    f"{res['transactions_restored']:,} transactions, "
                    f"{res['kv_items_restored']:,} KV receipts, "
                    f"{res['docs_restored']:,} vault docs{creds_note}."
                )
                _restore_job_state.update(
                    {
                        "status": "done",
                        "message": summary,
                        "redirect": f"{base_prefix}/backup?{urlencode({'msg': summary})}",
                    }
                )
            except BackupError as exc:
                _restore_job_state.update(
                    {
                        "status": "error",
                        "message": f"Full backup import failed: {exc}",
                        "redirect": "",
                    }
                )
            except Exception as exc:
                _restore_job_state.update(
                    {
                        "status": "error",
                        "message": f"Full backup import failed ({type(exc).__name__}): {exc}",
                        "redirect": "",
                    }
                )
            finally:
                tmp_path.unlink(missing_ok=True)

        task = asyncio.create_task(_run_restore_bg())
        _restore_task_ref.clear()
        _restore_task_ref.append(task)
        return JSONResponse({"ok": True, "status": "running"})

    @app.get("/backup/import/status")
    async def backup_import_status() -> JSONResponse:
        elapsed = (
            round(time.monotonic() - float(_restore_job_state["started_at"]), 1)
            if _restore_job_state["status"] == "running"
            else 0.0
        )
        return JSONResponse(
            {
                "status": _restore_job_state["status"],
                "message": _restore_job_state["message"],
                "redirect": _restore_job_state["redirect"],
                "elapsed_sec": elapsed,
            }
        )

    @app.get("/inspector/tx/{tx_id}", response_class=HTMLResponse)
    async def inspector_tx_evidence(
        request: Request,
        tx_id: UUID,
        msg: str | None = None,
        err: str | None = None,
    ) -> HTMLResponse:
        tx = await ingestor_repo.get_transaction_evidence_keys(tx_id)
        if tx is None:
            raise HTTPException(status_code=404, detail="Transaction not found")
        gmail_keys = [k for k in tx["evidence_keys"] if k.startswith("gmail:")]
        amz_keys = [k for k in tx["evidence_keys"] if k.startswith("amazon_csv:")]
        # Show structured Amazon GDPR CSV summaries first, above Gmail shipping/delivery emails
        raw_items = kv_store.get_many(amz_keys, source_type="amazon_order_csv") + kv_store.get_many(
            gmail_keys, source_type="gmail_receipt"
        )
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
                "has_gmail": bool(orchestrator.get_gmail_backfill_status()["has_gmail"]),
                "msg": clean_banner(msg),
                "err": clean_banner(err),
            },
        )

    @app.post("/inspector/tx/{tx_id}/search-gmail")
    async def search_single_tx_gmail_route(request: Request, tx_id: UUID) -> RedirectResponse:
        try:
            res = await orchestrator.search_gmail_for_single_tx(tx_id)
        except Exception as exc:
            return ingress_redirect(
                request, f"/inspector/tx/{tx_id}", err=f"Gmail search failed: {exc}"
            )
        if res["linked"] > 0:
            return ingress_redirect(
                request,
                f"/inspector/tx/{tx_id}",
                msg=f"Found and linked {res['linked']} new Gmail receipt(s).",
            )
        if res["found"] > 0:
            return ingress_redirect(
                request,
                f"/inspector/tx/{tx_id}",
                msg=f"Found {res['found']} matching Gmail email(s) (already linked).",
            )
        return ingress_redirect(
            request,
            f"/inspector/tx/{tx_id}",
            msg=(
                "Searched connected Gmail account(s): no matching receipt found "
                "for this date & amount."
            ),
        )

    async def _render_agent_admin(
        request: Request,
        *,
        new_token: str | None = None,
        msg: str | None = None,
        err: str | None = None,
    ) -> HTMLResponse:
        if settings.dev_mode:
            agent_host = "127.0.0.1"
        else:
            raw_host = socket.gethostname().strip()
            agent_host = (
                raw_host if re.fullmatch(r"[A-Za-z0-9._\-]{1,128}", raw_host) else "<addon-slug>"
            )
        mcp_url = f"http://{agent_host}:{settings.agent_port}/mcp"
        rest_url = f"http://{agent_host}:{settings.agent_port}/api/v1"
        tok_placeholder = new_token or "YOUR_AGENT_TOKEN"
        claude_mcp_cmd = (
            f"claude mcp add --transport http --scope user ha-finance "
            f'{mcp_url} --header "Authorization: Bearer {tok_placeholder}"'
        )
        mcp_json_snippet = json.dumps(
            {
                "mcpServers": {
                    "ha-finance": {
                        "type": "http",
                        "url": mcp_url,
                        "headers": {"Authorization": f"Bearer {tok_placeholder}"},
                    }
                }
            },
            indent=2,
        )
        return templates.TemplateResponse(
            request,
            "agent.html",
            {
                "base": _base_path(request),
                "page": "agent",
                "token_configured": token_manager.is_configured(),
                "token_prefix": token_manager.get_token_prefix(),
                "new_token": new_token,
                "agent_host": agent_host,
                "agent_port": settings.agent_port,
                "mcp_url": mcp_url,
                "rest_url": rest_url,
                "claude_mcp_cmd": claude_mcp_cmd,
                "mcp_json_snippet": mcp_json_snippet,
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

    @app.get("/vault/export.zip")
    async def vault_export_zip_route(provider: str | None = None) -> Response:
        if doc_vault is None:
            raise HTTPException(status_code=404, detail="Document vault not configured")
        clean_provider = provider.strip().lower() if provider and provider.strip() else None
        if clean_provider is not None and clean_provider not in _VAULT_UPLOAD_PROVIDERS:
            raise HTTPException(status_code=400, detail="Invalid provider filter")
        fd, tmp_name = tempfile.mkstemp(prefix="ha_fin_vault_", suffix=".zip")
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            await asyncio.to_thread(export_vault_zip, doc_vault, tmp_path, provider=clean_provider)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
        stamp = datetime.now(UTC).strftime("%Y-%m-%d")
        suffix = f"_{clean_provider}" if clean_provider else "_all"
        return FileResponse(
            path=tmp_path,
            media_type="application/zip",
            filename=f"ha_finance_vault{suffix}_{stamp}.zip",
            background=BackgroundTask(tmp_path.unlink, missing_ok=True),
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
        uploaded_entries: list[tuple[bytes, str, str | None]] = []

        for upload in files:
            fname = str(upload.filename or "document.bin")
            is_zip = fname.lower().endswith(".zip")
            read_limit = _MAX_VAULT_ZIP_BYTES if is_zip else MAX_DOC_BYTES
            raw = await upload.read(read_limit + 1)
            if not raw:
                return ingress_redirect(request, "/vault", err="Uploaded file is empty.")
            if len(raw) > read_limit:
                return ingress_redirect(
                    request,
                    "/vault",
                    err=f"Uploaded file exceeds {read_limit // (1024 * 1024)} MiB limit.",
                )
            if is_zip:
                try:
                    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                        member_count = 0
                        for info in zf.infolist():
                            if info.is_dir():
                                continue
                            norm_name = info.filename.replace("\\", "/")
                            if (
                                norm_name.startswith("/")
                                or ".." in norm_name.split("/")
                                or "/__MACOSX/" in f"/{norm_name}"
                                or Path(norm_name).name.startswith("._")
                            ):
                                continue
                            base_name = Path(norm_name).name
                            if Path(base_name).suffix.lower() not in _ALLOWED_ZIP_MEMBER_EXTS:
                                continue
                            member_count += 1
                            if member_count > _MAX_VAULT_ZIP_MEMBERS:
                                return ingress_redirect(
                                    request,
                                    "/vault",
                                    err=(
                                        f"ZIP archive contains more than "
                                        f"{_MAX_VAULT_ZIP_MEMBERS} supported documents."
                                    ),
                                )
                            if info.file_size > MAX_DOC_BYTES:
                                return ingress_redirect(
                                    request,
                                    "/vault",
                                    err=(
                                        f"{sanitize_doc_filename(base_name)} exceeds "
                                        f"{MAX_DOC_BYTES // (1024 * 1024)} MiB limit."
                                    ),
                                )
                            with zf.open(info) as zmember:
                                m_bytes = zmember.read(MAX_DOC_BYTES + 1)
                            if not m_bytes or len(m_bytes) > MAX_DOC_BYTES:
                                continue
                            if base_name.lower().endswith(".pdf") and not m_bytes.startswith(
                                b"%PDF-"
                            ):
                                continue
                            uploaded_entries.append((m_bytes, base_name, None))
                except (zipfile.BadZipFile, RuntimeError):
                    return ingress_redirect(
                        request,
                        "/vault",
                        err=(
                            f"{sanitize_doc_filename(fname)} is not a valid "
                            "unencrypted ZIP archive."
                        ),
                    )
            else:
                if fname.lower().endswith(".pdf") and not raw.startswith(b"%PDF-"):
                    return ingress_redirect(
                        request, "/vault", err=f"{sanitize_doc_filename(fname)} is not a valid PDF."
                    )
                uploaded_entries.append((raw, fname, upload.content_type))

        if not uploaded_entries:
            return ingress_redirect(
                request,
                "/vault",
                err="No supported documents (.pdf, .json, .xlsx, .csv) found in upload.",
            )

        acct_ext = (
            schwab_override.external_id
            if schwab_override is not None
            else (
                TR_DEPOT_ACCOUNT_ID
                if clean_provider == "trade_republic"
                else (
                    COMDIRECT_DEFAULT_DEPOT_ACCOUNT_ID
                    if clean_provider == "comdirect"
                    else (FLATEX_DEFAULT_DEPOT_ACCOUNT_ID if clean_provider == "flatex" else "")
                )
            )
        )
        archived_items: list[tuple[bytes, dict[str, Any]]] = []
        for raw, fname, decl_ctype in uploaded_entries:
            ctype = _infer_upload_content_type(raw, fname, decl_ctype)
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
                    archived_items.append(found)

        if parse_now and archived_items:
            if clean_provider == "flatex":
                fl_acct = CanonicalAccount(
                    provider="flatex",
                    institution_name="flatex",
                    institution_country="DE",
                    external_id=FLATEX_DEFAULT_DEPOT_ACCOUNT_ID,
                    alias="flatex Depot",
                    account_type=AccountType.BROKERAGE,
                    currency="EUR",
                )
                fl_acct_id = await ingestor_repo.upsert_account(fl_acct)
                fl_parsed: list[CanonicalBrokerageEvent] = []
                for raw_b, meta in archived_items:
                    if not raw_b.startswith(b"%PDF-"):
                        continue
                    try:
                        evs = await asyncio.to_thread(
                            parse_flatex_pdf,
                            raw_b,
                            account_external_id=FLATEX_DEFAULT_DEPOT_ACCOUNT_ID,
                        )
                        dk = str(meta.get("doc_key") or "")
                        fl_parsed.extend(e.model_copy(update={"source_doc_key": dk}) for e in evs)
                    except ValueError as exc:
                        if not str(exc).startswith("Non-transaction flatex document"):
                            parse_errors += 1
                if fl_parsed:
                    merged_fl = combine_flatex_pdf_events(fl_parsed)
                    parsed_events += await ingestor_repo.insert_brokerage_events(
                        fl_acct_id, merged_fl, replace_on_conflict=True
                    )
            elif clean_provider == "comdirect":
                cd_acct = CanonicalAccount(
                    provider="comdirect",
                    institution_name="comdirect",
                    institution_country="DE",
                    external_id=COMDIRECT_DEFAULT_DEPOT_ACCOUNT_ID,
                    alias="comdirect Depot",
                    account_type=AccountType.BROKERAGE,
                    currency="EUR",
                )
                cd_acct_id = await ingestor_repo.upsert_account(cd_acct)
                cd_parsed: list[CanonicalBrokerageEvent] = []
                for raw_b, meta in archived_items:
                    if not raw_b.startswith(b"%PDF-"):
                        continue
                    try:
                        ev = await asyncio.to_thread(
                            parse_comdirect_pdf,
                            raw_b,
                            account_external_id=COMDIRECT_DEFAULT_DEPOT_ACCOUNT_ID,
                        )
                        cd_parsed.append(
                            ev.model_copy(update={"source_doc_key": str(meta.get("doc_key") or "")})
                        )
                    except ValueError:
                        parse_errors += 1
                if cd_parsed:
                    merged_cd = combine_comdirect_pdf_events(cd_parsed)
                    parsed_events += await ingestor_repo.insert_brokerage_events(
                        cd_acct_id, merged_cd, replace_on_conflict=True
                    )
            else:
                for raw_b, meta in archived_items:
                    try:
                        status, ev_count = await _reanalyze_vault_document(
                            ingestor_repo,
                            raw=raw_b,
                            meta=meta,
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
        fl_groups: dict[str, list[tuple[bytes, dict[str, Any]]]] = {}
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
            elif meta.get("provider") == "flatex" and not clean_key:
                fl_ext = (
                    str(meta.get("account_external_id") or "").strip()
                    or FLATEX_DEFAULT_DEPOT_ACCOUNT_ID
                )
                fl_groups.setdefault(fl_ext, []).append((raw_b, meta))
            else:
                standalone.append((raw_b, meta))

        if tr_groups:
            tr_acct = CanonicalAccount(
                provider="trade_republic",
                institution_name="Trade Republic",
                institution_country="DE",
                external_id=TR_DEPOT_ACCOUNT_ID,
                alias="Trade Republic Depot",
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
                alias="comdirect Depot",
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

        for fl_ext, fl_docs in fl_groups.items():
            fl_acct = CanonicalAccount(
                provider="flatex",
                institution_name="flatex",
                institution_country="DE",
                external_id=fl_ext,
                alias="flatex Depot",
                account_type=AccountType.BROKERAGE,
                currency="EUR",
            )
            fl_acct_id = await ingestor_repo.upsert_account(fl_acct)
            fl_parsed_batch: list[CanonicalBrokerageEvent] = []
            for raw_b, meta in fl_docs:
                if not raw_b.startswith(b"%PDF-"):
                    skipped_docs += 1
                    continue
                try:
                    evs = await asyncio.to_thread(
                        parse_flatex_pdf, raw_b, account_external_id=fl_ext
                    )
                    dk = str(meta.get("doc_key") or "")
                    fl_parsed_batch.extend(e.model_copy(update={"source_doc_key": dk}) for e in evs)
                    parsed_docs += 1
                except ValueError as exc:
                    if str(exc).startswith("Non-transaction flatex document"):
                        skipped_docs += 1
                    else:
                        failed_docs += 1
            if fl_parsed_batch:
                merged_fl_batch = combine_flatex_pdf_events(fl_parsed_batch)
                updated_events += await ingestor_repo.insert_brokerage_events(
                    fl_acct_id, merged_fl_batch, replace_on_conflict=True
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
            filtered_open = sorted(
                [
                    p
                    for p in report.open_positions
                    if (not sel_acct or p.account_id == sel_acct)
                    and (not sel_sec or p.security_key == sel_sec)
                ],
                key=lambda p: (
                    p.cost_basis_eur,
                    p.broker_market_value or Decimal("0"),
                    p.security_key,
                ),
                reverse=True,
            )
            filtered_annual = sorted(
                [
                    a
                    for a in report.annual_summary
                    if (not sel_acct or a.account_id == sel_acct)
                    and (sel_year is None or a.tax_year == sel_year)
                    and (not sel_sec or a.security_key == sel_sec)
                ],
                key=lambda a: (a.tax_year, abs(a.gain_loss_eur)),
                reverse=True,
            )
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
            sec_filtered = sorted(
                [
                    r
                    for r in irr_report.by_security
                    if (not sel_acct or sel_acct in (r.account_ids or (r.account_id,)))
                    and (not sel_sec or r.security_key == sel_sec)
                ],
                key=lambda r: (r.current_value_eur, r.total_invested_eur),
                reverse=True,
            )
            acct_filtered = sorted(
                [
                    r
                    for r in irr_report.by_account
                    if (not sel_acct or r.account_id == sel_acct) and not sel_sec
                ],
                key=lambda r: (r.current_value_eur, r.total_invested_eur),
                reverse=True,
            )
            irr_rows = sec_filtered + acct_filtered
            if irr_report.portfolio is not None and not sel_acct and not sel_sec:
                irr_rows.append(irr_report.portfolio)

        brokerage_accounts = await ingestor_repo.list_brokerage_accounts()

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
                "brokerage_accounts": brokerage_accounts,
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

    @app.post("/fifo/depot-transfer")
    async def fifo_depot_transfer(
        request: Request,
        source_account_id: str = Form(...),
        target_account_id: str = Form(...),
        transfer_date: str = Form(...),
    ) -> RedirectResponse:
        try:
            src_uuid = UUID(source_account_id.strip())
            tgt_uuid = UUID(target_account_id.strip())
            tx_dt = date.fromisoformat(transfer_date.strip())
        except ValueError:
            return ingress_redirect(
                request,
                "/fifo",
                err="Invalid source depot, target depot, or transfer date (use YYYY-MM-DD).",
            )
        try:
            res = await ingestor_repo.record_depot_transfer(
                source_account_id=src_uuid,
                target_account_id=tgt_uuid,
                transfer_date=tx_dt,
            )
        except ValueError as exc:
            return ingress_redirect(request, "/fifo", err=str(exc))
        sec_cnt = int(res["transferred_securities"])
        if sec_cnt == 0:
            return ingress_redirect(
                request,
                "/fifo",
                err=(
                    f"No open FIFO positions found on {res['source_alias']} "
                    f"as of {tx_dt.isoformat()}."
                ),
            )
        paired_note = (
            f" ({res['paired_existing_ins']} auto-paired with existing broker transfer-in PDF(s))"
            if res["paired_existing_ins"]
            else ""
        )
        return ingress_redirect(
            request,
            "/fifo",
            msg=(
                f"Recorded tax-neutral Depotübertrag of {sec_cnt} security position(s) "
                f"from {res['source_alias']} → {res['target_alias']} on {tx_dt.isoformat()}"
                f"{paired_note}."
            ),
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
