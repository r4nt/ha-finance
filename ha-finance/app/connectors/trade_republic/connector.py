"""Strictly read-only Trade Republic Web v2 API + WebSocket connector.

Security invariants:
- HTTP client hardcodes https://api.traderepublic.com (HTTPS:443, no redirects) and ONLY allows
  POST to /api/v2/auth/web/login and exact validated
  /api/v2/auth/web/login/processes/{processId}/authenticator-verification.
- WebSocket client hardcodes wss://api.traderepublic.com (no redirects, proxy=None) and
  re-serializes strictly allowlisted read-only frames, rejecting duplicate JSON keys or extra keys.
- PINs and tr_refresh cookies are never persisted; tr_session is cleared right after on-demand sync.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import math
import os
import platform
import re
import time
from collections.abc import AsyncIterator, Callable
from datetime import UTC, date, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal
from typing import Any, ClassVar
from urllib.parse import urlparse
from uuid import uuid4

import httpx
import websockets
from websockets.exceptions import InvalidStatus, WebSocketException

from app.connectors.base import (
    PLACEHOLDER_TX_IDS,
    ConnectorAuthRequiredError,
    ConnectorError,
    WriteMethodBlockedError,
    load_fresh_vault_map,
    parse_finite_decimal,
    readonly_http_client,
    validate_https_url,
)
from app.connectors.trade_republic.pdf_parser import (
    COMMON_TAX_RULES,
    ISIN_RE,
    TR_DEPOT_ACCOUNT_ID,
    combine_trade_republic_pdf_events,
    detect_withholding_jurisdiction,
    parse_german_decimal,
    parse_trade_republic_pdf,
)
from app.domain.models import (
    AccountType,
    AuthState,
    AuthStatus,
    BalanceSnapshot,
    BrokerageEventType,
    BrokerageTaxType,
    CanonicalAccount,
    CanonicalBrokerageEvent,
    CanonicalTaxLine,
    CanonicalTransaction,
    PositionSnapshot,
    TransactionStatus,
    compute_tx_dedup_key,
    quantize_money,
)
from app.security.doc_vault import DocumentVault, sanitize_doc_filename
from app.security.vault import SecretVault

logger = logging.getLogger(__name__)

TR_API_BASE_URL = "https://api.traderepublic.com"
TR_API_HOST = "api.traderepublic.com"
TR_WS_URL = "wss://api.traderepublic.com"
TR_DOCUMENT_HOSTS: frozenset[str] = frozenset(
    {
        "traderepublic-data-production.s3.eu-central-1.amazonaws.com",
        "traderepublic-postbox-platform-production.s3.eu-central-1.amazonaws.com",
        "taxes-sftp-production.s3.eu-central-1.amazonaws.com",
        "securities-services-sftp-production.s3.eu-central-1.amazonaws.com",
        "assets.traderepublic.com",
    }
)
TR_ALL_DOCUMENT_HOSTS: frozenset[str] = TR_DOCUMENT_HOSTS | {TR_API_HOST}
TR_CONFIG_NAMESPACE = "trade_republic_config"
TR_PENDING_2FA_NAMESPACE = "trade_republic_pending_2fa"
TR_PENDING_2FA_TTL = timedelta(minutes=10)
TR_CASH_ACCOUNT_ID = "trade_republic:cash"
_MAX_PDF_BYTES = 10 * 1024 * 1024
_MAX_PDFS_PER_SYNC = 500
_MAX_PDF_DOWNLOAD_SECONDS = 30.0
_TR_DEFAULT_APP_VERSION = "2.2631.13"
_TR_WEB_PLATFORM = "web-pro"
_TR_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"
)
_TR_V2_LOGIN_ERRORS: dict[str, str] = {
    "PROCESS_GONE": "Trade Republic login request expired — please start again",
    "ALREADY_PROCESSED": "Trade Republic login request was rejected or already used",
    "NOT_FOUND": "Trade Republic login request was not found — please start again",
    "TOO_MANY_REQUESTS": "Trade Republic rate-limited login attempts — wait before retrying",
    "VALIDATION_CODE_INVALID": "Authenticator code is incorrect",
    "VALIDATION_CODE_ALREADY_USED": "Authenticator code was already used",
}
_MAX_UNIT_ABS = Decimal("1000000000000")
_SKIP_DOC_TITLES = (
    "kosteninformation",
    "basisinformationsblatt",
    "ex-ante",
    "ex ante",
    "prospekt",
    "prospectus",
)
_PREFER_DOC_TITLES = ("abrechnung", "dividende", "ausschüttung", "vorabpauschale", "steuer")

_TYPE_ONLY = frozenset({"type"})
_ALLOWED_TR_TOPIC_KEYS: dict[str, frozenset[str]] = {
    "accountPairs": _TYPE_ONLY,
    "cash": _TYPE_ONLY,
    "compactPortfolioByType": frozenset({"type", "secAccNo"}),
    "compactPortfolio": _TYPE_ONLY,
    "timelineTransactions": frozenset({"type", "after"}),
    "timelineActivityLog": frozenset({"type", "after"}),
    "timelineDetailV2": frozenset({"type", "id"}),
}
ALLOWED_READONLY_TR_TOPICS: frozenset[str] = frozenset(_ALLOWED_TR_TOPIC_KEYS)
_ALLOWED_CONNECT_KEYS = frozenset(
    {"locale", "platformId", "platformVersion", "clientId", "clientVersion"}
)

_PHONE_RE = re.compile(r"\A\+\d{8,15}\Z", re.ASCII)
_FOUR_DIGITS_RE = re.compile(r"\A\d{4}\Z", re.ASCII)
_TOTP_CODE_RE = re.compile(r"\A\d{4,8}\Z", re.ASCII)
_PROCESS_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{4,128}\Z", re.ASCII)
_TR_2FA_PATH_RE = re.compile(
    r"\A/api/v2/auth/web/login/processes/[A-Za-z0-9_-]{4,128}/authenticator-verification\Z",
    re.ASCII,
)
_WS_CONNECT_RE = re.compile(r"\Aconnect ([0-9]{1,3}) (\{.*\})\Z", re.ASCII)
_WS_SUB_RE = re.compile(r"\Asub ([0-9]{1,6}) (\{.*\})\Z", re.ASCII)
_WS_UNSUB_RE = re.compile(r"\Aunsub ([0-9]{1,6})\Z", re.ASCII)
_WS_RESP_RE = re.compile(r"\A([0-9]+)\s+([ADCE])(?:\s+(.*))?\Z", re.DOTALL | re.ASCII)
_ISIN_RE = ISIN_RE
_DETAIL_NUM_RE = re.compile(r"([+\-\u2212]?[0-9][0-9.,]*)", re.ASCII)

_SKIP_TX_STATUSES = frozenset(
    {"PENDING", "CANCELED", "CANCELLED", "REJECTED", "EXPIRED", "FAILED", "CREATED"}
)
_AUTH_ERROR_MARKERS = (
    "AUTHENTICATION_ERROR",
    "UNAUTHORIZED",
    "SESSION_EXPIRED",
    "TOKEN_EXPIRED",
    "INVALID_SESSION",
    "401",
)
_SKIP_BROKERAGE_EV_TYPES = (
    "CARD_",
    "TRANSFER",
    "PAYMENT_INBOUND",
    "PAYMENT_OUTBOUND",
    "SEPA",
    "ATM_",
    "CASHBACK",
)
_MINIMAL_TIMELINE_KEYS = (
    "id",
    "timestamp",
    "title",
    "subtitle",
    "eventType",
    "status",
    "amount",
    "currency",
)
_TIMELINE_BROKERAGE_RULES: tuple[tuple[BrokerageEventType, tuple[str, ...]], ...] = (
    (BrokerageEventType.VORABPAUSCHALE, ("vorabpauschale",)),
    (BrokerageEventType.DIVIDEND, ("dividend", "dividende")),
    (BrokerageEventType.DISTRIBUTION, ("ausschüttung", "ausschuettung", "distribution")),
    (BrokerageEventType.INTEREST, ("interest", "zins")),
    (BrokerageEventType.SELL, ("verkauf", "sell", "order_sold")),
    (
        BrokerageEventType.BUY,
        (
            "kauf",
            "buy",
            "sparplan",
            "savings_plan",
            "order_executed",
            "trade_invoice",
            "ipo_subscription_allocation",
            "ipo zuteilung",
            "ipo allocation",
        ),
    ),
    (BrokerageEventType.TAX_ADJUSTMENT, ("tax", "steuer")),
)
_DETAIL_SCALAR_RULES: tuple[tuple[str, tuple[str, ...], bool], ...] = (
    ("quantity", ("anteile", "shares", "anzahl", "stück", "zuteilung", "allocated"), False),
    (
        "unit_price",
        (
            "aktienkurs",
            "anteilspreis",
            "ausgabepreis",
            "emissionspreis",
            "zuteilungspreis",
            "preis",
            "kurs",
            "price",
        ),
        False,
    ),
    ("fees", ("gebühr", "fee", "fremdkostenzuschlag"), True),
    ("gross_amount", ("betrag", "kurswert", "brutto", "gross", "orderwert"), False),
)
_DETAIL_TAX_RULES: tuple[tuple[tuple[str, ...], BrokerageTaxType, bool], ...] = (
    *COMMON_TAX_RULES,
    (("vorabpauschale",), BrokerageTaxType.VORABPAUSCHALE_TAX, False),
)
_MAX_TIMELINE_PAGES = 100


class TradeRepublicError(ConnectorError):
    """Sanitized Trade Republic connector error (never exposes PIN or session tokens)."""


class TradeRepublicAuthRequiredError(ConnectorAuthRequiredError, TradeRepublicError):
    """Raised when Trade Republic session is missing, expired, or rejected (401)."""


class _NoRedirectWSConnect(websockets.connect):
    def process_redirect(self, exc: Exception) -> Exception | str:
        return exc


def _tr_account(external_id: str, alias: str, account_type: AccountType) -> CanonicalAccount:
    return CanonicalAccount(
        provider="trade_republic",
        institution_name="Trade Republic",
        institution_country="DE",
        external_id=external_id,
        alias=alias,
        account_type=account_type,
        currency="EUR",
    )


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _round_money(value: Decimal) -> Decimal:
    return quantize_money(value.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP))


def _build_tr_http_client(*, extra_2fa_path: str | None = None) -> httpx.AsyncClient:
    """Build wire-enforced read-only HTTP client strictly for Trade Republic v2 auth endpoints."""
    allowed_posts = ["/api/v2/auth/web/login"]
    if extra_2fa_path is not None:
        if not _TR_2FA_PATH_RE.fullmatch(extra_2fa_path):
            raise WriteMethodBlockedError(f"Disallowed TR POST path blocked: {extra_2fa_path!r}")
        allowed_posts.append(extra_2fa_path)
    return readonly_http_client(base_url=TR_API_BASE_URL, allowed_post_urls=allowed_posts)


def _v2_error_message(resp: httpx.Response, *, action: str) -> str:
    try:
        data = resp.json()
        errors = data.get("errors") if isinstance(data, dict) else None
        if isinstance(errors, list) and errors and isinstance(errors[0], dict):
            code = str(errors[0].get("errorCode") or "").strip()
            if code in _TR_V2_LOGIN_ERRORS:
                return _TR_V2_LOGIN_ERRORS[code]
            if code:
                return f"Trade Republic {action} failed ({code})"
    except ValueError:
        pass
    if resp.status_code in {401, 403}:
        return "Trade Republic rejected phone number or PIN (HTTP 401)"
    if resp.status_code == 426:
        return "Trade Republic rejected client version (HTTP 426) — set HA_FINANCE_TR_APP_VERSION"
    if resp.status_code == 429:
        return "Trade Republic rate-limited login attempts (HTTP 429) — wait before retrying"
    return f"Trade Republic {action} failed (HTTP {resp.status_code})"


def _validate_ws_url(url: str) -> str:
    if url != TR_WS_URL:
        raise WriteMethodBlockedError(f"Only {TR_WS_URL} WebSocket endpoint is allowed, got {url}")
    return url


def _parse_ws_payload(raw_json: str, *, label: str) -> dict[str, str]:
    def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise WriteMethodBlockedError(f"Duplicate JSON key {k!r} in WS {label} frame")
            out[k] = v
        return out

    try:
        payload = json.loads(raw_json, object_pairs_hook=_no_dupes)
    except json.JSONDecodeError as exc:
        raise WriteMethodBlockedError(f"Invalid JSON in WS {label} frame") from exc
    if not isinstance(payload, dict):
        raise WriteMethodBlockedError(f"WS {label} payload must be a JSON object")
    for key, val in payload.items():
        if not isinstance(val, str) or len(val) > 256 or _has_control_chars(val):
            raise WriteMethodBlockedError(f"Invalid value for key {key!r} in WS {label} frame")
    return payload


def _validate_ws_frame(frame: str) -> str:
    """Wire guard: strictly validate and canonically re-serialize read-only WS frames."""
    if _has_control_chars(frame):
        raise WriteMethodBlockedError("Control characters blocked in Trade Republic WS frame")
    if um := _WS_UNSUB_RE.fullmatch(frame):
        return f"unsub {um.group(1)}"

    for kind, regex in (("connect", _WS_CONNECT_RE), ("sub", _WS_SUB_RE)):
        if m := regex.fullmatch(frame):
            payload = _parse_ws_payload(m.group(2), label=kind)
            if kind == "connect":
                allowed_keys = _ALLOWED_CONNECT_KEYS
            else:
                topic = payload.get("type")
                topic_keys = _ALLOWED_TR_TOPIC_KEYS.get(topic) if isinstance(topic, str) else None
                if topic_keys is None:
                    raise WriteMethodBlockedError(
                        f"Trade Republic WS topic {topic!r} blocked by read-only allowlist"
                    )
                allowed_keys = topic_keys
            if not set(payload) <= allowed_keys:
                raise WriteMethodBlockedError(f"Disallowed keys in WS {kind} frame")
            return f"{kind} {m.group(1)} {json.dumps(payload, separators=(',', ':'))}"

    raise WriteMethodBlockedError(f"Disallowed Trade Republic WS frame blocked: {frame[:40]}")


def _is_auth_error_payload(raw_payload: str) -> bool:
    upper = raw_payload.upper()
    return any(marker in upper for marker in _AUTH_ERROR_MARKERS)


class _ReadOnlyTRWebSocketSession:
    """Async context manager enforcing wss://api.traderepublic.com and read-only `sub` frames."""

    def __init__(
        self,
        *,
        tr_session: str,
        ws_connect: Callable[..., Any] | None = None,
        timeout: float = 15.0,
    ) -> None:
        self._tr_session = tr_session
        self._ws_connect = ws_connect or _NoRedirectWSConnect
        self._timeout = timeout
        self._cm: Any = None
        self._ws: Any = None
        self._next_sub_id = 1

    async def __aenter__(self) -> _ReadOnlyTRWebSocketSession:
        url = _validate_ws_url(TR_WS_URL)
        headers = {
            "Cookie": f"tr_session={self._tr_session}",
            "Origin": "https://app.traderepublic.com",
        }
        try:
            self._cm = self._ws_connect(
                url,
                additional_headers=headers,
                open_timeout=self._timeout,
                close_timeout=5.0,
                proxy=None,
            )
            self._ws = await self._cm.__aenter__()
        except InvalidStatus as exc:
            code = getattr(getattr(exc, "response", None), "status_code", 0)
            err_cls = TradeRepublicAuthRequiredError if code in (401, 403) else TradeRepublicError
            raise err_cls(f"Trade Republic WebSocket rejected (HTTP {code})") from exc
        except (TimeoutError, OSError, WebSocketException) as exc:
            raise TradeRepublicError(f"Trade Republic WS failed ({type(exc).__name__})") from exc

        await self._send('connect 31 {"locale":"de"}')
        hello = await self._recv()
        if not hello.startswith("connected"):
            if _is_auth_error_payload(hello):
                raise TradeRepublicAuthRequiredError("Trade Republic WebSocket auth failed")
            raise TradeRepublicError("Trade Republic WebSocket handshake failed")
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._cm is not None:
            await self._cm.__aexit__(exc_type, exc, tb)

    async def _send(self, frame: str) -> None:
        assert self._ws is not None
        await self._ws.send(_validate_ws_frame(frame))

    async def _recv(self) -> str:
        assert self._ws is not None
        try:
            raw = await asyncio.wait_for(self._ws.recv(), timeout=self._timeout)
        except TimeoutError as exc:
            raise TradeRepublicError("Timed out waiting for Trade Republic WS response") from exc
        except WebSocketException as exc:
            raise TradeRepublicError(f"Trade Republic WS closed ({type(exc).__name__})") from exc
        return raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)

    async def subscribe_once(self, payload: dict[str, Any]) -> Any:
        sub_id = self._next_sub_id
        self._next_sub_id += 1
        topic = payload.get("type")
        await self._send(f"sub {sub_id} {json.dumps(payload, separators=(',', ':'))}")
        try:
            for _ in range(32):
                m = _WS_RESP_RE.match((await self._recv()).strip())
                if not m or int(m.group(1)) != sub_id:
                    continue
                code, body = m.group(2), (m.group(3) or "").strip()
                if code == "C" or (code == "A" and not body):
                    return None
                if code == "A":
                    try:
                        return json.loads(body)
                    except json.JSONDecodeError as exc:
                        raise TradeRepublicError(f"Invalid WS JSON for {topic!r}") from exc
                if code == "E":
                    if _is_auth_error_payload(body):
                        raise TradeRepublicAuthRequiredError("Trade Republic session expired")
                    raise TradeRepublicError(f"Trade Republic WS error for topic {topic!r}")
            raise TradeRepublicError(f"No answer received for Trade Republic topic {topic!r}")
        finally:
            with contextlib.suppress(Exception):
                await self._send(f"unsub {sub_id}")


def _parse_tr_timestamp(raw: Any) -> datetime | None:
    if raw is None or raw == "" or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        if not math.isfinite(raw):
            return None
        try:
            return datetime.fromtimestamp(raw / 1000.0 if raw > 1e11 else float(raw), tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
    try:
        dt = datetime.fromisoformat(str(raw).strip())
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _extract_item_amount(item: dict[str, Any]) -> tuple[Decimal | None, str]:
    raw = item.get("amount")
    if isinstance(raw, dict):
        return parse_finite_decimal(raw.get("value")), str(raw.get("currency") or "EUR").upper()[:3]
    return parse_finite_decimal(raw), str(item.get("currency") or "EUR").upper()[:3]


def _clean_item_id(raw: object) -> str:
    text = str(raw or "").strip()
    if (
        not text
        or len(text) > 128
        or _has_control_chars(text)
        or text.upper() in PLACEHOLDER_TX_IDS
    ):
        return ""
    return text


def _minimal_timeline_payload(item: dict[str, Any], **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in _MINIMAL_TIMELINE_KEYS:
        if (val := item.get(key)) is None:
            continue
        if key == "amount" and isinstance(val, dict):
            out[key] = {
                k: (val[k][:100] if isinstance(val[k], str) else val[k])
                for k in ("value", "currency")
                if val.get(k) is not None
            }
        elif isinstance(val, str):
            out[key] = val[:500]
        elif isinstance(val, (int, float, bool)):
            out[key] = val
        else:
            out[key] = str(val)[:500]
    for key, val in extra.items():
        if val is not None:
            out[key] = str(val)[:500] if isinstance(val, Decimal) else val
    return out


def _classify_timeline_brokerage_event(item: dict[str, Any]) -> BrokerageEventType | None:
    ev_type = str(item.get("eventType") or "").upper()
    if any(skip in ev_type for skip in _SKIP_BROKERAGE_EV_TYPES):
        return None
    combined = f"{ev_type} {item.get('title') or ''} {item.get('subtitle') or ''}".lower()
    return next(
        (btype for btype, kws in _TIMELINE_BROKERAGE_RULES if any(kw in combined for kw in kws)),
        None,
    )


def _parse_detail_v2_fields(detail: dict[str, Any] | None) -> dict[str, Any]:
    """Extract optional ISIN, quantity, price, fees, and taxes from timelineDetailV2."""
    res: dict[str, Any] = {
        "isin": None,
        "quantity": None,
        "unit_price": None,
        "fees": None,
        "gross_amount": None,
        "tax_lines": [],
    }
    if not isinstance(detail, dict):
        return res
    if im := _ISIN_RE.search(json.dumps(detail, default=str)):
        res["isin"] = im.group(1)

    rows = (
        row
        for sec in detail.get("sections") or ()
        if isinstance(sec, dict)
        for row in sec.get("data") or ()
        if isinstance(row, dict)
    )
    for row in rows:
        label = str(row.get("title") or "").lower()
        val_obj = row.get("detail")
        val_text = (
            str(val_obj.get("text") or "") if isinstance(val_obj, dict) else str(val_obj or "")
        )
        if not (num_match := _DETAIL_NUM_RE.search(val_text)):
            continue
        try:
            dec = abs(parse_german_decimal(num_match.group(1)))
        except ValueError:
            continue

        for field, kws, accum in _DETAIL_SCALAR_RULES:
            if any(k in label for k in kws):
                if field in {"quantity", "unit_price"} and dec >= _MAX_UNIT_ABS:
                    break
                res[field] = (res[field] or Decimal("0")) + dec if accum else dec
                break
        else:
            for kws, tax_type, use_isin_jur in _DETAIL_TAX_RULES:
                if any(k in label for k in kws):
                    try:
                        q_amt = quantize_money(dec)
                    except ValueError:
                        break
                    jur = (
                        detect_withholding_jurisdiction(label, res["isin"])
                        if use_isin_jur
                        else "DE"
                    )
                    res["tax_lines"].append(
                        CanonicalTaxLine(
                            tax_type=tax_type, jurisdiction=jur, amount=q_amt, currency="EUR"
                        )
                    )
                    break
    return res


def _extract_detail_documents(
    detail: dict[str, Any] | None,
    *,
    skipped_hosts: set[str] | None = None,
    skipped_actions: set[str] | None = None,
) -> list[tuple[str, str, bool]]:
    """Extract allowlisted HTTPS statement PDF (url, doc_title, needs_auth) tuples."""
    if not isinstance(detail, dict):
        return []
    preferred: list[tuple[str, str, bool]] = []
    other: list[tuple[str, str, bool]] = []
    seen: set[str] = set()
    for sec in detail.get("sections") or ():
        if not isinstance(sec, dict):
            continue
        sec_type = str(sec.get("type") or "").lower()
        sec_title = str(sec.get("title") or "").lower()
        if sec_type != "documents" and "dokument" not in sec_title and "document" not in sec_title:
            continue
        for row in sec.get("data") or ():
            if not isinstance(row, dict):
                continue
            action = row.get("action")
            if not isinstance(action, dict):
                continue
            act_type = str(action.get("type") or "")
            if act_type not in {"browserModal", "authenticatedBrowserModal", "pdf", "document"}:
                if skipped_actions is not None and act_type and act_type != "deeplink":
                    skipped_actions.add(act_type[:40])
                continue
            raw_payload = action.get("payload")
            if isinstance(raw_payload, dict):
                raw_payload = raw_payload.get("url") or raw_payload.get("uri")
            if not isinstance(raw_payload, str):
                continue
            try:
                url = validate_https_url(raw_payload, allow_query=True)
            except ValueError:
                continue
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            low_path = parsed.path.lower()
            needs_auth = act_type == "authenticatedBrowserModal" and host == TR_API_HOST
            if host not in TR_DOCUMENT_HOSTS and not needs_auth:
                if skipped_hosts is not None and host:
                    skipped_hosts.add(host[:80])
                continue
            if ".." in low_path or "%2e" in low_path or url in seen:
                continue
            doc_title = str(row.get("title") or "").strip()[:120]
            t_low = doc_title.lower()
            if any(skip in t_low for skip in _SKIP_DOC_TITLES):
                continue
            seen.add(url)
            triple = (url, doc_title, needs_auth)
            (preferred if any(p in t_low for p in _PREFER_DOC_TITLES) else other).append(triple)
    return preferred + other


def _extract_detail_document_urls(detail: dict[str, Any] | None) -> list[str]:
    return [url for url, _, _ in _extract_detail_documents(detail)]


def _build_vault_pdf_filename(
    *,
    event_date: date | None,
    doc_title: str,
    item_title: str | None,
    timeline_item_id: str,
) -> str:
    parts: list[str] = []
    if event_date is not None:
        parts.append(event_date.isoformat())
    if doc_title:
        parts.append(doc_title[:40])
    if item_title and item_title.lower() != doc_title.lower():
        parts.append(item_title[:36])
    if timeline_item_id:
        parts.append(timeline_item_id[:12])
    stem = "_".join(parts) or "statement"
    return sanitize_doc_filename(f"{stem}.pdf", fallback="statement.pdf")


class TradeRepublicConnector:
    """Strictly read-only Trade Republic connector implementing Financial & Brokerage protocols."""

    provider_name: str = "trade_republic"
    VAULT_NAMESPACES: ClassVar[tuple[str, ...]] = (TR_CONFIG_NAMESPACE, TR_PENDING_2FA_NAMESPACE)

    def __init__(
        self,
        vault: SecretVault,
        *,
        doc_vault: DocumentVault | None = None,
        http_client_factory: Callable[..., httpx.AsyncClient] | None = None,
        doc_http_client_factory: Callable[[], httpx.AsyncClient] | None = None,
        ws_connect: Callable[..., Any] | None = None,
    ) -> None:
        self._vault = vault
        self._doc_vault = doc_vault
        self._http_client_factory = http_client_factory or _build_tr_http_client
        self._doc_http_client_factory = doc_http_client_factory or (
            lambda: readonly_http_client(allowed_hosts=TR_ALL_DOCUMENT_HOSTS, timeout=30.0)
        )
        self._ws_connect = ws_connect

    async def _download_pdf_bytes(
        self,
        client: httpx.AsyncClient,
        url: str,
        *,
        auth_cookie: str | None = None,
    ) -> bytes | None:
        client.cookies.clear()
        parsed_req = urlparse(url)
        req_headers: dict[str, str] = {}
        # Never send tr_session cookie anywhere except exact api.traderepublic.com
        if auth_cookie and (parsed_req.hostname or "").lower() == TR_API_HOST:
            req_headers["Cookie"] = f"tr_session={auth_cookie}"

        async def _stream_once(
            target_url: str, hdrs: dict[str, str]
        ) -> tuple[bytes | None, str | None]:
            async with client.stream("GET", target_url, headers=hdrs) as resp:
                if resp.status_code in {301, 302, 303, 307, 308}:
                    loc = resp.headers.get("location") or ""
                    return None, loc
                if not (200 <= resp.status_code < 300):
                    return None, None
                if (
                    (cl := resp.headers.get("content-length"))
                    and cl.isdigit()
                    and int(cl) > _MAX_PDF_BYTES
                ):
                    return None, None
                buf = bytearray()
                async for chunk in resp.aiter_bytes():
                    if len(buf) + len(chunk) > _MAX_PDF_BYTES:
                        return None, None
                    buf.extend(chunk)
                    if len(buf) >= 5 and not buf.startswith(b"%PDF-"):
                        return None, None
                return (bytes(buf) if buf.startswith(b"%PDF-") else None), None

        data, redirect_loc = await _stream_once(url, req_headers)
        if data is not None:
            return data
        if redirect_loc:
            try:
                redir_url = validate_https_url(redirect_loc, allow_query=True)
            except ValueError:
                return None
            redir_host = (urlparse(redir_url).hostname or "").lower()
            if redir_host in TR_DOCUMENT_HOSTS:
                client.cookies.clear()
                data2, _ = await _stream_once(redir_url, {})
                return data2
        return None

    async def _download_and_parse_detail_pdf(
        self,
        client: httpx.AsyncClient,
        detail: dict[str, Any] | None,
        *,
        timeline_item_id: str = "",
        title: str | None = None,
        event_date: date | None = None,
        parse_event: bool = True,
        timeline_source: str = "transactions",
        skipped_hosts: set[str] | None = None,
        skipped_actions: set[str] | None = None,
        max_docs: int | None = None,
    ) -> tuple[CanonicalBrokerageEvent | None, int, str | None]:
        """Download statement PDFs from allowlisted TR S3 hosts (GET-only, stateless)."""
        attempted = 0
        parsed_events: list[CanonicalBrokerageEvent] = []
        last_doc_key: str | None = None
        docs = _extract_detail_documents(
            detail, skipped_hosts=skipped_hosts, skipped_actions=skipped_actions
        )
        if max_docs is not None:
            docs = docs[: max(0, max_docs)]
        tr_session = str(self._load_config().get("tr_session") or "").strip() or None
        for url, doc_title, needs_auth in docs:
            attempted += 1
            try:
                raw = await asyncio.wait_for(
                    self._download_pdf_bytes(
                        client, url, auth_cookie=tr_session if needs_auth else None
                    ),
                    timeout=_MAX_PDF_DOWNLOAD_SECONDS,
                )
                if raw is None:
                    continue
                doc_key: str | None = None
                if self._doc_vault is not None:
                    fname = _build_vault_pdf_filename(
                        event_date=event_date,
                        doc_title=doc_title,
                        item_title=title,
                        timeline_item_id=timeline_item_id,
                    )
                    doc_key = self._doc_vault.put(
                        "trade_republic",
                        raw,
                        filename=fname,
                        content_type="application/pdf",
                        account_external_id=TR_DEPOT_ACCOUNT_ID,
                        metadata={
                            **({"timeline_item_id": timeline_item_id} if timeline_item_id else {}),
                            **({"title": title} if title else {}),
                            **({"doc_title": doc_title} if doc_title else {}),
                            **(
                                {"event_date": event_date.isoformat()}
                                if event_date is not None
                                else {}
                            ),
                            "timeline_source": timeline_source,
                        },
                    )
                    last_doc_key = doc_key
                if parse_event:
                    try:
                        parsed = await asyncio.to_thread(parse_trade_republic_pdf, raw)
                        if doc_key:
                            parsed = parsed.model_copy(update={"source_doc_key": doc_key})
                        parsed_events.append(parsed)
                    except ValueError:
                        pass
            except (httpx.HTTPError, TimeoutError):
                continue
        if parsed_events:
            combined = combine_trade_republic_pdf_events(parsed_events)
            return combined, attempted, combined.source_doc_key or last_doc_key
        return None, attempted, last_doc_key

    def _active_pending_2fa(self) -> dict[str, Any] | None:
        return load_fresh_vault_map(self._vault, TR_PENDING_2FA_NAMESPACE, TR_PENDING_2FA_TTL).get(
            "active"
        )

    def _load_config(self) -> dict[str, Any]:
        return dict(self._vault.get_json(TR_CONFIG_NAMESPACE) or {})

    def _mark_needs_reauth(self) -> None:
        if cfg := self._load_config():
            cfg["needs_reauth"] = True
            self._vault.set_json(TR_CONFIG_NAMESPACE, cfg)

    @contextlib.asynccontextmanager
    async def _ws_session(self) -> AsyncIterator[_ReadOnlyTRWebSocketSession]:
        try:
            cfg = self._load_config()
            tr_session = str(cfg.get("tr_session") or "").strip()
            if not cfg or cfg.get("needs_reauth") or not tr_session:
                raise TradeRepublicAuthRequiredError("Trade Republic session requires re-auth")
            async with _ReadOnlyTRWebSocketSession(
                tr_session=tr_session, ws_connect=self._ws_connect
            ) as ws:
                yield ws
        except TradeRepublicAuthRequiredError:
            self._mark_needs_reauth()
            raise

    def _v2_login_headers(self) -> dict[str, str]:
        cfg = self._load_config()
        device_id = str(cfg.get("stable_device_id") or "").strip()
        if not device_id:
            device_id = str(uuid4())
            cfg["stable_device_id"] = device_id
            self._vault.set_json(TR_CONFIG_NAMESPACE, cfg)
        offset = datetime.now().astimezone().utcoffset()
        device = {
            "stableDeviceId": device_id,
            "browser": "Chrome",
            "browserVersion": "146.0.0.0",
            "os": platform.system(),
            "osVersion": platform.release(),
            "timezone": time.tzname[0] if time.tzname else "Europe/Berlin",
            "timezoneOffset": -int(offset.total_seconds() // 60) if offset else -60,
            "screen": "1920x1080x24",
            "preferredLanguages": ["de"],
            "numberOfCores": os.cpu_count() or 1,
        }
        return {
            "User-Agent": _TR_USER_AGENT,
            "X-TR-Device-Info": base64.b64encode(json.dumps(device).encode()).decode(),
            "X-TR-App-Version": os.environ.get("HA_FINANCE_TR_APP_VERSION")
            or _TR_DEFAULT_APP_VERSION,
            "X-Tr-Platform": os.environ.get("HA_FINANCE_TR_PLATFORM") or _TR_WEB_PLATFORM,
            "Accept-Language": "de",
        }

    def get_ui_status(self) -> dict[str, Any]:
        """Return safe non-secret summary for the Dashboard and Re-Auth cards."""
        cfg, pending = self._load_config(), self._active_pending_2fa()
        phone = str(cfg.get("phone_number") or "")
        mode = str(cfg.get("mode") or ("on_demand" if cfg.get("last_synced_at") else ""))
        configured = bool(phone or mode == "on_demand" or cfg.get("tr_session"))
        has_session = bool(cfg.get("tr_session"))
        needs_reauth = (
            False
            if mode == "on_demand" and not has_session and not pending
            else (bool(cfg.get("needs_reauth", True)) or not has_session or bool(pending))
        )
        masked = "***" if len(phone) <= 6 else f"{phone[:3]}****{phone[-4:]}"
        return {
            "configured": configured,
            "has_phone": bool(phone),
            "connected": configured and has_session and not needs_reauth,
            "needs_reauth": configured and needs_reauth,
            "mode": mode,
            "depot_only": bool(cfg.get("depot_only", False)),
            "last_synced_at": str(cfg.get("last_synced_at") or ""),
            "phone_masked": masked if phone else "",
            "pending_2fa": (
                {
                    "countdown_in_seconds": int(pending.get("countdown_in_seconds") or 120),
                    "required_action": str(pending.get("required_action") or "APP_CONFIRMATION"),
                    "needs_authenticator": str(pending.get("required_action") or "")
                    == "AUTHENTICATOR_VERIFICATION",
                    "created_at": str(pending.get("created_at") or ""),
                }
                if pending
                else None
            ),
        }

    def clear_ephemeral_session(self, *, synced_ok: bool) -> None:
        """Wipe ephemeral tr_session from vault after on-demand sync (keeps phone & device ID)."""
        prev = self._load_config()
        kept: dict[str, Any] = {
            "mode": "on_demand",
            "depot_only": bool(prev.get("depot_only", False)),
        }
        for key in ("phone_number", "stable_device_id"):
            if prev.get(key):
                kept[key] = prev[key]
        if synced_ok:
            kept["last_synced_at"] = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
        elif prev.get("last_synced_at"):
            kept["last_synced_at"] = prev["last_synced_at"]
        self._vault.set_json(TR_CONFIG_NAMESPACE, kept)

    async def configure_and_start_login(
        self,
        phone_number: str,
        pin: str,
        *,
        depot_only: bool = False,
        lookback_days: int | None = None,
    ) -> dict[str, Any]:
        """Start Trade Republic v2 web login (mobile app push approval or authenticator)."""
        prev = self._load_config()
        phone = phone_number.strip() or str(prev.get("phone_number") or "").strip()
        clean_pin = pin.strip()
        if not _PHONE_RE.fullmatch(phone):
            raise TradeRepublicError("Phone number must be in E.164 format (e.g. +491701234567)")
        if not _FOUR_DIGITS_RE.fullmatch(clean_pin):
            raise TradeRepublicError("Trade Republic PIN must be exactly 4 digits")

        headers = self._v2_login_headers()
        try:
            async with self._http_client_factory() as client:
                resp = await client.post(
                    "/api/v2/auth/web/login",
                    json={"phoneNumber": phone, "pin": clean_pin},
                    headers=headers,
                )
                if not (200 <= resp.status_code < 300):
                    raise TradeRepublicError(_v2_error_message(resp, action="login"))
                try:
                    data = resp.json()
                except ValueError as exc:
                    raise TradeRepublicError("Trade Republic login returned invalid JSON") from exc
                if not isinstance(data, dict):
                    raise TradeRepublicError("Trade Republic login response must be a JSON object")

                process_id = str(data.get("processId") or "").strip()
                if not _PROCESS_ID_RE.fullmatch(process_id):
                    raise TradeRepublicError(
                        "Trade Republic login response missing valid processId"
                    )

                required_action = "APP_CONFIRMATION"
                proc_resp = await client.get(
                    f"/api/v2/auth/web/login/processes/{process_id}", headers=headers
                )
                if 200 <= proc_resp.status_code < 300:
                    try:
                        proc_json = proc_resp.json()
                        if isinstance(proc_json, dict) and proc_json.get("requiredAction"):
                            required_action = str(proc_json["requiredAction"])
                    except ValueError:
                        pass

                handshake_cookies = {
                    c.name: c.value for c in client.cookies.jar if c.name and c.value
                }
        except (TradeRepublicError, WriteMethodBlockedError):
            raise
        except httpx.HTTPError as exc:
            raise TradeRepublicError(f"TR login request failed ({type(exc).__name__})") from exc

        try:
            countdown = max(10, min(int(data.get("countdownInSeconds") or 120), 600))
        except (TypeError, ValueError):
            countdown = 120

        updated_cfg = self._load_config()
        updated_cfg["phone_number"] = phone
        updated_cfg["mode"] = "on_demand"
        updated_cfg["depot_only"] = bool(depot_only)
        self._vault.set_json(TR_CONFIG_NAMESPACE, updated_cfg)

        self._vault.set_json(
            TR_PENDING_2FA_NAMESPACE,
            {
                "active": {
                    "phone_number": phone,
                    "process_id": process_id,
                    "required_action": required_action,
                    "handshake_cookies": handshake_cookies,
                    "depot_only": bool(depot_only),
                    "lookback_days": lookback_days,
                    "countdown_in_seconds": countdown,
                    "created_at": datetime.now(UTC).isoformat(),
                }
            },
        )
        return {
            "status": "approval_required",
            "process_id": process_id,
            "required_action": required_action,
            "countdown_in_seconds": countdown,
        }

    def clear_pending_login(self) -> None:
        self._vault.set_json(TR_PENDING_2FA_NAMESPACE, {})

    async def complete_2fa(
        self,
        code: str | None = None,
        *,
        poll_timeout_seconds: float = 120.0,
        poll_interval_seconds: float = 2.0,
    ) -> dict[str, Any]:
        """Complete Trade Republic v2 push approval (or optional TOTP) and capture tr_session."""
        pending = self._active_pending_2fa()
        if not pending:
            raise TradeRepublicError("No active Trade Republic login found (or expired) — retry")
        process_id = str(pending.get("process_id") or "").strip()
        if not _PROCESS_ID_RE.fullmatch(process_id):
            raise TradeRepublicError("Stored login processId is invalid — start login again")

        needs_totp = str(pending.get("required_action") or "") == "AUTHENTICATOR_VERIFICATION"
        clean_code = (code or "").strip()
        if needs_totp and not _TOTP_CODE_RE.fullmatch(clean_code):
            raise TradeRepublicError("Enter the authenticator verification code from your app")

        auth_path = (
            f"/api/v2/auth/web/login/processes/{process_id}/authenticator-verification"
            if needs_totp
            else None
        )
        headers = self._v2_login_headers()
        raw_cookies = pending.get("handshake_cookies")
        handshake = raw_cookies if isinstance(raw_cookies, dict) else {}

        try:
            kwargs: dict[str, Any] = {"extra_2fa_path": auth_path} if auth_path else {}
            async with self._http_client_factory(**kwargs) as client:
                for ck, cv in handshake.items():
                    if isinstance(ck, str) and isinstance(cv, str):
                        client.cookies.set(ck, cv)

                if needs_totp and auth_path is not None:
                    v_resp = await client.post(
                        auth_path, json={"code": clean_code}, headers=headers
                    )
                    if not (200 <= v_resp.status_code < 300):
                        raise TradeRepublicError(_v2_error_message(v_resp, action="2FA"))

                deadline = time.monotonic() + max(poll_timeout_seconds, 0.0)
                while True:
                    p_resp = await client.get(
                        f"/api/v2/auth/web/login/processes/{process_id}", headers=headers
                    )
                    if not (200 <= p_resp.status_code < 300):
                        raise TradeRepublicError(_v2_error_message(p_resp, action="login"))
                    try:
                        proc = p_resp.json()
                    except ValueError as exc:
                        raise TradeRepublicError(
                            "Trade Republic login status returned invalid JSON"
                        ) from exc
                    st = str(proc.get("status") or "").upper() if isinstance(proc, dict) else ""
                    if st in {"CONFIRMED", "COMPLETED"}:
                        break
                    if st != "PENDING":
                        raise TradeRepublicError(f"Trade Republic login was not approved ({st})")
                    if time.monotonic() >= deadline:
                        raise TradeRepublicError(
                            "Still waiting for approval in the Trade Republic app — "
                            "tap Approve on your phone and click Confirm & Sync again"
                        )
                    await asyncio.sleep(poll_interval_seconds)

                tr_session = next(
                    (
                        c.value
                        for c in reversed(list(client.cookies.jar))
                        if c.name == "tr_session" and c.value
                    ),
                    None,
                )
                if not tr_session:
                    s_resp = await client.get("/api/v1/auth/web/session", headers=headers)
                    if 200 <= s_resp.status_code < 300:
                        tr_session = next(
                            (
                                c.value
                                for c in reversed(list(client.cookies.jar))
                                if c.name == "tr_session" and c.value
                            ),
                            None,
                        )
        except (TradeRepublicError, WriteMethodBlockedError):
            raise
        except httpx.HTTPError as exc:
            raise TradeRepublicError(
                f"TR login confirmation failed ({type(exc).__name__})"
            ) from exc

        if not tr_session:
            raise TradeRepublicError("Trade Republic login did not issue a tr_session cookie")

        prev = self._load_config()
        phone = str(pending.get("phone_number") or prev.get("phone_number") or "").strip()
        self._vault.set_json(
            TR_CONFIG_NAMESPACE,
            {
                **(
                    {"stable_device_id": prev["stable_device_id"]}
                    if prev.get("stable_device_id")
                    else {}
                ),
                **(
                    {"last_synced_at": prev["last_synced_at"]} if prev.get("last_synced_at") else {}
                ),
                "phone_number": phone,
                "mode": "on_demand",
                "depot_only": bool(pending.get("depot_only", prev.get("depot_only", False))),
                "tr_session": tr_session,
                "needs_reauth": False,
                "session_updated_at": datetime.now(UTC).isoformat(),
            },
        )
        self._vault.set_json(TR_PENDING_2FA_NAMESPACE, {})
        return {
            "status": "connected",
            "lookback_days": pending.get("lookback_days"),
        }

    async def disconnect(self) -> bool:
        """Clear all Trade Republic session cookies and pending 2FA from vault."""
        had_any = bool(self._load_config()) or bool(self._vault.get_json(TR_PENDING_2FA_NAMESPACE))
        self._vault.set_json(TR_CONFIG_NAMESPACE, {})
        self._vault.set_json(TR_PENDING_2FA_NAMESPACE, {})
        return had_any

    async def auth_status(self) -> list[AuthStatus]:
        pending, cfg = self._active_pending_2fa(), self._load_config()
        if pending:
            state, msg = AuthState.AUTH_REQUIRED, "2FA code required — enter code in Ingress UI"
        elif not cfg:
            state, msg = AuthState.NOT_CONFIGURED, "Not configured"
        elif cfg.get("mode") == "on_demand" and not cfg.get("tr_session"):
            last = str(cfg.get("last_synced_at") or "")
            msg = f"On-demand Depot sync (last: {last})" if last else "On-demand Depot sync"
            state = AuthState.NOT_CONFIGURED
        elif cfg.get("needs_reauth") or not cfg.get("tr_session"):
            state, msg = AuthState.AUTH_REQUIRED, "Session expired — re-authenticate in Ingress UI"
        else:
            state, msg = AuthState.OK, "Connected (read-only WebSocket)"
        return [
            AuthStatus(
                provider=self.provider_name,
                account_label="trade_republic",
                state=state,
                message=msg,
            )
        ]

    async def fetch_accounts(self) -> list[CanonicalAccount]:
        cfg = self._load_config()
        if not cfg or cfg.get("needs_reauth") or not cfg.get("tr_session"):
            return []
        depot = _tr_account(TR_DEPOT_ACCOUNT_ID, "trade_republic_depot", AccountType.BROKERAGE)
        if cfg.get("depot_only"):
            return [depot]
        return [
            _tr_account(TR_CASH_ACCOUNT_ID, "trade_republic_cash", AccountType.CHECKING),
            depot,
        ]

    async def fetch_balances(self) -> list[BalanceSnapshot]:
        if self._load_config().get("depot_only"):
            return []
        async with self._ws_session() as ws:
            data = await ws.subscribe_once({"type": "cash"})

        raw = (
            data["cash"]
            if isinstance(data, dict) and isinstance(data.get("cash"), list)
            else (data if isinstance(data, list) else ([data] if isinstance(data, dict) else []))
        )
        captured_at = datetime.now(UTC)
        snapshots: list[BalanceSnapshot] = []
        for entry in (x for x in raw if isinstance(x, dict)):
            if (amt := parse_finite_decimal(entry.get("amount"))) is None:
                continue
            avail = parse_finite_decimal(entry.get("availableCash"))
            snapshots.append(
                BalanceSnapshot(
                    captured_at=captured_at,
                    account_external_id=TR_CASH_ACCOUNT_ID,
                    balance=_round_money(amt),
                    available_balance=_round_money(avail) if avail is not None else None,
                    currency=str(entry.get("currencyId") or entry.get("currency") or "EUR").upper()[
                        :3
                    ],
                    source="trade_republic_ws",
                )
            )
        return snapshots

    async def fetch_positions(self) -> list[PositionSnapshot]:
        async with self._ws_session() as ws:
            sec_acc_no: str | None = None
            try:
                pairs = await ws.subscribe_once({"type": "accountPairs"})
                if isinstance(pairs, dict) and isinstance(pairs.get("accounts"), list):
                    for acct in pairs["accounts"]:
                        if isinstance(acct, dict) and acct.get("securitiesAccountNumber"):
                            sec_acc_no = str(acct["securitiesAccountNumber"]).strip()
                            break
            except TradeRepublicAuthRequiredError:
                raise
            except TradeRepublicError:
                sec_acc_no = None

            payload: dict[str, str] = {"type": "compactPortfolioByType"}
            if sec_acc_no:
                payload["secAccNo"] = sec_acc_no
            try:
                data: Any = await ws.subscribe_once(payload)
            except TradeRepublicAuthRequiredError:
                raise
            except TradeRepublicError:
                data = None
            if not data:
                data = await ws.subscribe_once({"type": "compactPortfolio"})

        raw_positions: list[dict[str, Any]] = []
        if isinstance(data, dict):
            if isinstance(data.get("categories"), list):
                raw_positions = [
                    p
                    for cat in data["categories"]
                    if isinstance(cat, dict) and isinstance(cat.get("positions"), list)
                    for p in cat["positions"]
                    if isinstance(p, dict)
                ]
            elif isinstance(data.get("positions"), list):
                raw_positions = [p for p in data["positions"] if isinstance(p, dict)]

        captured_at = datetime.now(UTC)
        snapshots: list[PositionSnapshot] = []
        for pos in raw_positions:
            isin = str(pos.get("instrumentId") or pos.get("isin") or "").strip().upper()
            qty = parse_finite_decimal(
                pos.get("netSize") if pos.get("netSize") is not None else pos.get("quantity")
            )
            if not isin or qty is None or qty <= 0:
                continue
            avg_buy_in = parse_finite_decimal(pos.get("averageBuyIn"))
            unit_price = parse_finite_decimal(pos.get("price") or pos.get("unitPrice"))
            mkt = parse_finite_decimal(pos.get("netValue") or pos.get("marketValue"))
            if mkt is None and unit_price is not None:
                mkt = unit_price * qty
            snapshots.append(
                PositionSnapshot(
                    captured_at=captured_at,
                    account_external_id=TR_DEPOT_ACCOUNT_ID,
                    security_key=isin,
                    isin=isin,
                    name=str(pos.get("name") or pos.get("shortName") or isin).strip(),
                    quantity=qty.quantize(Decimal("0.00000001"), rounding=ROUND_HALF_UP),
                    unit_price=(
                        unit_price.quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)
                        if unit_price is not None
                        else None
                    ),
                    market_value=_round_money(mkt) if mkt is not None else None,
                    cost_basis=_round_money(avg_buy_in * qty) if avg_buy_in is not None else None,
                    currency=str(pos.get("currencyId") or pos.get("currency") or "EUR").upper()[:3],
                    source="trade_republic_ws",
                )
            )
        return snapshots

    async def _fetch_timeline_items(
        self,
        ws: _ReadOnlyTRWebSocketSession,
        *,
        date_from: date,
        date_to: date,
        topic: str = "timelineTransactions",
    ) -> list[tuple[datetime, dict[str, Any]]]:
        collected: list[tuple[datetime, dict[str, Any]]] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()

        for _ in range(_MAX_TIMELINE_PAGES):
            payload = {"type": topic, **({"after": cursor} if cursor else {})}
            page = await ws.subscribe_once(payload)
            if (
                not isinstance(page, dict)
                or not isinstance(page.get("items"), list)
                or not page["items"]
            ):
                break

            reached_older = False
            for item in page["items"]:
                if (
                    not isinstance(item, dict)
                    or str(item.get("status") or "").upper() in _SKIP_TX_STATUSES
                ):
                    continue
                if (ts := _parse_tr_timestamp(item.get("timestamp"))) is None:
                    continue
                if ts.date() < date_from:
                    reached_older = True
                elif ts.date() <= date_to:
                    collected.append((ts, item))

            cursors = page.get("cursors")
            next_cursor = cursors.get("after") if isinstance(cursors, dict) else page.get("after")
            if reached_older or not next_cursor or str(next_cursor) in seen_cursors:
                break
            cursor = str(next_cursor)
            seen_cursors.add(cursor)
        return collected

    async def fetch_transactions(
        self, *, account_external_id: str, date_from: date, date_to: date
    ) -> list[CanonicalTransaction]:
        if account_external_id != TR_CASH_ACCOUNT_ID:
            return []
        async with self._ws_session() as ws:
            items = await self._fetch_timeline_items(ws, date_from=date_from, date_to=date_to)

        txs: list[CanonicalTransaction] = []
        for ts, item in items:
            amt, ccy = _extract_item_amount(item)
            if amt is None or amt == 0:
                continue
            title, subtitle = (
                str(item.get("title") or "").strip(),
                str(item.get("subtitle") or "").strip(),
            )
            desc = f"{title} — {subtitle}" if (title and subtitle) else (title or subtitle)
            item_id, quantized = _clean_item_id(item.get("id")), _round_money(amt)
            dedup_key = compute_tx_dedup_key(
                provider=self.provider_name,
                account_external_id=TR_CASH_ACCOUNT_ID,
                provider_tx_id=item_id or None,
                booked_date=ts.date().isoformat(),
                amount=quantized,
                currency=ccy,
                description=desc,
                counterparty=title or None,
            )
            txs.append(
                CanonicalTransaction(
                    provider=self.provider_name,
                    account_external_id=TR_CASH_ACCOUNT_ID,
                    booked_at=ts,
                    value_date=ts.date(),
                    amount=quantized,
                    currency=ccy,
                    status=TransactionStatus.BOOKED,
                    counterparty_name=title or None,
                    description=desc,
                    merchant_raw=title or None,
                    dedup_key=dedup_key,
                    raw_external_id=item_id or dedup_key,
                    raw_payload=_minimal_timeline_payload(item),
                )
            )
        return txs

    async def fetch_brokerage_events(
        self, *, account_external_id: str, date_from: date, date_to: date
    ) -> list[CanonicalBrokerageEvent]:
        if account_external_id != TR_DEPOT_ACCOUNT_ID:
            return []

        events: list[CanonicalBrokerageEvent] = []
        pdf_budget = _MAX_PDFS_PER_SYNC
        seen_detail_ids: set[str] = set()
        skipped_hosts: set[str] = set()
        skipped_actions: set[str] = set()
        tx_pdfs_attempted = 0
        tx_pdfs_parsed = 0
        activity_pdfs_attempted = 0
        async with self._ws_session() as ws, self._doc_http_client_factory() as doc_client:
            for ts, item in await self._fetch_timeline_items(
                ws, date_from=date_from, date_to=date_to
            ):
                if (ev_type := _classify_timeline_brokerage_event(item)) is None:
                    continue
                item_id = _clean_item_id(item.get("id"))
                if item_id:
                    seen_detail_ids.add(item_id)
                title = str(item.get("title") or "").strip()[:200] or None

                detail: dict[str, Any] | None = None
                if item_id:
                    try:
                        raw_detail = await ws.subscribe_once(
                            {"type": "timelineDetailV2", "id": item_id}
                        )
                        if isinstance(raw_detail, dict):
                            detail = raw_detail
                    except TradeRepublicAuthRequiredError:
                        raise
                    except TradeRepublicError:
                        detail = None

                ev: CanonicalBrokerageEvent | None = None
                payload_source: str | None = None
                archived_doc_key: str | None = None
                if pdf_budget > 0:
                    ev, used, archived_doc_key = await self._download_and_parse_detail_pdf(
                        doc_client,
                        detail,
                        timeline_item_id=item_id,
                        title=title,
                        event_date=ts.date(),
                        parse_event=True,
                        timeline_source="transactions",
                        skipped_hosts=skipped_hosts,
                        skipped_actions=skipped_actions,
                        max_docs=pdf_budget,
                    )
                    pdf_budget -= used
                    tx_pdfs_attempted += used
                    if ev is not None:
                        payload_source = "trade_republic_api_pdf"
                        tx_pdfs_parsed += 1

                if ev is None:
                    amt, ccy = _extract_item_amount(item)
                    enriched = _parse_detail_v2_fields(detail)
                    isin = enriched["isin"] or (
                        str(item["isin"]).upper() if item.get("isin") else None
                    )
                    if not isin and (im := _ISIN_RE.search(json.dumps(item, default=str))):
                        isin = im.group(1)
                    net_amt = _round_money(amt) if amt is not None else None
                    gross_amt = (
                        _round_money(enriched["gross_amount"])
                        if enriched["gross_amount"] is not None
                        else (abs(net_amt) if net_amt is not None else None)
                    )
                    fees = _round_money(enriched["fees"]) if enriched["fees"] is not None else None
                    fallback_key = compute_tx_dedup_key(
                        provider=self.provider_name,
                        account_external_id=TR_DEPOT_ACCOUNT_ID,
                        provider_tx_id=None,
                        booked_date=ts.date().isoformat(),
                        amount=net_amt or Decimal("0"),
                        currency=ccy,
                        description=f"{ev_type.value}:{title or ''}",
                        counterparty=isin,
                    )
                    ev = CanonicalBrokerageEvent(
                        provider=self.provider_name,
                        account_external_id=TR_DEPOT_ACCOUNT_ID,
                        event_type=ev_type,
                        isin=isin,
                        name=title,
                        quantity=enriched["quantity"],
                        unit_price=enriched["unit_price"],
                        gross_amount=gross_amt,
                        net_amount=net_amt,
                        fees=fees,
                        trade_currency=ccy,
                        settlement_currency=ccy,
                        trade_date=ts.date(),
                        tax_year=ts.date().year,
                        dedup_key=fallback_key,
                        raw_external_id=fallback_key,
                        tax_lines=enriched["tax_lines"],
                    )

                dedup_key = f"tr:ws:{item_id}" if item_id else ev.dedup_key
                events.append(
                    ev.model_copy(
                        update={
                            "name": title or ev.name,
                            "dedup_key": dedup_key,
                            "raw_external_id": item_id or ev.raw_external_id,
                            "source_doc_key": ev.source_doc_key or archived_doc_key,
                            "raw_payload": _minimal_timeline_payload(
                                item,
                                source=payload_source,
                                isin=ev.isin,
                                quantity=ev.quantity,
                                unit_price=ev.unit_price,
                                fees=ev.fees,
                                gross_amount=ev.gross_amount,
                            ),
                        }
                    )
                )

            # Archive Postbox / activity log PDFs (tax reports, quarterly depot/account statements)
            if self._doc_vault is not None and pdf_budget > 0:
                try:
                    activity_items = await self._fetch_timeline_items(
                        ws,
                        date_from=date_from,
                        date_to=date_to,
                        topic="timelineActivityLog",
                    )
                except TradeRepublicAuthRequiredError:
                    raise
                except TradeRepublicError as exc:
                    logger.warning("TR timelineActivityLog fetch skipped (%s)", type(exc).__name__)
                    activity_items = []

                for ts, item in activity_items:
                    if pdf_budget <= 0:
                        break
                    item_id = _clean_item_id(item.get("id"))
                    if not item_id or item_id in seen_detail_ids:
                        continue
                    seen_detail_ids.add(item_id)
                    title = str(item.get("title") or "").strip()[:200] or None
                    try:
                        raw_detail = await ws.subscribe_once(
                            {"type": "timelineDetailV2", "id": item_id}
                        )
                    except TradeRepublicAuthRequiredError:
                        raise
                    except TradeRepublicError:
                        continue
                    if not isinstance(raw_detail, dict):
                        continue
                    ev_act, used, act_doc_key = await self._download_and_parse_detail_pdf(
                        doc_client,
                        raw_detail,
                        timeline_item_id=item_id,
                        title=title,
                        event_date=ts.date(),
                        parse_event=True,
                        timeline_source="activity_log",
                        skipped_hosts=skipped_hosts,
                        skipped_actions=skipped_actions,
                        max_docs=pdf_budget,
                    )
                    pdf_budget -= used
                    activity_pdfs_attempted += used
                    if (
                        ev_act is not None
                        and ev_act.event_type == BrokerageEventType.VORABPAUSCHALE
                    ):
                        events.append(
                            ev_act.model_copy(
                                update={
                                    "name": ev_act.name or title,
                                    "dedup_key": f"tr:ws:{item_id}",
                                    "raw_external_id": item_id,
                                    "source_doc_key": ev_act.source_doc_key or act_doc_key,
                                    "raw_payload": _minimal_timeline_payload(
                                        item,
                                        source="trade_republic_api_pdf",
                                        isin=ev_act.isin,
                                        gross_amount=ev_act.gross_amount,
                                    ),
                                }
                            )
                        )

        logger.info(
            "TR brokerage sync finished: events=%d, tx_pdfs=%d (parsed=%d), "
            "activity_pdfs=%d, skipped_hosts=%s, skipped_actions=%s",
            len(events),
            tx_pdfs_attempted,
            tx_pdfs_parsed,
            activity_pdfs_attempted,
            sorted(skipped_hosts),
            sorted(skipped_actions),
        )
        return events
