"""Strictly read-only Charles Schwab (schwab.com) brokerage & cash connector."""

from __future__ import annotations

import asyncio
import base64
import math
import re
import secrets
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from typing import Any
from urllib.parse import urlencode, urlparse

import httpx

from app.connectors.base import (
    ConnectorAuthRequiredError,
    ConnectorError,
    extract_oauth_code_and_state,
    latest_pending_oauth,
    load_fresh_vault_map,
    parse_finite_decimal,
    parse_iso_utc,
    readonly_http_client,
    validate_https_url,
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
)
from app.security.vault import SecretVault

SCHWAB_API_BASE = "https://api.schwabapi.com"
SCHWAB_AUTH_URL = "https://api.schwabapi.com/v1/oauth/authorize"
SCHWAB_TOKEN_PATH = "/v1/oauth/token"  # noqa: S105
SCHWAB_DEFAULT_REDIRECT_URL = "https://127.0.0.1/schwab-callback"

SCHWAB_CLIENT_NAMESPACE = "schwab_oauth_client"
SCHWAB_SESSION_NAMESPACE = "schwab_session"
SCHWAB_PENDING_NAMESPACE = "schwab_pending_auth"

_PENDING_STATE_TTL = timedelta(minutes=30)
_REFRESH_TOKEN_VALID_DAYS = 7
_EXPIRING_SOON_DAYS = 2
_TX_MAX_WINDOW_DAYS = 60

_ACCT_HASH_RE = re.compile(r"\A[A-Za-z0-9_-]{1,128}\Z")
_TX_RAW_PAYLOAD_FIELDS = (
    "activityId",
    "time",
    "type",
    "status",
    "tradeDate",
    "settlementDate",
    "netAmount",
    "description",
)
_TAX_TYPES = frozenset({"FOREIGN_TAX_WITHHELD", "TAX_WITHHELD", "BACKUP_WITHHOLDING"})
_CASH_TYPES = frozenset(
    {"ELECTRONIC_FUND", "CASH_RECEIPT", "CASH_DISBURSEMENT", "WIRE_IN", "WIRE_OUT"}
)
_QTY_EVENTS = frozenset(
    {
        BrokerageEventType.BUY,
        BrokerageEventType.SELL,
        BrokerageEventType.TRANSFER_IN,
        BrokerageEventType.TRANSFER_OUT,
        BrokerageEventType.SPLIT,
        BrokerageEventType.SPINOFF,
        BrokerageEventType.MERGER,
    }
)


class SchwabConnectorError(ConnectorError):
    """Raised on Schwab OAuth configuration, flow validation, or read-only API errors."""


_parse_utc = parse_iso_utc


def _parse_date(raw: object) -> date | None:
    dt = parse_iso_utc(raw)
    return dt.date() if dt is not None else None


def _decode_json(resp: httpx.Response, label: str) -> Any:
    try:
        return resp.json()
    except ValueError as exc:
        raise SchwabConnectorError(f"Schwab {label} returned invalid JSON") from exc


def _safe_tx_payload(tx: dict[str, Any]) -> dict[str, Any]:
    return {k: tx[k] for k in _TX_RAW_PAYLOAD_FIELDS if k in tx}


class SchwabConnector:
    """Strictly read-only Charles Schwab brokerage & cash connector (Trader API v1)."""

    provider_name = "schwab"
    VAULT_NAMESPACES = (
        SCHWAB_CLIENT_NAMESPACE,
        SCHWAB_SESSION_NAMESPACE,
        SCHWAB_PENDING_NAMESPACE,
    )

    def __init__(self, vault: SecretVault) -> None:
        self._vault = vault
        self._token_lock = asyncio.Lock()

    def _http(self) -> httpx.AsyncClient:
        # POST is strictly restricted to /v1/oauth/token; /orders and all mutations are blocked.
        return readonly_http_client(
            base_url=SCHWAB_API_BASE, allowed_post_urls=(SCHWAB_TOKEN_PATH,)
        )

    def configure_oauth_client(
        self, *, app_key: str, app_secret: str, redirect_url: str = SCHWAB_DEFAULT_REDIRECT_URL
    ) -> None:
        key, secret, redir = app_key.strip(), app_secret.strip(), redirect_url.strip()
        if not key or not secret:
            raise SchwabConnectorError("Schwab App Key and App Secret are required")
        if ":" in key or any(c.isspace() or not c.isprintable() for c in key):
            raise SchwabConnectorError(
                "Schwab App Key must not contain ':', whitespace, or control characters"
            )
        if any(not c.isprintable() for c in secret):
            raise SchwabConnectorError("Schwab App Secret must not contain control characters")
        try:
            redir = validate_https_url(redir, allow_query=False, max_len=512)
        except ValueError as exc:
            raise SchwabConnectorError(
                "Schwab redirect URL must be a valid https:// URL without "
                "credentials, query, or fragment"
            ) from exc
        self._vault.set_json(
            SCHWAB_CLIENT_NAMESPACE, {"app_key": key, "app_secret": secret, "redirect_url": redir}
        )

    def get_oauth_client(self) -> dict[str, Any] | None:
        cfg = self._vault.get_json(SCHWAB_CLIENT_NAMESPACE)
        return cfg if (cfg and cfg.get("app_key") and cfg.get("app_secret")) else None

    def _mark_needs_reauth(self, reason: str) -> None:
        session = self._vault.get_json(SCHWAB_SESSION_NAMESPACE) or {}
        if session:
            session.update({"needs_reauth": True, "reauth_reason": reason})
            self._vault.set_json(SCHWAB_SESSION_NAMESPACE, session)

    def _save_session(self, tok: Any, *, existing: dict[str, Any] | None = None) -> dict[str, Any]:
        if not isinstance(tok, dict):
            raise SchwabConnectorError("Schwab token response must be a JSON object")
        access_tok = str(tok.get("access_token") or "")
        refresh_tok = str(tok.get("refresh_token") or (existing or {}).get("refresh_token") or "")
        if not access_tok or not refresh_tok:
            raise SchwabConnectorError("Schwab token response missing access_token/refresh_token")
        raw_exp = tok.get("expires_in", 1800)
        if isinstance(raw_exp, bool) or raw_exp is None:
            exp_in = 1800
        else:
            try:
                exp_in = int(raw_exp)
            except (TypeError, ValueError):
                exp_in = 1800
        exp_sec = min(max(exp_in - 60, 30), 86400)
        now = datetime.now(UTC)
        # Schwab's 7-day refresh token is non-sliding; preserve refresh_expires_at on refresh.
        session = {
            "access_token": access_tok,
            "refresh_token": refresh_tok,
            "expires_at": (now + timedelta(seconds=exp_sec)).isoformat(),
            "refresh_expires_at": (
                str(existing["refresh_expires_at"])
                if existing and existing.get("refresh_expires_at")
                else (now + timedelta(days=_REFRESH_TOKEN_VALID_DAYS)).isoformat()
            ),
            "connected_at": (
                str(existing["connected_at"])
                if existing and existing.get("connected_at")
                else now.isoformat()
            ),
            "needs_reauth": False,
            "reauth_reason": None,
        }
        self._vault.set_json(SCHWAB_SESSION_NAMESPACE, session)
        return session

    async def _post_token(self, cfg: dict[str, Any], data: dict[str, str]) -> httpx.Response:
        basic = base64.b64encode(f"{cfg['app_key']}:{cfg['app_secret']}".encode()).decode("ascii")
        try:
            async with self._http() as client:
                return await client.post(
                    SCHWAB_TOKEN_PATH,
                    headers={"Authorization": f"Basic {basic}", "Accept": "application/json"},
                    data=data,
                )
        except httpx.HTTPError as exc:
            raise SchwabConnectorError(
                f"Schwab token request failed ({type(exc).__name__})"
            ) from exc

    def start_authorization(self) -> dict[str, str]:
        cfg = self.get_oauth_client()
        if not cfg:
            raise SchwabConnectorError("Configure Schwab App Key and App Secret first")
        state = secrets.token_urlsafe(24)
        qs = urlencode(
            {
                "client_id": cfg["app_key"],
                "redirect_uri": cfg["redirect_url"],
                "response_type": "code",
                "state": state,
            }
        )
        url = f"{SCHWAB_AUTH_URL}?{qs}"
        pending = load_fresh_vault_map(self._vault, SCHWAB_PENDING_NAMESPACE, _PENDING_STATE_TTL)
        pending[state] = {"created_at": datetime.now(UTC).isoformat(), "url": url}
        self._vault.set_json(SCHWAB_PENDING_NAMESPACE, pending)
        return {"url": url, "state": state}

    def get_pending_auth(self) -> str | None:
        """Return the latest unexpired https:// Schwab authorize URL for UI rendering."""
        latest = latest_pending_oauth(self._vault, SCHWAB_PENDING_NAMESPACE, _PENDING_STATE_TTL)
        return str(latest["url"]) if latest else None

    async def complete_authorization(self, callback_input: str) -> dict[str, Any]:
        cfg = self.get_oauth_client()
        if not cfg:
            raise SchwabConnectorError("Schwab OAuth client is not configured")
        try:
            code, state, was_url = extract_oauth_code_and_state(callback_input)
        except ValueError as exc:
            raise SchwabConnectorError(str(exc)) from exc
        if not was_url:
            raise SchwabConnectorError(
                "Paste the full Schwab callback URL (raw authorization codes are not accepted)"
            )
        if not state:
            raise SchwabConnectorError("Schwab callback URL is missing required 'state' parameter")
        cb = urlparse(callback_input.strip())
        expected = urlparse(str(cfg["redirect_url"]))
        if (
            cb.scheme.lower() != expected.scheme.lower()
            or cb.netloc.lower() != expected.netloc.lower()
            or (cb.path or "/") != (expected.path or "/")
        ):
            raise SchwabConnectorError("Schwab callback URL does not match configured redirect URL")

        pending = load_fresh_vault_map(self._vault, SCHWAB_PENDING_NAMESPACE, _PENDING_STATE_TTL)
        if state not in pending:
            raise SchwabConnectorError("Schwab OAuth state mismatch or expired flow")
        pending.pop(state)
        self._vault.set_json(SCHWAB_PENDING_NAMESPACE, pending)

        resp = await self._post_token(
            cfg,
            {"grant_type": "authorization_code", "code": code, "redirect_uri": cfg["redirect_url"]},
        )
        if not (200 <= resp.status_code < 300):
            raise SchwabConnectorError(f"Schwab token exchange failed ({resp.status_code})")
        tok = _decode_json(resp, "token exchange")
        async with self._token_lock:
            saved = self._save_session(tok)
            self._vault.set_json(SCHWAB_PENDING_NAMESPACE, {})
        return {
            "connected_at": saved["connected_at"],
            "refresh_expires_at": saved["refresh_expires_at"],
        }

    async def disconnect(self) -> bool:
        """Clear stored Schwab OAuth session and pending flows from /data/vault."""
        async with self._token_lock:
            session = self._vault.get_json(SCHWAB_SESSION_NAMESPACE) or {}
            had = bool(session.get("refresh_token") or session.get("access_token"))
            self._vault.set_json(SCHWAB_SESSION_NAMESPACE, {})
            self._vault.set_json(SCHWAB_PENDING_NAMESPACE, {})
            return had

    def session_status(self) -> AuthStatus:
        """Return non-sensitive session status (days_remaining is not None iff a session exists)."""
        if not self.get_oauth_client():
            return AuthStatus(
                provider=self.provider_name,
                state=AuthState.NOT_CONFIGURED,
                message="Schwab OAuth App Key/Secret not configured",
            )
        session = self._vault.get_json(SCHWAB_SESSION_NAMESPACE) or {}
        if not session.get("refresh_token"):
            return AuthStatus(
                provider=self.provider_name,
                state=AuthState.AUTH_REQUIRED,
                message="Schwab account not connected",
            )
        refresh_exp = _parse_utc(session.get("refresh_expires_at"))
        delta = (refresh_exp - datetime.now(UTC)).total_seconds() if refresh_exp else -1.0
        days = max(0, math.ceil(delta / 86400)) if delta > 0 else 0
        if session.get("needs_reauth") or refresh_exp is None or days <= 0:
            msg = str(session.get("reauth_reason") or "Schwab 7-day refresh token expired")
            state = AuthState.AUTH_REQUIRED
        elif days <= _EXPIRING_SOON_DAYS:
            msg = f"Schwab refresh token expires in {days} day(s) — re-authorize soon"
            state = AuthState.EXPIRING_SOON
        else:
            msg = f"Connected (refresh token valid for {days} day(s))"
            state = AuthState.OK
        return AuthStatus(
            provider=self.provider_name,
            state=state,
            valid_until=refresh_exp,
            days_remaining=days,
            message=msg,
        )

    async def auth_status(self) -> list[AuthStatus]:
        return [self.session_status()]

    async def _get_access_token(self) -> str:
        async with self._token_lock:
            cfg = self.get_oauth_client()
            session = self._vault.get_json(SCHWAB_SESSION_NAMESPACE) or {}
            if not cfg or not session.get("refresh_token"):
                raise ConnectorAuthRequiredError("Schwab account is not connected")
            if session.get("needs_reauth"):
                raise ConnectorAuthRequiredError(
                    str(session.get("reauth_reason") or "Schwab re-authorization required")
                )
            now = datetime.now(UTC)
            refresh_exp = _parse_utc(session.get("refresh_expires_at"))
            if refresh_exp is None or refresh_exp <= now:
                self._mark_needs_reauth("Schwab 7-day refresh token expired")
                raise ConnectorAuthRequiredError("Schwab 7-day refresh token expired")

            expires_at = _parse_utc(session.get("expires_at"))
            if expires_at is not None and now < expires_at and session.get("access_token"):
                return str(session["access_token"])

            resp = await self._post_token(
                cfg, {"grant_type": "refresh_token", "refresh_token": str(session["refresh_token"])}
            )
            if resp.status_code in {400, 401, 403}:
                reason = f"Schwab token refresh rejected ({resp.status_code})"
                self._mark_needs_reauth(reason)
                raise ConnectorAuthRequiredError(reason)
            if not (200 <= resp.status_code < 300):
                raise SchwabConnectorError(f"Schwab token refresh failed ({resp.status_code})")

            tok = _decode_json(resp, "token refresh")
            saved = self._save_session(tok, existing=session)
            return str(saved["access_token"])

    async def _api_get(self, path: str, *, params: dict[str, Any] | None = None) -> Any:
        token = await self._get_access_token()
        try:
            async with self._http() as client:
                resp = await client.get(
                    path,
                    headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                    params=params,
                )
        except httpx.HTTPError as exc:
            raise SchwabConnectorError(f"Schwab API request failed ({type(exc).__name__})") from exc
        if resp.status_code in {401, 403}:
            reason = f"Schwab API rejected access token ({resp.status_code})"
            async with self._token_lock:
                self._mark_needs_reauth(reason)
            raise ConnectorAuthRequiredError(reason)
        if not (200 <= resp.status_code < 300):
            raise SchwabConnectorError(f"Schwab API request failed ({resp.status_code})")
        return _decode_json(resp, "API")

    async def _accounts_with_hashes(
        self, *, include_positions: bool = False
    ) -> list[tuple[str, dict[str, Any]]]:
        raw_hashes = await self._api_get("/trader/v1/accounts/accountNumbers")
        if not isinstance(raw_hashes, list):
            raise SchwabConnectorError("Unexpected Schwab accountNumbers response format")
        num_to_hash = {
            str(e["accountNumber"]).strip(): str(e["hashValue"]).strip()
            for e in raw_hashes
            if isinstance(e, dict) and e.get("accountNumber") and e.get("hashValue")
        }
        raw_accts = await self._api_get(
            "/trader/v1/accounts", params={"fields": "positions"} if include_positions else None
        )
        if not isinstance(raw_accts, list):
            raise SchwabConnectorError("Unexpected Schwab accounts response format")
        out: list[tuple[str, dict[str, Any]]] = []
        for item in raw_accts:
            sec = item.get("securitiesAccount") if isinstance(item, dict) else None
            if isinstance(sec, dict) and (
                h := num_to_hash.get(str(sec.get("accountNumber") or "").strip())
            ):
                out.append((h, sec))
        return out

    async def fetch_accounts(self) -> list[CanonicalAccount]:
        accounts: list[CanonicalAccount] = []
        for h, sec in await self._accounts_with_hashes():
            acct_num = str(sec.get("accountNumber") or "").strip()
            last4 = acct_num[-4:] if len(acct_num) >= 4 else acct_num
            raw_type = str(sec.get("type") or "Brokerage").strip()
            pretty = raw_type.replace("_", " ").title()
            accounts.append(
                CanonicalAccount(
                    provider=self.provider_name,
                    institution_name="Charles Schwab",
                    institution_country="US",
                    external_id=f"schwab:{h}",
                    alias=f"Schwab {pretty} ({last4})" if last4 else f"Schwab {pretty}",
                    account_type=AccountType.BROKERAGE,
                    currency="USD",
                    metadata={"account_last4": last4, "schwab_type": raw_type},
                )
            )
        return accounts

    async def fetch_balances(self) -> list[BalanceSnapshot]:
        now = datetime.now(UTC)
        snaps: list[BalanceSnapshot] = []
        for h, sec in await self._accounts_with_hashes():
            bal = sec.get("currentBalances") or sec.get("initialBalances") or {}
            cash = parse_finite_decimal(bal.get("cashBalance"))
            if cash is None:
                cash = parse_finite_decimal(bal.get("availableFunds")) or Decimal("0")
            avail = parse_finite_decimal(bal.get("availableFunds")) or parse_finite_decimal(
                bal.get("cashAvailableForTrading")
            )
            snaps.append(
                BalanceSnapshot(
                    captured_at=now,
                    account_external_id=f"schwab:{h}",
                    balance=cash,
                    available_balance=avail,
                    currency="USD",
                    source="schwab_api",
                )
            )
        return snaps

    async def fetch_positions(self) -> list[PositionSnapshot]:
        now = datetime.now(UTC)
        snaps: list[PositionSnapshot] = []
        for h, sec in await self._accounts_with_hashes(include_positions=True):
            for pos in sec.get("positions") or []:
                instr = pos.get("instrument") or {}
                sym = str(instr.get("symbol") or "").strip() or None
                cusip = str(instr.get("cusip") or "").strip() or None
                sec_key = cusip or sym
                if not sec_key:
                    continue
                qty = (parse_finite_decimal(pos.get("longQuantity")) or Decimal("0")) - (
                    parse_finite_decimal(pos.get("shortQuantity")) or Decimal("0")
                )
                mv = parse_finite_decimal(pos.get("marketValue"))
                avg = parse_finite_decimal(pos.get("averagePrice"))
                unit_px = (
                    (mv / qty).quantize(Decimal("0.0001")) if (mv is not None and qty != 0) else avg
                )
                cost = (avg * qty).quantize(Decimal("0.0001")) if avg is not None else None
                snaps.append(
                    PositionSnapshot(
                        captured_at=now,
                        account_external_id=f"schwab:{h}",
                        security_key=sec_key,
                        isin=str(instr.get("isin") or "").strip() or None,
                        ticker=sym,
                        name=str(instr.get("description") or sym or sec_key).strip(),
                        quantity=qty,
                        unit_price=unit_px,
                        market_value=mv,
                        cost_basis=cost,
                        currency="USD",
                        source="schwab_api",
                    )
                )
        return snaps

    async def _raw_transactions(
        self, *, account_external_id: str, date_from: date, date_to: date
    ) -> list[dict[str, Any]]:
        if not account_external_id.startswith("schwab:"):
            raise SchwabConnectorError("Invalid Schwab account identifier")
        raw_hash = account_external_id.removeprefix("schwab:")
        if not _ACCT_HASH_RE.fullmatch(raw_hash):
            raise SchwabConnectorError("Invalid Schwab account hash")
        results: list[dict[str, Any]] = []
        seen: set[str] = set()
        # Schwab's trader API restricts transaction lookback to 1 year (365 days)
        cur = max(date_from, date_to - timedelta(days=364))
        while cur <= date_to:
            w_end = min(cur + timedelta(days=_TX_MAX_WINDOW_DAYS - 1), date_to)
            batch = await self._api_get(
                f"/trader/v1/accounts/{raw_hash}/transactions",
                params={
                    "startDate": f"{cur.isoformat()}T00:00:00.000Z",
                    "endDate": f"{w_end.isoformat()}T23:59:59.000Z",
                },
            )
            if not isinstance(batch, list):
                raise SchwabConnectorError("Unexpected Schwab transactions response format")
            for tx in batch:
                if not isinstance(tx, dict):
                    continue
                aid = str(tx.get("activityId") or "").strip()
                if aid and aid in seen:
                    continue
                if aid:
                    seen.add(aid)
                results.append(tx)
            cur = w_end + timedelta(days=1)
        return results

    async def fetch_transactions(
        self, *, account_external_id: str, date_from: date, date_to: date
    ) -> list[CanonicalTransaction]:
        raw_txs = await self._raw_transactions(
            account_external_id=account_external_id, date_from=date_from, date_to=date_to
        )
        out: list[CanonicalTransaction] = []
        for tx in raw_txs:
            net = parse_finite_decimal(tx.get("netAmount"))
            if net is None or net == 0:
                continue
            booked = _parse_utc(tx.get("time") or tx.get("tradeDate") or tx.get("settlementDate"))
            if booked is None:
                continue
            aid = str(tx.get("activityId") or "").strip()
            desc = str(tx.get("description") or tx.get("type") or "Schwab transaction").strip()
            dedup = compute_tx_dedup_key(
                provider=self.provider_name,
                account_external_id=account_external_id,
                provider_tx_id=aid or None,
                booked_date=booked.date().isoformat(),
                amount=net.quantize(Decimal("0.0001")),
                currency="USD",
                description=desc,
            )
            status = (
                TransactionStatus.PENDING
                if str(tx.get("status") or "").upper() == "PENDING"
                else TransactionStatus.BOOKED
            )
            out.append(
                CanonicalTransaction(
                    provider=self.provider_name,
                    account_external_id=account_external_id,
                    booked_at=booked,
                    value_date=_parse_date(tx.get("settlementDate") or tx.get("tradeDate")),
                    amount=net,
                    currency="USD",
                    status=status,
                    description=desc,
                    dedup_key=dedup,
                    raw_external_id=aid or dedup,
                    raw_payload=_safe_tx_payload(tx),
                )
            )
        return out

    async def fetch_brokerage_events(
        self, *, account_external_id: str, date_from: date, date_to: date
    ) -> list[CanonicalBrokerageEvent]:
        raw_txs = await self._raw_transactions(
            account_external_id=account_external_id, date_from=date_from, date_to=date_to
        )
        return [
            ev for tx in raw_txs if (ev := self._parse_event(account_external_id, tx)) is not None
        ]

    def _parse_event(
        self, account_external_id: str, tx: dict[str, Any]
    ) -> CanonicalBrokerageEvent | None:
        tdate = _parse_date(tx.get("tradeDate") or tx.get("time") or tx.get("settlementDate"))
        if tdate is None:
            return None
        tx_type = str(tx.get("type") or "").strip().upper()
        desc = str(tx.get("description") or "").strip()
        desc_u = desc.upper()
        net = parse_finite_decimal(tx.get("netAmount"))
        ticker = isin = name = None
        sec_amt = sec_cost = unit_px = None
        fees = Decimal("0")
        tax_lines: list[CanonicalTaxLine] = []

        for item in tx.get("transferItems") or []:
            if not isinstance(item, dict):
                continue
            ft = str(item.get("feeType") or "").strip().upper()
            instr = item.get("instrument") or {}
            amt = parse_finite_decimal(item.get("amount"))
            cost = parse_finite_decimal(item.get("cost"))
            val = abs(amt if amt is not None else (cost or Decimal("0")))
            if ft in _TAX_TYPES:
                if val > 0:
                    tax_lines.append(
                        CanonicalTaxLine(
                            tax_type=BrokerageTaxType.WITHHOLDING_TAX,
                            jurisdiction="US",
                            amount=val,
                            currency="USD",
                        )
                    )
            elif ft == "COMMISSION" or "FEE" in ft:
                fees += val
            elif str(instr.get("assetType") or "").upper() != "CURRENCY" and (
                instr.get("symbol") or instr.get("cusip")
            ):
                ticker = str(instr.get("symbol") or "").strip() or ticker
                isin = str(instr.get("isin") or "").strip() or isin
                name = str(instr.get("description") or ticker or "").strip() or name
                sec_amt = amt if sec_amt is None else sec_amt
                sec_cost = cost if sec_cost is None else sec_cost
                unit_px = parse_finite_decimal(item.get("price")) if unit_px is None else unit_px

        if (
            not tax_lines
            and net is not None
            and net < 0
            and tx_type != "DIVIDEND_OR_INTEREST"
            and any(
                k in desc_u
                for k in ("TAX WITHHELD", "WITHHOLDING", "NRA TAX", "NON-RESIDENT ALIEN")
            )
        ):
            tax_lines.append(
                CanonicalTaxLine(
                    tax_type=BrokerageTaxType.WITHHOLDING_TAX,
                    jurisdiction="US",
                    amount=abs(net),
                    currency="USD",
                )
            )

        has_sec = ticker is not None or isin is not None
        if tx_type in _CASH_TYPES and not has_sec and not tax_lines:
            return None
        ev_type = self._map_event_type(
            tx_type, desc_u, sec_amt, net, has_sec, bool(tax_lines), fees
        )
        if ev_type is None:
            return None

        qty = abs(sec_amt) if (ev_type in _QTY_EVENTS and sec_amt is not None) else None
        gross: Decimal | None = None
        if ev_type in _QTY_EVENTS:
            if sec_cost is not None:
                gross = abs(sec_cost)
            elif qty is not None and unit_px is not None:
                gross = (qty * unit_px).quantize(Decimal("0.0001"))
        elif ev_type in {BrokerageEventType.DIVIDEND, BrokerageEventType.INTEREST}:
            tax_sum = sum((t.amount for t in tax_lines), Decimal("0"))
            gross = (
                abs(sec_cost)
                if sec_cost
                else (abs(net) + tax_sum + fees if net is not None else None)
            )

        aid = str(tx.get("activityId") or "").strip()
        dedup = (
            f"schwab:ev:{aid}"
            if aid
            else compute_tx_dedup_key(
                provider=f"{self.provider_name}:ev",
                account_external_id=account_external_id,
                provider_tx_id=None,
                booked_date=tdate.isoformat(),
                amount=(net if net is not None else Decimal("0")).quantize(Decimal("0.0001")),
                currency="USD",
                description=f"{tx_type}|{ticker or ''}|{desc}",
            )
        )
        return CanonicalBrokerageEvent(
            provider=self.provider_name,
            account_external_id=account_external_id,
            event_type=ev_type,
            isin=isin,
            ticker=ticker,
            name=name or (desc or None),
            quantity=qty,
            unit_price=unit_px,
            gross_amount=gross,
            net_amount=net,
            fees=fees if fees > 0 else None,
            trade_currency="USD",
            settlement_currency="USD",
            trade_date=tdate,
            settlement_date=_parse_date(tx.get("settlementDate")),
            tax_year=tdate.year,
            dedup_key=dedup,
            raw_external_id=aid or dedup,
            tax_lines=tax_lines,
            raw_payload=_safe_tx_payload(tx),
        )

    @staticmethod
    def _map_event_type(
        tx_type: str,
        desc_u: str,
        sec_amt: Decimal | None,
        net: Decimal | None,
        has_sec: bool,
        has_tax: bool,
        fees: Decimal,
    ) -> BrokerageEventType | None:
        if tx_type == "TRADE":
            if sec_amt:
                return BrokerageEventType.BUY if sec_amt > 0 else BrokerageEventType.SELL
            is_sell = "SELL" in desc_u or (net is not None and net > 0 and "BUY" not in desc_u)
            return BrokerageEventType.SELL if is_sell else BrokerageEventType.BUY
        if tx_type == "DIVIDEND_OR_INTEREST":
            is_int = "INTEREST" in desc_u and "DIVIDEND" not in desc_u
            return BrokerageEventType.INTEREST if is_int else BrokerageEventType.DIVIDEND
        if tx_type == "FEE":
            return BrokerageEventType.FEE
        if tx_type == "RECEIVE_AND_DELIVER":
            for kw, et in (
                ("SPLIT", BrokerageEventType.SPLIT),
                ("SPINOFF", BrokerageEventType.SPINOFF),
                ("SPIN-OFF", BrokerageEventType.SPINOFF),
                ("MERGER", BrokerageEventType.MERGER),
            ):
                if kw in desc_u:
                    return et
            is_out = sec_amt is not None and sec_amt < 0
            return BrokerageEventType.TRANSFER_OUT if is_out else BrokerageEventType.TRANSFER_IN
        if tx_type == "JOURNAL":
            if has_tax:
                return BrokerageEventType.TAX_ADJUSTMENT
            if has_sec:
                is_out = sec_amt is not None and sec_amt < 0
                return BrokerageEventType.TRANSFER_OUT if is_out else BrokerageEventType.TRANSFER_IN
            return BrokerageEventType.FEE if fees > 0 else None
        return BrokerageEventType.TAX_ADJUSTMENT if has_tax else None
