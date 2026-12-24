"""Enable Banking (PSD2 AISP) strictly read-only connector for DKB and comdirect banking."""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from typing import Any
from urllib.parse import quote

import httpx
import jwt

from app.connectors.base import extract_oauth_code_and_state, readonly_http_client
from app.domain.models import (
    AccountType,
    AuthState,
    AuthStatus,
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalTransaction,
    TransactionStatus,
    compute_tx_dedup_key,
)
from app.security.vault import SecretVault

logger = logging.getLogger(__name__)

ENABLE_BANKING_BASE_URL = "https://api.enablebanking.com"
CONFIG_NAMESPACE = "enable_banking_config"
SESSIONS_NAMESPACE = "enable_banking_sessions"
PENDING_AUTH_NAMESPACE = "enable_banking_pending_auth"

_PENDING_STATE_TTL = timedelta(minutes=30)
_MAX_PAGINATION_PAGES = 100
_PLACEHOLDER_IDS = frozenset({"", "NOTPROVIDED", "NONE", "N/A", "NULL", "0"})
_BALANCE_PRECEDENCE = {"CLBD": 3, "ITBD": 2, "XPCD": 1}


class EnableBankingError(RuntimeError):
    """Raised on Enable Banking configuration, auth, or API errors."""


class EnableBankingAuthRequiredError(EnableBankingError):
    """Raised when a bank PSD2 consent is expired or revoked (HTTP 401/403)."""


class EnableBankingConnector:
    """Strictly read-only Enable Banking PSD2 connector (banking accounts & transactions)."""

    provider_name = "enable_banking"

    def __init__(
        self,
        vault: SecretVault,
        *,
        base_url: str = ENABLE_BANKING_BASE_URL,
        transport: httpx.AsyncBaseTransport | None = None,
        retry_backoff_base: float = 1.0,
    ) -> None:
        self._vault = vault
        self._base_url = base_url.rstrip("/")
        self._transport = transport
        self._retry_backoff_base = retry_backoff_base

    def _http(self) -> httpx.AsyncClient:
        return readonly_http_client(
            base_url=self._base_url,
            allowed_post_urls=("/auth", "/sessions"),
            transport=self._transport,
        )

    def configure_app(
        self, *, application_id: str, private_key_pem: str, redirect_url: str
    ) -> None:
        """Persist Enable Banking app ID, RSA private key PEM, and redirect URL in /data vault."""
        if "PRIVATE KEY" not in private_key_pem:
            raise EnableBankingError("private_key_pem must be a valid PEM-encoded RSA private key")
        self._vault.set_json(
            CONFIG_NAMESPACE,
            {
                "application_id": application_id.strip(),
                "private_key_pem": private_key_pem.strip(),
                "redirect_url": redirect_url.strip(),
            },
        )

    def get_app_config(self) -> dict[str, Any] | None:
        return self._vault.get_json(CONFIG_NAMESPACE)

    def _build_jwt(self) -> str:
        cfg = self.get_app_config()
        if not cfg:
            raise EnableBankingError("Enable Banking application credentials are not configured")
        now = int(time.time())
        headers = {"typ": "JWT", "alg": "RS256", "kid": cfg["application_id"]}
        payload = {
            "iss": "enablebanking.com",
            "aud": "api.enablebanking.com",
            "iat": now,
            "exp": now + 300,
        }
        token = jwt.encode(payload, cfg["private_key_pem"], algorithm="RS256", headers=headers)
        return str(token)

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._build_jwt()}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def _load_sessions(self) -> dict[str, Any]:
        return self._vault.get_json(SESSIONS_NAMESPACE) or {"sessions": {}}

    def _save_sessions(self, data: dict[str, Any]) -> None:
        self._vault.set_json(SESSIONS_NAMESPACE, data)

    def _load_fresh_pending(self) -> dict[str, Any]:
        raw = self._vault.get_json(PENDING_AUTH_NAMESPACE) or {}
        cutoff = datetime.now(UTC) - _PENDING_STATE_TTL
        fresh: dict[str, Any] = {}
        for st, meta in raw.items():
            try:
                created = datetime.fromisoformat(str(meta.get("created_at", "")))
                if created.tzinfo is None:
                    created = created.replace(tzinfo=UTC)
                if created >= cutoff:
                    fresh[st] = meta
            except ValueError:
                continue
        if len(fresh) != len(raw):
            self._vault.set_json(PENDING_AUTH_NAMESPACE, fresh)
        return fresh

    async def _get_with_retry(
        self,
        client: httpx.AsyncClient,
        path: str,
        *,
        params: dict[str, str] | None = None,
        max_attempts: int = 4,
    ) -> httpx.Response:
        for attempt in range(max_attempts):
            resp = await client.get(path, headers=self._headers(), params=params)
            if resp.status_code in {401, 403}:
                raise EnableBankingAuthRequiredError(
                    f"PSD2 consent rejected ({resp.status_code}); re-authorization required"
                )
            if resp.status_code in {429, 502, 503, 504} and attempt < max_attempts - 1:
                retry_after = resp.headers.get("Retry-After")
                if retry_after and retry_after.isdigit():
                    delay = min(float(retry_after), 30.0)
                else:
                    delay = min(self._retry_backoff_base * (2**attempt), 30.0)
                await asyncio.sleep(delay)
                continue
            return resp
        return resp  # pragma: no cover

    async def start_authorization(
        self,
        *,
        aspsp_name: str,
        aspsp_country: str = "DE",
        valid_days: int = 180,
        psu_type: str = "personal",
    ) -> dict[str, str]:
        """Initiate a strictly read-only PSD2 AIS consent redirect for an EU bank."""
        cfg = self.get_app_config()
        if not cfg:
            raise EnableBankingError("Configure Enable Banking app_id and RSA key first")

        state = secrets.token_urlsafe(24)
        valid_until = (datetime.now(UTC) + timedelta(days=min(max(valid_days, 1), 180))).isoformat()

        body = {
            "access": {
                "valid_until": valid_until,
                "balances": True,
                "transactions": True,
            },
            "aspsp": {"name": aspsp_name, "country": aspsp_country.upper()},
            "state": state,
            "redirect_url": cfg["redirect_url"],
            "psu_type": psu_type,
        }

        async with self._http() as client:
            resp = await client.post("/auth", headers=self._headers(), json=body)
            if resp.status_code >= 400:
                raise EnableBankingError(f"Enable Banking /auth failed ({resp.status_code})")
            data = resp.json()

        auth_url = str(data.get("url") or "")
        if not auth_url.startswith("https://"):
            raise EnableBankingError("Enable Banking /auth response did not return an https:// URL")

        pending = self._load_fresh_pending()
        pending[state] = {
            "aspsp_name": aspsp_name,
            "aspsp_country": aspsp_country.upper(),
            "created_at": datetime.now(UTC).isoformat(),
            "requested_valid_until": valid_until,
        }
        self._vault.set_json(PENDING_AUTH_NAMESPACE, pending)
        return {"url": auth_url, "state": state}

    async def complete_authorization(self, callback_input: str) -> dict[str, Any]:
        """Exchange callback code for a read-only PSD2 session and store stable IBAN mappings."""
        try:
            code, state, was_url = extract_oauth_code_and_state(callback_input)
        except ValueError as exc:
            raise EnableBankingError(str(exc)) from exc

        pending = self._load_fresh_pending()
        pending_meta: dict[str, Any] = {}
        if was_url and not state:
            raise EnableBankingError("Callback URL is missing required 'state' parameter")
        if state:
            if state not in pending:
                raise EnableBankingError("OAuth/PSD2 state mismatch or expired authorization flow")
            pending_meta = pending.pop(state)
            self._vault.set_json(PENDING_AUTH_NAMESPACE, pending)

        async with self._http() as client:
            resp = await client.post("/sessions", headers=self._headers(), json={"code": code})
            if resp.status_code >= 400:
                raise EnableBankingError(f"Enable Banking /sessions failed ({resp.status_code})")
            session_data = resp.json()

        aspsp = session_data.get("aspsp") or {}
        aspsp_name = str(aspsp.get("name") or pending_meta.get("aspsp_name") or "Unknown Bank")
        aspsp_country = str(aspsp.get("country") or pending_meta.get("aspsp_country") or "DE")
        session_key = f"{aspsp_country.lower()}:{aspsp_name.lower()}"

        access = session_data.get("access") or {}
        valid_until = access.get("valid_until") or pending_meta.get("requested_valid_until")

        accounts_map: dict[str, dict[str, Any]] = {}
        for acct in session_data.get("accounts") or []:
            uid = str(acct.get("uid") or "").strip()
            if not uid:
                continue
            acct_id = acct.get("account_id") or {}
            iban = acct_id.get("iban")
            other_id = (acct_id.get("other") or {}).get("identification")
            stable_id = str(iban or other_id or uid).strip().upper()
            accounts_map[stable_id] = {
                "uid": uid,
                "iban": iban,
                "name": acct.get("name") or acct.get("product") or stable_id,
                "currency": (acct.get("currency") or "EUR").upper(),
                "cash_account_type": acct.get("cash_account_type") or "CACC",
                "aspsp_name": aspsp_name,
                "aspsp_country": aspsp_country,
            }

        stored = self._load_sessions()
        session_record: dict[str, Any] = {
            "session_id": session_data.get("session_id"),
            "aspsp_name": aspsp_name,
            "aspsp_country": aspsp_country,
            "valid_until": valid_until,
            "authorized_at": datetime.now(UTC).isoformat(),
            "accounts": accounts_map,
        }
        stored["sessions"][session_key] = session_record
        self._save_sessions(stored)
        return session_record

    @staticmethod
    def _is_session_expired(sess: dict[str, Any]) -> bool:
        raw_until = sess.get("valid_until")
        if not raw_until:
            return False
        valid_until = datetime.fromisoformat(str(raw_until))
        if valid_until.tzinfo is None:
            valid_until = valid_until.replace(tzinfo=UTC)
        return valid_until <= datetime.now(UTC)

    async def auth_status(self) -> list[AuthStatus]:
        cfg = self.get_app_config()
        if not cfg:
            return [
                AuthStatus(
                    provider=self.provider_name,
                    account_label="app",
                    state=AuthState.NOT_CONFIGURED,
                    message="Enable Banking app_id / RSA key not configured",
                )
            ]

        sessions = self._load_sessions().get("sessions", {})
        if not sessions:
            return [
                AuthStatus(
                    provider=self.provider_name,
                    account_label="banks",
                    state=AuthState.AUTH_REQUIRED,
                    message="No banks connected yet",
                )
            ]

        now = datetime.now(UTC)
        statuses: list[AuthStatus] = []
        for sess in sessions.values():
            label = str(sess.get("aspsp_name", "bank"))
            raw_until = sess.get("valid_until")
            valid_until = datetime.fromisoformat(raw_until) if raw_until else None
            if valid_until and valid_until.tzinfo is None:
                valid_until = valid_until.replace(tzinfo=UTC)

            if valid_until is None:
                state = AuthState.OK
                days_left = None
                msg = "Connected"
            else:
                days_left = int((valid_until - now).total_seconds() // 86400)
                if days_left <= 0:
                    state = AuthState.AUTH_REQUIRED
                    msg = "PSD2 consent expired — reconnect required"
                elif days_left <= 14:
                    state = AuthState.EXPIRING_SOON
                    msg = f"PSD2 consent expires in {days_left} days"
                else:
                    state = AuthState.OK
                    msg = f"Valid for {days_left} days"

            statuses.append(
                AuthStatus(
                    provider=self.provider_name,
                    account_label=label,
                    state=state,
                    valid_until=valid_until,
                    days_remaining=days_left,
                    message=msg,
                )
            )
        return statuses

    @staticmethod
    def _map_account_type(cash_account_type: str) -> AccountType:
        mapping = {
            "CACC": AccountType.CHECKING,
            "SVGS": AccountType.SAVINGS,
            "CARD": AccountType.CREDIT_CARD,
        }
        return mapping.get(cash_account_type.upper(), AccountType.CHECKING)

    async def fetch_accounts(self) -> list[CanonicalAccount]:
        sessions = self._load_sessions().get("sessions", {})
        results: list[CanonicalAccount] = []
        for sess in sessions.values():
            if self._is_session_expired(sess):
                logger.warning(
                    "Skipping expired Enable Banking session for %s", sess.get("aspsp_name")
                )
                continue
            for stable_id, meta in (sess.get("accounts") or {}).items():
                results.append(
                    CanonicalAccount(
                        provider=self.provider_name,
                        institution_name=str(meta.get("aspsp_name") or sess.get("aspsp_name")),
                        institution_country=str(
                            meta.get("aspsp_country") or sess.get("aspsp_country") or "DE"
                        ),
                        external_id=stable_id,
                        alias=str(meta.get("name") or stable_id),
                        account_type=self._map_account_type(
                            str(meta.get("cash_account_type") or "CACC")
                        ),
                        currency=str(meta.get("currency") or "EUR"),
                        metadata={"iban": meta.get("iban"), "uid": meta.get("uid")},
                    )
                )
        return results

    def _find_uid_for_external_id(self, account_external_id: str) -> tuple[str, dict[str, Any]]:
        target = account_external_id.strip().upper()
        for sess in self._load_sessions().get("sessions", {}).values():
            accts = sess.get("accounts") or {}
            if target in accts:
                return str(accts[target]["uid"]), accts[target]
        raise EnableBankingError("No active Enable Banking session for requested account")

    async def fetch_balances(self) -> list[BalanceSnapshot]:
        snapshots: list[BalanceSnapshot] = []
        now = datetime.now(UTC)
        async with self._http() as client:
            for sess in self._load_sessions().get("sessions", {}).values():
                if self._is_session_expired(sess):
                    continue
                for stable_id, meta in (sess.get("accounts") or {}).items():
                    uid = quote(str(meta["uid"]), safe="")
                    try:
                        resp = await self._get_with_retry(client, f"/accounts/{uid}/balances")
                    except EnableBankingError as exc:
                        logger.warning(
                            "Balance fetch skipped for %s (%s): %s",
                            sess.get("aspsp_name"),
                            meta.get("name"),
                            exc,
                        )
                        continue
                    if resp.status_code >= 400:
                        logger.warning(
                            "Balances fetch failed for %s (%s)",
                            meta.get("name"),
                            resp.status_code,
                        )
                        continue

                    payload = resp.json()
                    booked: Decimal | None = None
                    booked_rank = -1
                    available: Decimal | None = None
                    currency = str(meta.get("currency") or "EUR")
                    for bal in payload.get("balances") or []:
                        btype = str(bal.get("balance_type") or "").upper()
                        amt_obj = bal.get("balance_amount") or {}
                        raw_amt = amt_obj.get("amount")
                        if raw_amt is None:
                            continue
                        currency = str(amt_obj.get("currency") or currency).upper()
                        dec_amt = Decimal(str(raw_amt))
                        rank = _BALANCE_PRECEDENCE.get(btype, 0)
                        if rank > booked_rank:
                            booked = dec_amt
                            booked_rank = rank
                        if btype in {"ITAV", "CLAV"}:
                            available = dec_amt
                    if booked is not None:
                        snapshots.append(
                            BalanceSnapshot(
                                captured_at=now,
                                account_external_id=stable_id,
                                balance=booked,
                                available_balance=available,
                                currency=currency,
                                source=self.provider_name,
                            )
                        )
        return snapshots

    async def fetch_transactions(
        self,
        *,
        account_external_id: str,
        date_from: date,
        date_to: date,
    ) -> list[CanonicalTransaction]:
        uid, _ = self._find_uid_for_external_id(account_external_id)
        safe_uid = quote(uid, safe="")
        txs: list[CanonicalTransaction] = []
        continuation_key: str | None = None
        seen_keys: set[str] = set()

        async with self._http() as client:
            for _page in range(_MAX_PAGINATION_PAGES):
                params: dict[str, str] = {
                    "date_from": date_from.isoformat(),
                    "date_to": date_to.isoformat(),
                    "transaction_status": "BOOK",
                }
                if continuation_key:
                    params["continuation_key"] = continuation_key

                resp = await self._get_with_retry(
                    client,
                    f"/accounts/{safe_uid}/transactions",
                    params=params,
                )
                if resp.status_code >= 400:
                    raise EnableBankingError(f"Transactions fetch failed ({resp.status_code})")

                payload = resp.json()
                for item in payload.get("transactions") or []:
                    normalized = self._normalize_transaction(account_external_id, item)
                    if normalized is not None:
                        txs.append(normalized)

                next_key = payload.get("continuation_key")
                if not next_key:
                    break
                next_str = str(next_key)
                if next_str in seen_keys:
                    logger.warning("Breaking repeated Enable Banking continuation_key cycle")
                    break
                seen_keys.add(next_str)
                continuation_key = next_str
            else:
                logger.warning(
                    "Reached Enable Banking max pagination cap (%d pages)", _MAX_PAGINATION_PAGES
                )
        return txs

    @staticmethod
    def _clean_provider_tx_id(item: dict[str, Any]) -> str | None:
        # Never fall back to reference_number (SEPA EndToEndId is often 'NOTPROVIDED')
        for key in ("entry_reference", "transaction_id"):
            val = str(item.get(key) or "").strip()
            if val and val.upper() not in _PLACEHOLDER_IDS:
                return val
        return None

    def _normalize_transaction(
        self, account_external_id: str, item: dict[str, Any]
    ) -> CanonicalTransaction | None:
        status_raw = str(item.get("status") or "BOOK").upper()
        # Skip pending (unsettled) transactions in Phase 1 to prevent pending->booked duplicates
        if status_raw in {"PDNG", "PENDING"}:
            return None

        raw_date = (
            item.get("booking_date") or item.get("value_date") or item.get("transaction_date")
        )
        if not raw_date:
            logger.warning("Skipping Enable Banking transaction without any booking/value date")
            return None

        amt_obj = item.get("transaction_amount") or {}
        raw_amount = Decimal(str(amt_obj.get("amount", "0")))
        indicator_raw = item.get("credit_debit_indicator")
        if indicator_raw:
            indicator = str(indicator_raw).upper()
            signed_amount = -abs(raw_amount) if indicator == "DBIT" else abs(raw_amount)
        else:
            signed_amount = raw_amount
            indicator = "DBIT" if signed_amount < 0 else "CRDT"

        currency = str(amt_obj.get("currency") or "EUR").upper()
        booking_date_str = str(raw_date)[:10]
        booked_dt = datetime.fromisoformat(booking_date_str).replace(tzinfo=UTC)
        val_date_raw = item.get("value_date")
        val_date = date.fromisoformat(str(val_date_raw)[:10]) if val_date_raw else None

        counterparty_obj = (
            item.get("creditor") if indicator == "DBIT" else item.get("debtor")
        ) or {}
        counterparty_acct = (
            item.get("creditor_account") if indicator == "DBIT" else item.get("debtor_account")
        ) or {}
        counterparty_name = counterparty_obj.get("name")
        counterparty_iban = counterparty_acct.get("iban")

        remittance = item.get("remittance_information")
        if isinstance(remittance, list):
            description = " | ".join(str(x).strip() for x in remittance if x)
        elif remittance:
            description = str(remittance).strip()
        else:
            description = str(item.get("reference_number") or "")

        provider_tx_id = self._clean_provider_tx_id(item)
        dedup_key = compute_tx_dedup_key(
            provider=self.provider_name,
            account_external_id=account_external_id,
            provider_tx_id=provider_tx_id,
            booked_date=booking_date_str,
            amount=signed_amount,
            currency=currency,
            description=description,
            counterparty=str(counterparty_name) if counterparty_name else None,
        )

        return CanonicalTransaction(
            provider=self.provider_name,
            account_external_id=account_external_id.strip().upper(),
            booked_at=booked_dt,
            value_date=val_date,
            amount=signed_amount,
            currency=currency,
            status=TransactionStatus.BOOKED,
            counterparty_name=str(counterparty_name) if counterparty_name else None,
            counterparty_iban=str(counterparty_iban) if counterparty_iban else None,
            description=description,
            merchant_raw=str(counterparty_name or description[:120] or ""),
            dedup_key=dedup_key,
            raw_external_id=provider_tx_id or dedup_key,
            raw_payload=item,
        )
