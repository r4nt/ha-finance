"""Strictly read-only Enable Banking (PSD2 AISP) connector — zero PyJWT dependency.

Enforces read-only access at the wire layer via readonly_http_client:
- HTTPS:443 only to https://api.enablebanking.com (trust_env=False, follow_redirects=False)
- GET-only except POST /auth and POST /sessions (blocks /payments and all write methods)
- RS256 JWTs signed directly via cryptography (5-minute TTL)
"""

from __future__ import annotations

import base64
import json
import logging
import re
import secrets
import time
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from typing import Any, ClassVar
from urllib.parse import urlparse

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from app.connectors.base import (
    ATTENDED_PSU_IP,
    PLACEHOLDER_TX_IDS,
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
    CanonicalAccount,
    CanonicalTransaction,
    TransactionStatus,
    compute_tx_dedup_key,
    quantize_money,
)
from app.security.vault import SecretVault

EB_API_BASE = "https://api.enablebanking.com"
EB_DEFAULT_REDIRECT_URL = "https://localhost/enablebanking-callback"

EB_CONFIG_NAMESPACE = "enable_banking_config"
EB_SESSIONS_NAMESPACE = "enable_banking_sessions"
EB_PENDING_NAMESPACE = "enable_banking_pending_auth"

_PENDING_TTL = timedelta(minutes=30)
_DEFAULT_CONSENT_DAYS = 89
_MAX_TX_PAGES = 100
_TX_WINDOW_DAYS = 90
_MAX_TX_WINDOWS = 60
_EMPTY_WINDOWS_STOP = 4
_TRUNCATION_HINT_COUNT = 100
_MAX_RESP_BYTES = 5 * 1024 * 1024
_MAX_PEM_CHARS = 16_384
_MAX_PENDING_FLOWS = 10
_MAX_SESSIONS = 25

_UID_RE = re.compile(r"\A(?!.*\.\.)[A-Za-z0-9._-]{4,128}\Z", re.ASCII)
_COUNTRY_RE = re.compile(r"\A[A-Z]{2}\Z", re.ASCII)
_SAFE_ERROR_CODE_RE = re.compile(r"\A[A-Z0-9_]{2,64}\Z", re.ASCII)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
logger = logging.getLogger(__name__)
_PEM_MARKERS = (
    ("-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"),
    ("-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----"),
)
_ACCOUNT_TYPE_MAP: dict[str, AccountType] = {
    "CACC": AccountType.CHECKING,
    "SVGS": AccountType.SAVINGS,
    "CARD": AccountType.CREDIT_CARD,
    "OTHR": AccountType.CHECKING,
}
_BALANCE_PREFERENCE = ("CLBD", "ITBD", "XPCD", "CLAV", "ITAV")
_TX_RAW_PAYLOAD_KEYS = (
    "entry_reference",
    "transaction_id",
    "merchant_category_code",
    "status",
    "booking_date",
    "transaction_date",
    "value_date",
    "credit_debit_indicator",
    "transaction_amount",
    "balance_after_transaction",
    "creditor",
    "creditor_account",
    "creditor_agent",
    "debtor",
    "debtor_account",
    "debtor_agent",
    "bank_transaction_code",
    "reference_number",
    "remittance_information",
    "exchange_rate",
    "note",
    "creditor_id",
    "mandate_id",
    "end_to_end_id",
)


class EnableBankingError(ConnectorError):
    """Sanitized Enable Banking configuration, auth, or API error."""


class EnableBankingAuthRequiredError(ConnectorAuthRequiredError, EnableBankingError):
    """Raised when an Enable Banking PSD2 consent is expired or rejected."""


def _as_dict(raw: Any) -> dict[str, Any]:
    return raw if isinstance(raw, dict) else {}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _load_rsa_private_key(pem_text: str) -> rsa.RSAPrivateKey:
    cleaned = pem_text.strip()
    if len(cleaned) > _MAX_PEM_CHARS or not any(
        cleaned.startswith(start) and cleaned.endswith(end) for start, end in _PEM_MARKERS
    ):
        raise EnableBankingError("Invalid RSA private key PEM (must be unencrypted PEM)")
    try:
        key = serialization.load_pem_private_key(cleaned.encode("utf-8"), password=None)
    except Exception as exc:
        raise EnableBankingError("Invalid RSA private key PEM (must be unencrypted PEM)") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise EnableBankingError("Enable Banking private key must be an RSA key")
    if not (2048 <= key.key_size <= 4096):
        raise EnableBankingError("Enable Banking RSA key size must be between 2048 and 4096 bits")
    return key


def _sign_rs256_jwt(*, app_id: str, private_key_pem: str, ttl_seconds: int = 300) -> str:
    """Create a short-lived Enable Banking RS256 JWT using cryptography directly."""
    now = int(time.time())
    header = {"typ": "JWT", "alg": "RS256", "kid": app_id}
    payload = {
        "iss": "enablebanking.com",
        "aud": "api.enablebanking.com",
        "iat": now,
        "exp": now + ttl_seconds,
    }
    signing_input = (
        f"{_b64url(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64url(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    )
    key = _load_rsa_private_key(private_key_pem)
    sig = key.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{_b64url(sig)}"


def _parse_iso_date(raw: object) -> date | None:
    if not isinstance(raw, str) or len(raw.strip()) < 10:
        return None
    try:
        return date.fromisoformat(raw.strip()[:10])
    except ValueError:
        return None


def _session_expiry(
    sess: dict[str, Any], now: datetime
) -> tuple[datetime | None, int | None, bool]:
    valid_until = parse_iso_utc(sess.get("valid_until"))
    if valid_until is None:
        return None, None, bool(sess.get("needs_reauth"))
    delta_secs = (valid_until - now).total_seconds()
    expired = delta_secs <= 0
    days_left = 0 if expired else int(delta_secs // 86400)
    return valid_until, days_left, bool(sess.get("needs_reauth") or expired)


def _parse_transaction(account_external_id: str, item: Any) -> CanonicalTransaction | None:
    if not isinstance(item, dict) or str(item.get("status") or "BOOK").upper() != "BOOK":
        return None
    val_date = _parse_iso_date(item.get("value_date"))
    booked_date = (
        _parse_iso_date(item.get("booking_date"))
        or _parse_iso_date(item.get("transaction_date"))
        or val_date
    )
    if booked_date is None:
        return None
    amt_obj = _as_dict(item.get("transaction_amount"))
    raw_amt = parse_finite_decimal(amt_obj.get("amount"))
    if raw_amt is None:
        return None
    cdi = str(item.get("credit_debit_indicator") or "").upper()
    signed = -abs(raw_amt) if cdi == "DBIT" else (abs(raw_amt) if cdi == "CRDT" else raw_amt)
    quantized = quantize_money(signed)
    ccy = (str(amt_obj.get("currency") or "").strip() or "EUR").upper()[:3]

    cp_obj = _as_dict(item.get("creditor") if quantized < 0 else item.get("debtor"))
    counterparty = _CONTROL_RE.sub("", str(cp_obj.get("name") or "")).strip()[:200] or None
    cp_acct_obj = _as_dict(
        item.get("creditor_account") if quantized < 0 else item.get("debtor_account")
    )
    raw_iban = _CONTROL_RE.sub("", str(cp_acct_obj.get("iban") or "")).strip()
    counterparty_iban = "".join(raw_iban.split()).upper()[:64] or None
    remit = item.get("remittance_information")
    desc = (
        " ".join(str(x).strip() for x in remit if str(x).strip())
        if isinstance(remit, list)
        else str(remit or "").strip()
    ) or (counterparty or "")

    raw_ref = str(item.get("entry_reference") or item.get("transaction_id") or "").strip()
    provider_tx_id = None if raw_ref.upper() in PLACEHOLDER_TX_IDS else raw_ref
    dedup_key = compute_tx_dedup_key(
        provider="enable_banking",
        account_external_id=account_external_id,
        provider_tx_id=provider_tx_id,
        booked_date=booked_date.isoformat(),
        amount=quantized,
        currency=ccy,
        description=desc,
        counterparty=counterparty,
    )
    return CanonicalTransaction(
        provider="enable_banking",
        account_external_id=account_external_id,
        booked_at=datetime.combine(booked_date, datetime.min.time(), tzinfo=UTC),
        value_date=val_date,
        amount=quantized,
        currency=ccy,
        status=TransactionStatus.BOOKED,
        counterparty_name=counterparty,
        counterparty_iban=counterparty_iban,
        description=_CONTROL_RE.sub(" ", desc)[:1000],
        merchant_raw=counterparty,
        dedup_key=dedup_key,
        raw_external_id=provider_tx_id or dedup_key,
        raw_payload={k: item[k] for k in _TX_RAW_PAYLOAD_KEYS if k in item},
    )


class EnableBankingConnector:
    """Strictly read-only Enable Banking (PSD2 AISP) connector for PayPal, DKB, comdirect, etc."""

    provider_name: str = "enable_banking"
    VAULT_NAMESPACES: ClassVar[tuple[str, ...]] = (
        EB_CONFIG_NAMESPACE,
        EB_SESSIONS_NAMESPACE,
        EB_PENDING_NAMESPACE,
    )

    def __init__(self, vault: SecretVault) -> None:
        self._vault = vault

    def _http(self) -> httpx.AsyncClient:
        # POST strictly limited to /auth and /sessions; all /accounts/* calls are GET-only.
        return readonly_http_client(
            base_url=EB_API_BASE, allowed_post_urls=("/auth", "/sessions"), timeout=30.0
        )

    def _get_config(self) -> dict[str, Any] | None:
        cfg = self._vault.get_json(EB_CONFIG_NAMESPACE)
        return cfg if (cfg and cfg.get("app_id") and cfg.get("private_key_pem")) else None

    def _require_config(self) -> dict[str, Any]:
        if (cfg := self._get_config()) is None:
            raise EnableBankingError(
                "Configure Enable Banking Application ID and private key first"
            )
        return cfg

    def get_app_config_summary(self) -> dict[str, Any]:
        cfg = self._get_config() or {}
        return {
            "configured": bool(cfg),
            "app_id": str(cfg.get("app_id") or ""),
            "redirect_url": str(cfg.get("redirect_url") or EB_DEFAULT_REDIRECT_URL),
        }

    def configure_app(
        self,
        *,
        app_id: str,
        private_key_pem: str,
        redirect_url: str = EB_DEFAULT_REDIRECT_URL,
    ) -> None:
        clean_id = app_id.strip()
        if (
            not clean_id
            or len(clean_id) > 128
            or _CONTROL_RE.search(clean_id)
            or any(ch.isspace() for ch in clean_id)
        ):
            raise EnableBankingError("Invalid Enable Banking Application ID")
        pem = private_key_pem.strip()
        _load_rsa_private_key(pem)
        try:
            redir = validate_https_url(redirect_url, allow_query=False, max_len=512)
        except ValueError as exc:
            raise EnableBankingError(f"Invalid Redirect URL: {exc}") from exc
        self._vault.set_json(
            EB_CONFIG_NAMESPACE, {"app_id": clean_id, "private_key_pem": pem, "redirect_url": redir}
        )

    def _load_sessions(self) -> dict[str, dict[str, Any]]:
        return dict(self._vault.get_json(EB_SESSIONS_NAMESPACE) or {})

    def get_pending_auth(self) -> dict[str, str] | None:
        latest = latest_pending_oauth(self._vault, EB_PENDING_NAMESPACE, _PENDING_TTL)
        if not latest:
            return None
        return {
            "aspsp_name": str(latest.get("aspsp_name") or ""),
            "aspsp_country": str(latest.get("aspsp_country") or ""),
            "url": str(latest["url"]),
        }

    def list_sessions_summary(self) -> list[dict[str, Any]]:
        now = datetime.now(UTC)
        rows: list[dict[str, Any]] = []
        for sid, sess in sorted(self._load_sessions().items()):
            _valid_until, days_left, needs_reauth = _session_expiry(sess, now)
            rows.append(
                {
                    "session_id": sid,
                    "aspsp_name": str(sess.get("aspsp_name") or "Unknown"),
                    "aspsp_country": str(sess.get("aspsp_country") or ""),
                    "account_count": len(sess.get("accounts") or []),
                    "days_remaining": days_left,
                    "needs_reauth": needs_reauth,
                    "reauth_reason": str(sess.get("reauth_reason") or ""),
                }
            )
        return rows

    def disconnect_session(self, session_id: str) -> bool:
        sid = session_id.strip()
        sessions = self._load_sessions()
        if sid not in sessions:
            return False
        sessions.pop(sid)
        self._vault.set_json(EB_SESSIONS_NAMESPACE, sessions)
        return True

    async def _request_json(
        self,
        client: httpx.AsyncClient,
        method: str,
        path: str,
        *,
        cfg: dict[str, Any],
        params: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        jwt_token = _sign_rs256_jwt(
            app_id=str(cfg["app_id"]), private_key_pem=str(cfg["private_key_pem"])
        )
        headers = {"Authorization": f"Bearer {jwt_token}", "Accept": "application/json"}
        if psu_ip := ATTENDED_PSU_IP.get():
            headers["Psu-Ip-Address"] = psu_ip
        try:
            resp = await client.request(
                method,
                path,
                headers=headers,
                params=params,
                json=json_body,
            )
        except httpx.HTTPError as exc:
            raise EnableBankingError(
                f"Enable Banking request failed ({type(exc).__name__})"
            ) from exc

        if resp.status_code in {401, 403}:
            if session_id:
                sessions = self._load_sessions()
                if session_id in sessions:
                    sessions[session_id]["needs_reauth"] = True
                    sessions[session_id]["reauth_reason"] = f"HTTP {resp.status_code}"
                    self._vault.set_json(EB_SESSIONS_NAMESPACE, sessions)
                raise EnableBankingAuthRequiredError(
                    f"Enable Banking consent expired or revoked ({resp.status_code})"
                )
            raise EnableBankingError(f"Enable Banking authentication failed ({resp.status_code})")
        if not (200 <= resp.status_code < 300):
            err_code = ""
            try:
                err_body = resp.json()
                if isinstance(err_body, dict):
                    raw_code = str(err_body.get("error") or "").strip().upper()
                    if _SAFE_ERROR_CODE_RE.fullmatch(raw_code):
                        err_code = f": {raw_code}"
            except ValueError:
                pass
            raise EnableBankingError(f"Enable Banking API error ({resp.status_code}{err_code})")
        if len(resp.content) > _MAX_RESP_BYTES:
            raise EnableBankingError("Enable Banking response exceeded 5 MiB limit")
        try:
            data = resp.json()
        except ValueError as exc:
            raise EnableBankingError("Enable Banking returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise EnableBankingError("Enable Banking returned unexpected payload shape")
        return data

    async def start_authorization(
        self,
        *,
        aspsp_name: str,
        aspsp_country: str = "DE",
        valid_days: int = _DEFAULT_CONSENT_DAYS,
    ) -> dict[str, str]:
        cfg = self._require_config()
        name, country = aspsp_name.strip(), aspsp_country.strip().upper()
        if not name or len(name) > 120 or _CONTROL_RE.search(name):
            raise EnableBankingError("Invalid bank / ASPSP name")
        if not _COUNTRY_RE.fullmatch(country):
            raise EnableBankingError("Country must be a 2-letter ISO code (e.g. DE)")

        days = max(1, min(valid_days, 180))
        valid_until = (datetime.now(UTC) + timedelta(days=days)).replace(microsecond=0).isoformat()
        state = secrets.token_urlsafe(24)
        body = {
            "access": {"valid_until": valid_until, "balances": True, "transactions": True},
            "aspsp": {"name": name, "country": country},
            "state": state,
            "redirect_url": cfg["redirect_url"],
            "psu_type": "personal",
        }
        async with self._http() as client:
            data = await self._request_json(client, "POST", "/auth", cfg=cfg, json_body=body)

        try:
            url = validate_https_url(str(data.get("url") or ""), allow_query=True)
        except ValueError as exc:
            raise EnableBankingError(
                "Enable Banking did not return a valid https:// auth URL"
            ) from exc

        pending = load_fresh_vault_map(self._vault, EB_PENDING_NAMESPACE, _PENDING_TTL)
        pending[state] = {
            "aspsp_name": name,
            "aspsp_country": country,
            "url": url,
            "valid_until": valid_until,
            "created_at": datetime.now(UTC).isoformat(),
        }
        if len(pending) > _MAX_PENDING_FLOWS:
            for old_key, _ in sorted(
                pending.items(), key=lambda kv: str(kv[1].get("created_at", ""))
            )[: len(pending) - _MAX_PENDING_FLOWS]:
                pending.pop(old_key, None)
        self._vault.set_json(EB_PENDING_NAMESPACE, pending)
        return {"url": url, "state": state}

    async def complete_authorization(self, callback_input: str) -> dict[str, Any]:
        cfg = self._require_config()
        try:
            code, state, was_url = extract_oauth_code_and_state(callback_input)
        except ValueError as exc:
            raise EnableBankingError(str(exc)) from exc
        if not was_url or not state:
            raise EnableBankingError(
                "Paste the full callback URL containing both 'code' and 'state' parameters"
            )

        cb, exp = urlparse(callback_input.strip()), urlparse(str(cfg["redirect_url"]))
        if (cb.scheme.lower(), cb.netloc.lower(), cb.path or "/") != (
            exp.scheme.lower(),
            exp.netloc.lower(),
            exp.path or "/",
        ):
            raise EnableBankingError("Callback URL does not match configured redirect_url")

        pending = load_fresh_vault_map(self._vault, EB_PENDING_NAMESPACE, _PENDING_TTL)
        if state not in pending:
            raise EnableBankingError("Enable Banking auth state mismatch or expired flow")
        flow = pending.pop(state)
        self._vault.set_json(EB_PENDING_NAMESPACE, pending)

        async with self._http() as client:
            data = await self._request_json(
                client, "POST", "/sessions", cfg=cfg, json_body={"code": code}
            )

        session_id = str(data.get("session_id") or "").strip()
        raw_accounts = data.get("accounts")
        if not _UID_RE.fullmatch(session_id) or not isinstance(raw_accounts, list):
            raise EnableBankingError(
                "Enable Banking session response missing valid session_id/accounts"
            )

        aspsp_info, access_info = _as_dict(data.get("aspsp")), _as_dict(data.get("access"))
        api_name = str(aspsp_info.get("name") or "").strip()
        aspsp_name = (
            api_name
            if (api_name and len(api_name) <= 120 and not _CONTROL_RE.search(api_name))
            else str(flow["aspsp_name"])
        )
        api_country = str(aspsp_info.get("country") or "").strip().upper()
        aspsp_country = (
            api_country if _COUNTRY_RE.fullmatch(api_country) else str(flow["aspsp_country"])
        )
        valid_until = str(access_info.get("valid_until") or flow.get("valid_until") or "")

        stored_accounts: list[dict[str, Any]] = []
        for acct in raw_accounts:
            if not isinstance(acct, dict):
                continue
            uid = str(acct.get("uid") or "").strip()
            if not _UID_RE.fullmatch(uid):
                continue
            acct_id_obj = _as_dict(acct.get("account_id"))
            iban = re.sub(r"\s+", "", str(acct_id_obj.get("iban") or "")).upper()
            other_id = str(_as_dict(acct_id_obj.get("other")).get("identification") or "").strip()
            other_digits = re.sub(r"\D+", "", other_id)
            ccy = (str(acct.get("currency") or "").strip() or "EUR").upper()[:3]
            raw_product = _CONTROL_RE.sub("", str(acct.get("product") or "")).strip()[:60]
            if "_" in raw_product and raw_product == raw_product.upper():
                # Convert screaming-snake-case product codes like 'PAYPAL_PREMIER_ACCOUNT'
                words = [w for w in raw_product.split("_") if w]
                if words and words[0].lower() == aspsp_name.strip().lower():
                    words = words[1:]
                product = " ".join(w.title() for w in words)
            else:
                product = raw_product
            cash_type = str(acct.get("cash_account_type") or "CACC").upper()
            acct_type_val = _ACCOUNT_TYPE_MAP.get(cash_type, AccountType.CHECKING).value
            card_last4 = (
                other_digits[-4:]
                if acct_type_val == AccountType.CREDIT_CARD.value and len(other_digits) >= 4
                else None
            )
            tag = iban[-4:] if len(iban) >= 4 else (card_last4 or ("" if ccy == "XXX" else ccy))
            base_name = f"{aspsp_name} {product}".strip()
            alias = (f"{base_name} ({tag})" if tag else base_name)[:120]
            stored_entry: dict[str, Any] = {
                "uid": uid,
                "alias": alias,
                "account_type": acct_type_val,
                "currency": ccy,
            }
            if iban:
                stored_entry["iban"] = iban
            if card_last4:
                stored_entry["card_last4"] = card_last4
            stored_accounts.append(stored_entry)
        if not stored_accounts:
            raise EnableBankingError("Enable Banking session returned no valid accounts")

        sessions = self._load_sessions()
        new_uids = {a["uid"] for a in stored_accounts}
        for other_sid in list(sessions):
            if other_sid == session_id:
                continue
            remaining = [
                a
                for a in (sessions[other_sid].get("accounts") or ())
                if a.get("uid") not in new_uids
            ]
            if remaining:
                sessions[other_sid]["accounts"] = remaining
            else:
                sessions.pop(other_sid)
        if session_id not in sessions and len(sessions) >= _MAX_SESSIONS:
            raise EnableBankingError(f"Maximum of {_MAX_SESSIONS} Enable Banking sessions reached")
        sessions[session_id] = {
            "aspsp_name": aspsp_name,
            "aspsp_country": aspsp_country,
            "valid_until": valid_until,
            "needs_reauth": False,
            "reauth_reason": "",
            "accounts": stored_accounts,
        }
        self._vault.set_json(EB_SESSIONS_NAMESPACE, sessions)
        return {
            "session_id": session_id,
            "aspsp_name": aspsp_name,
            "account_count": len(stored_accounts),
        }

    async def auth_status(self) -> list[AuthStatus]:
        if self._get_config() is None:
            return [
                AuthStatus(
                    provider=self.provider_name,
                    account_label="enable_banking",
                    state=AuthState.NOT_CONFIGURED,
                    message="Enable Banking app not configured",
                )
            ]
        sessions = self._load_sessions()
        if not sessions:
            return [
                AuthStatus(
                    provider=self.provider_name,
                    account_label="enable_banking",
                    state=AuthState.AUTH_REQUIRED,
                    message="Enable Banking app configured; connect a bank/PayPal account",
                )
            ]

        now = datetime.now(UTC)
        statuses: list[AuthStatus] = []
        for sid, sess in sorted(sessions.items()):
            valid_until, days_left, needs_reauth = _session_expiry(sess, now)
            if needs_reauth:
                state = AuthState.AUTH_REQUIRED
                msg = str(sess.get("reauth_reason") or "Consent expired — re-authorize")
            elif days_left is not None and days_left <= 14:
                state, msg = AuthState.EXPIRING_SOON, f"Consent expires in {days_left}d"
            else:
                state = AuthState.OK
                msg = (
                    f"Connected ({days_left}d remaining)" if days_left is not None else "Connected"
                )
            statuses.append(
                AuthStatus(
                    provider=self.provider_name,
                    account_label=f"{sess.get('aspsp_name', 'bank')} ({sid[:8]})",
                    state=state,
                    valid_until=valid_until,
                    days_remaining=days_left,
                    message=msg,
                )
            )
        return statuses

    def _active_session_accounts(self) -> list[tuple[str, dict[str, Any], dict[str, Any]]]:
        now = datetime.now(UTC)
        out: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
        seen_uids: set[str] = set()
        for sid, sess in sorted(self._load_sessions().items()):
            _, _, needs_reauth = _session_expiry(sess, now)
            if needs_reauth:
                continue
            for acct in sess.get("accounts") or ():
                if (
                    isinstance(acct, dict)
                    and _UID_RE.fullmatch(uid := str(acct.get("uid") or ""))
                    and uid not in seen_uids
                ):
                    seen_uids.add(uid)
                    out.append((sid, sess, acct))
        return out

    async def fetch_accounts(self) -> list[CanonicalAccount]:
        accounts: list[CanonicalAccount] = []
        for _sid, sess, acct in self._active_session_accounts():
            try:
                atype = AccountType(str(acct.get("account_type") or "checking"))
            except ValueError:
                atype = AccountType.CHECKING
            raw_alias = str(acct.get("alias") or sess.get("aspsp_name") or "Account")
            # Normalize legacy cached screaming-snake-case aliases (e.g. PAYPAL_PREMIER_ACCOUNT)
            if "_" in raw_alias and re.search(r"\b[A-Z]{2,}_[A-Z_]{2,}\b", raw_alias):
                aspsp_low = str(sess.get("aspsp_name") or "").strip().lower()
                cleaned = re.sub(r"\s*\(XXX\)\s*$", "", raw_alias).strip()

                def _clean_code(match: re.Match[str], bank: str = aspsp_low) -> str:
                    return " ".join(
                        w.title() for w in match.group(1).split("_") if w and w.lower() != bank
                    )

                cleaned = re.sub(r"\b([A-Z]{2,}(?:_[A-Z0-9]+)+)\b", _clean_code, cleaned)
                raw_alias = re.sub(r"\s+", " ", cleaned).strip() or raw_alias
            accounts.append(
                CanonicalAccount(
                    provider=self.provider_name,
                    institution_name=str(sess.get("aspsp_name") or "Enable Banking"),
                    institution_country=str(sess.get("aspsp_country") or "DE")[:2],
                    external_id=f"eb:{acct['uid']}",
                    alias=raw_alias[:120],
                    account_type=atype,
                    currency=str(acct.get("currency") or "EUR").upper()[:3],
                    iban=str(acct.get("iban") or "") or None,
                    card_last4=str(acct.get("card_last4") or "") or None,
                )
            )
        return accounts

    async def fetch_balances(self) -> list[BalanceSnapshot]:
        active = self._active_session_accounts()
        if not active:
            return []
        cfg = self._require_config()
        captured_at = datetime.now(UTC)
        snapshots: list[BalanceSnapshot] = []
        revoked_sids: set[str] = set()

        async with self._http() as client:
            for sid, _sess, acct in active:
                if sid in revoked_sids:
                    continue
                uid = str(acct["uid"])
                try:
                    data = await self._request_json(
                        client, "GET", f"/accounts/{uid}/balances", cfg=cfg, session_id=sid
                    )
                except EnableBankingAuthRequiredError:
                    revoked_sids.add(sid)
                    continue
                except EnableBankingError:
                    continue
                raw_bals = data.get("balances")
                if not isinstance(raw_bals, list):
                    continue
                by_type: dict[str, tuple[Decimal, str]] = {}
                for b in raw_bals:
                    amt_obj = _as_dict(_as_dict(b).get("balance_amount"))
                    if (amt := parse_finite_decimal(amt_obj.get("amount"))) is None:
                        continue
                    btype = str(_as_dict(b).get("balance_type") or "").upper()
                    ccy = str(amt_obj.get("currency") or acct.get("currency") or "EUR").upper()[:3]
                    by_type[btype] = (quantize_money(amt), ccy)
                if not by_type:
                    continue
                chosen = next(
                    (by_type[t] for t in _BALANCE_PREFERENCE if t in by_type),
                    next(iter(by_type.values())),
                )
                avail = by_type.get("CLAV") or by_type.get("ITAV")
                snapshots.append(
                    BalanceSnapshot(
                        captured_at=captured_at,
                        account_external_id=f"eb:{uid}",
                        balance=chosen[0],
                        available_balance=avail[0] if avail and avail[1] == chosen[1] else None,
                        currency=chosen[1],
                        source=self.provider_name,
                    )
                )
        if revoked_sids and not snapshots and len(revoked_sids) == len({s for s, _, _ in active}):
            raise EnableBankingAuthRequiredError(
                "All active Enable Banking consents expired/revoked"
            )
        return snapshots

    async def _fetch_tx_window(
        self,
        client: httpx.AsyncClient,
        *,
        cfg: dict[str, Any],
        session_id: str,
        uid: str,
        account_external_id: str,
        w_start: date,
        w_end: date,
    ) -> tuple[list[CanonicalTransaction], int, bool]:
        txs: list[CanonicalTransaction] = []
        continuation_key: str | None = None
        seen_keys: set[str] = set()
        raw_count = 0
        used_continuation = False

        for _ in range(_MAX_TX_PAGES):
            params = {
                "date_from": w_start.isoformat(),
                "date_to": w_end.isoformat(),
                "transaction_status": "BOOK",
                **({"continuation_key": continuation_key} if continuation_key else {}),
            }
            data = await self._request_json(
                client,
                "GET",
                f"/accounts/{uid}/transactions",
                cfg=cfg,
                params=params,
                session_id=session_id,
            )
            raw_txs = data.get("transactions")
            if not isinstance(raw_txs, list):
                raise EnableBankingError("Enable Banking transactions response is not a list")
            raw_count += len(raw_txs)
            for item in raw_txs:
                tx = _parse_transaction(account_external_id, item)
                if tx is not None and w_start <= tx.booked_at.date() <= w_end:
                    txs.append(tx)

            next_key = str(data.get("continuation_key") or "").strip()
            if not next_key or next_key in seen_keys:
                break
            seen_keys.add(next_key)
            continuation_key = next_key
            used_continuation = True

        return txs, raw_count, used_continuation

    async def fetch_transactions(
        self, *, account_external_id: str, date_from: date, date_to: date
    ) -> list[CanonicalTransaction]:
        if not account_external_id.startswith("eb:"):
            raise EnableBankingError("Invalid Enable Banking account_external_id")
        uid = account_external_id.removeprefix("eb:")
        if not _UID_RE.fullmatch(uid):
            raise EnableBankingError("Invalid Enable Banking account UID")

        session_id = next(
            (sid for sid, _s, a in self._active_session_accounts() if a["uid"] == uid), None
        )
        if session_id is None:
            raise EnableBankingAuthRequiredError("Enable Banking session not active for account")

        cfg = self._require_config()
        txs: list[CanonicalTransaction] = []
        seen_dedup: set[str] = set()
        cur_end = date_to
        window_days = _TX_WINDOW_DAYS
        consecutive_empty = 0

        async with self._http() as client:
            for _ in range(_MAX_TX_WINDOWS):
                if cur_end < date_from:
                    break
                w_start = max(date_from, cur_end - timedelta(days=window_days - 1))
                try:
                    batch, raw_count, used_continuation = await self._fetch_tx_window(
                        client,
                        cfg=cfg,
                        session_id=session_id,
                        uid=uid,
                        account_external_id=account_external_id,
                        w_start=w_start,
                        w_end=cur_end,
                    )
                except EnableBankingAuthRequiredError:
                    raise
                except EnableBankingError as exc:
                    msg = str(exc)
                    # If a bank rejects the requested date span (400/422, e.g. straddling its
                    # historical cutoff), shrink the window to capture right up to the boundary.
                    span_days = (cur_end - w_start).days
                    if ("API error (400" in msg or "API error (422" in msg) and span_days >= 14:
                        window_days = max(7, span_days // 2)
                        continue
                    # Preserve all already-fetched recent windows when an older window hits a
                    # bank historical limit, rate limit, timeout, or transient server error.
                    if txs or cur_end < date_to:
                        logger.warning(
                            "Stopping Enable Banking history walk at %s..%s (%s); "
                            "preserving %d fetched transactions",
                            w_start,
                            cur_end,
                            msg,
                            len(txs),
                        )
                        break
                    raise

                for tx in batch:
                    if tx.dedup_key not in seen_dedup:
                        seen_dedup.add(tx.dedup_key)
                        txs.append(tx)

                if raw_count == 0:
                    consecutive_empty += 1
                    if consecutive_empty >= _EMPTY_WINDOWS_STOP:
                        break
                    cur_end = w_start - timedelta(days=1)
                    continue

                consecutive_empty = 0
                earliest = min((t.booked_at.date() for t in batch), default=None)
                # Guard against banks (e.g. PayPal) that silently truncate at ~150 items without
                # returning a continuation_key: overlap at earliest returned date and keep walking.
                if (
                    raw_count >= _TRUNCATION_HINT_COUNT
                    and not used_continuation
                    and earliest is not None
                    and w_start < earliest < cur_end
                ):
                    cur_end = earliest
                else:
                    cur_end = w_start - timedelta(days=1)

        return txs
