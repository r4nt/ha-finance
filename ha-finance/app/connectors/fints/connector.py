"""Strictly read-only FinTS 3.0 (HBCI) connector for DKB and comdirect.

Read-only invariant is enforced at the wire layer by _ReadOnlyFinTSHTTPSConnection,
which inspects every outbound HBCI segment (including HNVSD inner envelopes and HKTAN targets)
against a strict read-only segment allowlist, blocks HTTP redirects, and enforces timeouts.
Only hardcoded DKB and comdirect HTTPS endpoints are allowed (no arbitrary URL SSRF surface).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
import re
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any

import requests
from fints.client import FinTS3PinTanClient, FinTSClientMode, NeedTANResponse
from fints.connection import FinTSHTTPSConnection
from fints.exceptions import (
    FinTSClientError,
    FinTSClientPINError,
    FinTSClientTemporaryAuthError,
    FinTSConnectionError,
    FinTSDialogError,
    FinTSSCARequiredError,
    FinTSUnsupportedOperation,
)
from fints.formals import StatementFormat
from fints.message import FinTSInstituteMessage, FinTSMessage
from fints.models import SEPAAccount

from app.connectors.base import (
    ALIAS_RE,
    PLACEHOLDER_TX_IDS,
    ConnectorAuthRequiredError,
    ConnectorError,
    WriteMethodBlockedError,
    load_fresh_vault_map,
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
from app.security.doc_vault import MAX_DOC_BYTES, DocumentVault, sanitize_doc_filename
from app.security.vault import SecretVault

logger = logging.getLogger(__name__)

FINTS_CONNECTIONS_NAMESPACE = "fints_connections"
FINTS_PENDING_TAN_NAMESPACE = "fints_pending_tan"

_PENDING_TAN_TTL = timedelta(minutes=15)
_SCA_VALID_DAYS = 90
_ALLOWED_MATRIX_MIMES = frozenset(
    {"image/png", "image/jpeg", "image/gif", "image/bmp", "image/webp"}
)
_MAX_MATRIX_BYTES = 262_144
_FINTS_HTTP_TIMEOUT = (10.0, 30.0)

# Wire-level read-only HBCI segment allowlist (blocks HKCCS/HKCCM/HKDSE/HKIPZ/HKVPP/HKVPA/etc.)
ALLOWED_READONLY_HBCI_SEGMENTS = frozenset(
    {
        "HNHBK",
        "HNHBS",
        "HNVSK",
        "HNVSD",
        "HNSHK",
        "HNSHA",
        "HKIDN",
        "HKVVB",
        "HKSYN",
        "HKTAB",
        "HKTAN",
        "HKEND",
        "HKSPA",
        "HKSAL",
        "HKKAZ",
        "HKCAZ",
        # Read-only credit card queries (DKB / Sparkassen Visa Credit)
        "DKKKU",
        "DKKKS",
        # Read-only electronic PDF bank statement queries
        "HKKAU",
        "HKEKA",
        "HKEKP",
    }
)
_CARD_KEYWORDS = ("visa", "mastercard", "kreditkarte", "credit", "card")
_SAVINGS_KEYWORDS = ("tagesgeld", "spar", "savings")
_HBCI_DATE8_RE = re.compile(r"\A([12][0-9]{3})([01][0-9])([0-3][0-9])\Z", re.ASCII)
_MAX_STATEMENTS_PER_SYNC = 24

FINTS_PRESETS: dict[str, dict[str, str]] = {
    "dkb": {
        "institution_name": "DKB",
        "blz": "12030000",
        "server": "https://fints.dkb.de/fints",
        "country": "DE",
    },
    "comdirect": {
        "institution_name": "comdirect",
        "blz": "20041133",
        "server": "https://fints.comdirect.de/fints",
        "country": "DE",
    },
}


class FinTSError(ConnectorError):
    """Sanitized FinTS configuration, connection, or protocol error."""


class FinTSAuthRequiredError(FinTSError, ConnectorAuthRequiredError):
    """Raised when FinTS requires interactive TAN / SCA approval or PIN correction."""


_AUTH_ERROR_MAP: tuple[tuple[type[Exception], str], ...] = (
    (FinTSClientPINError, "Bank rejected FinTS PIN — update PIN before retrying"),
    (FinTSClientTemporaryAuthError, "Bank temporarily locked online access — unlock with bank"),
    (FinTSSCARequiredError, "Strong customer authentication (SCA) required by bank"),
)
_GENERIC_ERROR_MAP: tuple[tuple[type[Exception], str], ...] = (
    (WriteMethodBlockedError, "Blocked non-read-only FinTS operation"),
    (FinTSConnectionError, "Could not reach bank FinTS server (connection/timeout error)"),
    (FinTSUnsupportedOperation, "Requested FinTS operation is not supported by this bank"),
)


def _sanitize_fints_exception(exc: Exception) -> FinTSError:
    """Convert raw python-fints/network errors into safe UI messages (never leak PIN/PII)."""
    if isinstance(exc, FinTSError):
        return exc
    for cls, msg in _AUTH_ERROR_MAP:
        if isinstance(exc, cls):
            return FinTSAuthRequiredError(msg)
    for cls, msg in _GENERIC_ERROR_MAP:
        if isinstance(exc, cls):
            return FinTSError(msg)
    if isinstance(exc, (FinTSDialogError, FinTSClientError)):
        return FinTSError(f"Bank FinTS dialog failed ({type(exc).__name__})")
    return FinTSError(f"FinTS request failed ({type(exc).__name__})")


def _assert_readonly_hbci_segments(segments: Any) -> None:
    """Recursively verify every outbound HBCI segment is in ALLOWED_READONLY_HBCI_SEGMENTS."""
    for seg in segments or ():
        seg_type = str(getattr(getattr(seg, "header", None), "type", "") or "").upper()
        if seg_type not in ALLOWED_READONLY_HBCI_SEGMENTS:
            raise WriteMethodBlockedError(f"FinTS segment {seg_type!r} blocked by allowlist")
        if seg_type == "HKTAN":
            ref_seg = getattr(seg, "segment_type", None)
            if ref_seg and str(ref_seg).upper() not in ALLOWED_READONLY_HBCI_SEGMENTS:
                raise WriteMethodBlockedError(f"FinTS HKTAN targeting {ref_seg!r} blocked")
        if seg_type == "HNVSD":
            inner = getattr(getattr(seg, "data", None), "segments", None)
            if inner is not None:
                _assert_readonly_hbci_segments(inner)


class _ReadOnlyFinTSHTTPSConnection(FinTSHTTPSConnection):
    """FinTS HTTPS transport enforcing read-only HBCI allowlist, no redirects, and timeouts."""

    def send(self, msg: FinTSMessage) -> FinTSInstituteMessage:
        _assert_readonly_hbci_segments(msg.segments)
        try:
            r = self.session.post(
                self.url,
                data=base64.b64encode(msg.render_bytes()),
                headers={"Content-Type": "text/plain"},
                allow_redirects=False,
                timeout=_FINTS_HTTP_TIMEOUT,
            )
        except (requests.RequestException, OSError) as exc:
            raise FinTSConnectionError(f"FinTS transport error ({type(exc).__name__})") from exc
        if 300 <= r.status_code < 400:
            raise FinTSConnectionError(f"Blocked HTTP redirect ({r.status_code}) from FinTS server")
        if r.status_code < 200 or r.status_code > 299:
            raise FinTSConnectionError(f"Bad status code {r.status_code}")
        return FinTSInstituteMessage(segments=base64.b64decode(r.content.decode("iso-8859-1")))


def _close_client_session(client: Any) -> None:
    sess = getattr(getattr(client, "connection", None), "session", None)
    if sess is not None and hasattr(sess, "close"):
        sess.close()


def _b64_enc(data: bytes | None) -> str | None:
    return base64.b64encode(data).decode("ascii") if data else None


def _b64_dec(text: str | None) -> bytes | None:
    return base64.b64decode(text) if text else None


def _to_date(raw: Any) -> date | None:
    if isinstance(raw, datetime):
        return raw.date()
    if isinstance(raw, date):
        return raw
    text = str(raw or "").strip()
    if m := _HBCI_DATE8_RE.fullmatch(text):
        try:
            return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            return None
    if len(text) >= 10:
        with contextlib.suppress(ValueError):
            return date.fromisoformat(text[:10])
    return None


def _parse_hbci_decimal(raw: Any) -> Decimal | None:
    if isinstance(raw, Decimal):
        return raw if raw.is_finite() else None
    text = str(raw or "").strip().replace(" ", "")
    if not text:
        return None
    if "," in text and "." in text:
        text = text.replace(".", "").replace(",", ".")
    elif "," in text:
        text = text.replace(",", ".")
    try:
        val = Decimal(text)
    except InvalidOperation:
        return None
    return val if val.is_finite() else None


def _mask_card_number(raw: str | None) -> str:
    digits = re.sub(r"\s+", "", str(raw or ""))
    if len(digits) <= 4:
        return digits
    return f"****{digits[-4:]}"


def _classify_account_type(*, upd_type: Any, product_name: str, supports_dkkku: bool) -> str:
    low = product_name.lower()
    if supports_dkkku or any(k in low for k in _CARD_KEYWORDS):
        return AccountType.CREDIT_CARD.value
    try:
        t_int = int(upd_type) if upd_type is not None else -1
    except (TypeError, ValueError):
        t_int = -1
    if 50 <= t_int <= 59:
        return AccountType.CREDIT_CARD.value
    if (10 <= t_int <= 29) or any(k in low for k in _SAVINGS_KEYWORDS):
        return AccountType.SAVINGS.value
    return AccountType.CHECKING.value


def _discover_all_accounts(
    client: FinTS3PinTanClient, sepa_accounts: list[SEPAAccount], *, blz: str
) -> list[dict[str, Any]]:
    """Merge SEPA checking accounts with HIUPD accounts (including DKB Visa credit cards)."""
    info: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        info = client.get_information() or {}
    upd_accounts: list[dict[str, Any]] = list(info.get("accounts") or [])

    # Build lookup of allowed FinTS operations per (iban, account_number) from HIUPD
    upd_by_iban: dict[str, dict[str, Any]] = {}
    upd_by_num: dict[str, dict[str, Any]] = {}
    for u in upd_accounts:
        iban = str(u.get("iban") or "").strip().upper()
        num = str(u.get("account_number") or "").strip()
        if iban:
            upd_by_iban[iban] = u
        if num:
            upd_by_num[num] = u

    def _upd_ops(u: dict[str, Any] | None) -> set[str]:
        if not u:
            return set()
        ops = u.get("supported_operations") or {}
        out: set[str] = set()
        for op, enabled in ops.items():
            if not enabled:
                continue
            vals = getattr(op, "value", ())
            if isinstance(vals, (list, tuple, set)):
                out.update(str(v).upper() for v in vals)
        # Also inspect raw HIUPD segments for DKKKU/DKKKS/HKKAU/HKEKA
        return out

    # Inspect raw HIUPD segments directly so custom segments like DKKKU/DKKKS are always detected
    raw_ops_by_num: dict[str, set[str]] = {}
    raw_ops_by_iban: dict[str, set[str]] = {}
    with contextlib.suppress(Exception):
        for seg in client.upd.find_segments("HIUPD"):
            segs_allowed = {
                str(getattr(at, "transaction", "") or "").upper()
                for at in (getattr(seg, "allowed_transactions", None) or ())
            }
            s_iban = str(getattr(seg, "iban", "") or "").strip().upper()
            acct_info = getattr(seg, "account_information", None)
            s_num = str(getattr(acct_info, "account_number", "") or "").strip()
            if s_iban:
                raw_ops_by_iban[s_iban] = segs_allowed
            if s_num:
                raw_ops_by_num[s_num] = segs_allowed

    merged: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for acct in sepa_accounts:
        d = _sepa_to_dict(acct)
        iban = str(d.get("iban") or "").upper()
        num = str(d.get("accountnumber") or "")
        upd_match = upd_by_iban.get(iban) or upd_by_num.get(num)
        ops = (
            _upd_ops(upd_match) | raw_ops_by_iban.get(iban, set()) | raw_ops_by_num.get(num, set())
        )
        prod = str((upd_match or {}).get("product_name") or "").strip()
        supports_dkkku = "DKKKU" in ops
        acct_type = _classify_account_type(
            upd_type=(upd_match or {}).get("type"),
            product_name=prod,
            supports_dkkku=supports_dkkku,
        )
        d.update(
            {
                "product_name": prod or None,
                "account_type": acct_type,
                "currency": str((upd_match or {}).get("currency") or "EUR").upper()[:3],
                "supports_dkkku": supports_dkkku,
                "supports_hkkaz": bool({"HKKAZ", "HKCAZ"} & ops) or not supports_dkkku,
                "supports_statements": bool({"HKKAU", "HKEKA", "HKEKP"} & ops),
                "credit_card_number": num if acct_type == AccountType.CREDIT_CARD.value else None,
            }
        )
        if acct_type == AccountType.CREDIT_CARD.value and not iban and num:
            d["stable_id"] = f"{d.get('blz') or blz}:card:{num[-4:]}"
        seen_ids.add(str(d["stable_id"]).upper())
        merged.append(d)

    # Also add HIUPD-only credit cards (DKB Visa Credit cards often have no IBAN and are omitted
    # from get_sepa_accounts()!)
    for u in upd_accounts:
        iban = str(u.get("iban") or "").strip().upper()
        num = str(u.get("account_number") or "").strip()
        if not num and not iban:
            continue
        ops = _upd_ops(u) | raw_ops_by_iban.get(iban, set()) | raw_ops_by_num.get(num, set())
        prod = str(u.get("product_name") or "").strip()
        supports_dkkku = "DKKKU" in ops
        acct_type = _classify_account_type(
            upd_type=u.get("type"), product_name=prod, supports_dkkku=supports_dkkku
        )
        if acct_type != AccountType.CREDIT_CARD.value and not supports_dkkku:
            continue
        u_blz = str(getattr(u.get("bank_identifier"), "bank_code", None) or blz).strip()
        last4 = (num[-4:] if len(num) >= 4 else num) or (iban[-4:] if len(iban) >= 4 else "card")
        stable_id = iban or f"{u_blz}:card:{last4}"
        if stable_id.upper() in seen_ids:
            continue
        seen_ids.add(stable_id.upper())
        merged.append(
            {
                "iban": iban or None,
                "bic": None,
                "accountnumber": num or None,
                "subaccount": str(u.get("subaccount_number") or "").strip() or None,
                "blz": u_blz,
                "stable_id": stable_id,
                "product_name": prod or "Visa Credit",
                "account_type": AccountType.CREDIT_CARD.value,
                "currency": str(u.get("currency") or "EUR").upper()[:3],
                "supports_dkkku": supports_dkkku,
                "supports_hkkaz": bool({"HKKAZ", "HKCAZ"} & ops),
                "supports_statements": bool({"HKKAU", "HKEKA", "HKEKP"} & ops),
                "credit_card_number": num or None,
            }
        )
    return merged


def parse_dikku_responses(
    responses: list[Any],
    *,
    account_external_id: str,
    provider: str = "fints",
) -> tuple[Decimal | None, str, list[CanonicalTransaction]]:
    """Parse raw FinTS DIKKU credit-card response segments into (balance, currency, txs).

    Supports DKB / Sparkasse DIKKU2 DEG layouts where each segment holds optional card balance
    and transaction DEGs with [card_no, value_date, booked_date, orig_amt, orig_ccy, orig_sign,
    settled_amt, settled_ccy, settled_sign, fx_rate, description...].
    """
    card_balance: Decimal | None = None
    card_currency = "EUR"
    txs: list[CanonicalTransaction] = []

    for seg in responses or ():
        elements = getattr(seg, "_additional_data", None)
        if not elements:
            continue
        for elem in elements:
            if not isinstance(elem, (list, tuple)) or len(elem) < 3:
                continue
            parts = [str(p).strip() if p is not None else "" for p in elem]

            # Card balance DEG: [amount, currency, C/D, date?] (3..5 elements, no tx description)
            if len(parts) <= 5 and parts[2].upper() in {"C", "D"}:
                bal_val = _parse_hbci_decimal(parts[0])
                if bal_val is not None:
                    card_balance = -abs(bal_val) if parts[2].upper() == "D" else abs(bal_val)
                    if parts[1] and len(parts[1]) == 3 and parts[1].isalpha():
                        card_currency = parts[1].upper()
                continue

            # Transaction DEG: locate the pair of YYYYMMDD dates (value_date, booked_date)
            date_pos: int | None = None
            for idx in range(min(3, len(parts) - 2)):
                if _HBCI_DATE8_RE.fullmatch(parts[idx]) and _HBCI_DATE8_RE.fullmatch(
                    parts[idx + 1]
                ):
                    date_pos = idx
                    break
            if date_pos is None:
                continue

            val_date = _to_date(parts[date_pos])
            booked_date = _to_date(parts[date_pos + 1]) or val_date
            if booked_date is None:
                continue

            tail = parts[date_pos + 2 :]
            # Standard DKB DIKKU layout after the 2 dates:
            # [orig_amt, orig_ccy, orig_sign, eur_amt, eur_ccy, eur_sign, fx_rate, desc...]
            # Shorter variant (EUR-only): [eur_amt, eur_ccy, eur_sign, desc...]
            amount: Decimal | None = None
            currency = "EUR"
            orig_amount: str | None = None
            orig_ccy: str | None = None
            desc_parts: list[str] = []

            if len(tail) >= 6 and tail[5].upper() in {"C", "D"}:
                settled = _parse_hbci_decimal(tail[3])
                if settled is not None:
                    amount = -abs(settled) if tail[5].upper() == "D" else abs(settled)
                    currency = (tail[4] or "EUR").upper()[:3]
                    if tail[0] and tail[1]:
                        orig_amount = tail[0]
                        orig_ccy = tail[1].upper()[:3]
                    # Skip optional FX rate at tail[6] if numeric
                    desc_start = (
                        7 if (len(tail) > 7 and _parse_hbci_decimal(tail[6]) is not None) else 6
                    )
                    desc_parts = [p for p in tail[desc_start:] if p and p not in {"J", "N"}]
            elif len(tail) >= 3 and tail[2].upper() in {"C", "D"}:
                settled = _parse_hbci_decimal(tail[0])
                if settled is not None:
                    amount = -abs(settled) if tail[2].upper() == "D" else abs(settled)
                    currency = (tail[1] or "EUR").upper()[:3]
                    desc_parts = [p for p in tail[3:] if p and p not in {"J", "N"}]

            if amount is None:
                continue

            signed_amount = quantize_money(amount)
            description = re.sub(r"\s+", " ", " ".join(desc_parts)).strip() or "Visa-Umsatz"
            merchant = description[:80]
            dedup_key = compute_tx_dedup_key(
                provider=provider,
                account_external_id=account_external_id,
                provider_tx_id=None,
                booked_date=booked_date.isoformat(),
                amount=signed_amount,
                currency=currency,
                description=description,
                counterparty=merchant,
            )
            raw_payload: dict[str, Any] = {
                "source": "fints_dikku",
                "card_masked": _mask_card_number(parts[0]) if date_pos > 0 else None,
                "value_date": val_date.isoformat() if val_date else None,
            }
            if orig_amount and orig_ccy and orig_ccy != currency:
                raw_payload["original_amount"] = orig_amount
                raw_payload["original_currency"] = orig_ccy

            txs.append(
                CanonicalTransaction(
                    provider=provider,
                    account_external_id=account_external_id,
                    booked_at=datetime(
                        booked_date.year, booked_date.month, booked_date.day, tzinfo=UTC
                    ),
                    value_date=val_date or booked_date,
                    amount=signed_amount,
                    currency=currency,
                    status=TransactionStatus.BOOKED,
                    counterparty_name=merchant,
                    description=description[:2000],
                    merchant_raw=merchant,
                    dedup_key=dedup_key,
                    raw_external_id=dedup_key,
                    raw_payload=raw_payload,
                )
            )
    return card_balance, card_currency, txs


def _sepa_to_dict(acct: SEPAAccount) -> dict[str, Any]:
    iban = (acct.iban or "").strip().upper()
    acc_num, blz = (acct.accountnumber or "").strip(), (acct.blz or "").strip()
    return {
        "iban": iban or None,
        "bic": (acct.bic or "").strip() or None,
        "accountnumber": acc_num or None,
        "subaccount": (acct.subaccount or "").strip() or None,
        "blz": blz or None,
        "stable_id": iban or f"{blz}:{acc_num}",
    }


def _dict_to_sepa(m: dict[str, Any]) -> SEPAAccount:
    return SEPAAccount(
        iban=m.get("iban"),
        bic=m.get("bic"),
        accountnumber=m.get("accountnumber"),
        subaccount=m.get("subaccount"),
        blz=m.get("blz"),
    )


def _extract_tan_challenge_payload(
    *, conn_id: str, tan_resp: NeedTANResponse, dialog_data: bytes, client_data: bytes
) -> dict[str, Any]:
    matrix_mime = matrix_b64 = None
    if getattr(tan_resp, "challenge_matrix", None):
        mime, img_bytes = tan_resp.challenge_matrix
        norm = str(mime or "").strip().lower()
        if (
            isinstance(img_bytes, (bytes, bytearray))
            and norm in _ALLOWED_MATRIX_MIMES
            and 0 < len(img_bytes) <= _MAX_MATRIX_BYTES
        ):
            matrix_mime, matrix_b64 = norm, base64.b64encode(bytes(img_bytes)).decode("ascii")

    return {
        "conn_id": conn_id,
        "challenge": str(getattr(tan_resp, "challenge", "") or "Approve in your banking app"),
        "decoupled": bool(getattr(tan_resp, "decoupled", False)),
        "matrix_mime": matrix_mime,
        "matrix_b64": matrix_b64,
        "dialog_data_b64": _b64_enc(dialog_data),
        "client_data_b64": _b64_enc(client_data),
        "tan_response_b64": _b64_enc(tan_resp.get_data()),
        "created_at": datetime.now(UTC).isoformat(),
    }


class FinTSConnector:
    """Strictly read-only FinTS 3.0 connector for DKB and comdirect."""

    provider_name = "fints"
    VAULT_NAMESPACES = (FINTS_CONNECTIONS_NAMESPACE, FINTS_PENDING_TAN_NAMESPACE)

    def __init__(self, vault: SecretVault, *, doc_vault: DocumentVault | None = None) -> None:
        self._vault = vault
        self._doc_vault = doc_vault
        self._lock = asyncio.Lock()
        self._auto_polling_conns: set[str] = set()

    def mark_auto_polling(self, conn_id: str, active: bool = True) -> None:
        cid = conn_id.strip().lower()
        if active:
            self._auto_polling_conns.add(cid)
        else:
            self._auto_polling_conns.discard(cid)

    def _load_connections(self) -> dict[str, dict[str, Any]]:
        return dict(self._vault.get_json(FINTS_CONNECTIONS_NAMESPACE) or {})

    def _update_connection_state(self, conn_id: str, **updates: Any) -> None:
        """Reload vault and patch one connection without clobbering sibling state."""
        conns = self._load_connections()
        if conn_id in conns:
            conns[conn_id].update(updates)
            self._vault.set_json(FINTS_CONNECTIONS_NAMESPACE, conns)

    def _load_fresh_pending_tans(self) -> dict[str, dict[str, Any]]:
        return load_fresh_vault_map(self._vault, FINTS_PENDING_TAN_NAMESPACE, _PENDING_TAN_TTL)

    def list_connections_summary(self) -> list[dict[str, Any]]:
        """Return non-sensitive metadata for Ingress UI display (never returns PIN)."""
        conns, pending = self._load_connections(), self._load_fresh_pending_tans()
        rows: list[dict[str, Any]] = []
        for cid, c in sorted(conns.items()):
            accts = c.get("accounts") or []
            card_cnt = sum(
                1 for a in accts if a.get("account_type") == AccountType.CREDIT_CARD.value
            )
            rows.append(
                {
                    "conn_id": cid,
                    "institution_name": c.get("institution_name", cid),
                    "blz": c.get("blz", ""),
                    "account_count": len(accts),
                    "card_count": card_cnt,
                    "credit_cards_only": bool(c.get("credit_cards_only", False)),
                    "archive_statements": bool(c.get("archive_statements", True)),
                    "needs_sca": bool(c.get("needs_sca") or cid in pending),
                }
            )
        return rows

    def get_pending_tan(self, conn_id: str | None = None) -> dict[str, Any] | None:
        pending = self._load_fresh_pending_tans()
        item = pending.get(conn_id) if conn_id else next(iter(pending.values()), None)
        if not item:
            return None
        cid = str(item.get("conn_id") or "")
        return {
            **{
                k: item.get(k)
                for k in ("conn_id", "challenge", "decoupled", "matrix_mime", "matrix_b64")
            },
            "auto_polling": cid in self._auto_polling_conns,
        }

    def configure_connection(
        self,
        *,
        preset: str,
        conn_id: str,
        user_id: str,
        pin: str,
        product_id: str,
        customer_id: str = "",
        tan_mechanism: str = "",
        tan_medium: str = "",
        credit_cards_only: bool = False,
        archive_statements: bool = True,
    ) -> dict[str, Any]:
        """Store DKB or comdirect FinTS settings encrypted in /data/vault."""
        cid = conn_id.strip().lower()
        if not ALIAS_RE.match(cid):
            raise FinTSError("Connection alias must be 1-48 lowercase letters, digits, - or _")
        if not user_id.strip() or not pin:
            raise FinTSError("User ID / Zugangsnummer and PIN are required")
        if not product_id.strip():
            raise FinTSError("FinTS product_id is required by German banks")

        preset_cfg = FINTS_PRESETS.get(preset.strip().lower())
        if preset_cfg is None:
            raise FinTSError(f"Unsupported bank preset {preset!r} (supported: dkb, comdirect)")

        conns = self._load_connections()
        existing = conns.get(cid, {})
        new_uid, new_cid = user_id.strip(), customer_id.strip() or None
        id_changed = bool(existing) and (
            existing.get("blz") != preset_cfg["blz"]
            or existing.get("user_id") != new_uid
            or existing.get("customer_id") != new_cid
        )
        new_mech = tan_mechanism.strip() or (None if id_changed else existing.get("tan_mechanism"))
        new_med = tan_medium.strip() or (None if id_changed else existing.get("tan_medium"))
        mech_changed = bool(existing) and new_mech != existing.get("tan_mechanism")
        med_changed = bool(existing) and new_med != existing.get("tan_medium")

        pending = self._load_fresh_pending_tans()
        if pending.pop(cid, None) is not None:
            self._vault.set_json(FINTS_PENDING_TAN_NAMESPACE, pending)

        conns[cid] = {
            **preset_cfg,
            "preset": preset.strip().lower(),
            "user_id": new_uid,
            "customer_id": new_cid,
            "pin": pin,
            "product_id": product_id.strip(),
            "tan_mechanism": new_mech,
            "tan_medium": new_med,
            "credit_cards_only": bool(credit_cards_only),
            "archive_statements": bool(archive_statements),
            "client_data_b64": None
            if (id_changed or mech_changed)
            else existing.get("client_data_b64"),
            "accounts": [] if id_changed else existing.get("accounts", []),
            "last_sca_at": None if id_changed else existing.get("last_sca_at"),
            "needs_sca": (
                True
                if (id_changed or mech_changed or med_changed)
                else existing.get("needs_sca", True)
            ),
            "last_auth_error": None,
        }
        self._vault.set_json(FINTS_CONNECTIONS_NAMESPACE, conns)
        return {
            "conn_id": cid,
            "institution_name": preset_cfg["institution_name"],
            "blz": preset_cfg["blz"],
        }

    @staticmethod
    def _build_client(
        conn_cfg: dict[str, Any], *, mode: FinTSClientMode, from_data: bytes | None = None
    ) -> FinTS3PinTanClient:
        kwargs: dict[str, Any] = {"product_id": conn_cfg["product_id"], "mode": mode}
        if from_data is not None:
            kwargs["from_data"] = from_data
        if conn_cfg.get("customer_id"):
            kwargs["customer_id"] = conn_cfg["customer_id"]
        if conn_cfg.get("tan_medium"):
            kwargs["tan_medium"] = conn_cfg["tan_medium"]

        client = FinTS3PinTanClient(
            conn_cfg["blz"], conn_cfg["user_id"], conn_cfg["pin"], conn_cfg["server"], **kwargs
        )
        _close_client_session(client)
        client.connection = _ReadOnlyFinTSHTTPSConnection(conn_cfg["server"])

        # Re-apply explicit config after from_data init (fints _set_data_v1 overwrites them)
        if conn_cfg.get("tan_medium"):
            client.selected_tan_medium = str(conn_cfg["tan_medium"])
        if conn_cfg.get("tan_mechanism"):
            client.set_tan_mechanism(str(conn_cfg["tan_mechanism"]))
        return client

    @staticmethod
    def _select_tan_mechanism(client: FinTS3PinTanClient, conn_cfg: dict[str, Any]) -> str | None:
        if not client.get_tan_mechanisms():
            client.set_tan_mechanism(None)
            client.fetch_tan_mechanisms()

        mechanisms = client.get_tan_mechanisms() or {}
        if conn_cfg.get("tan_mechanism"):
            mech = str(conn_cfg["tan_mechanism"])
            if mechanisms and mech not in mechanisms:
                raise FinTSError(f"Configured TAN mechanism {mech!r} is not offered by this bank")
            client.set_tan_mechanism(mech)
            return mech
        if not mechanisms:
            return None

        chosen = next((c for c in ("940", "902", "921", "922", "901") if c in mechanisms), None)
        if chosen is None:
            chosen = next(
                (
                    str(c)
                    for c, p in mechanisms.items()
                    if getattr(p, "decoupled_max_poll_number", None)
                ),
                next(iter(mechanisms)),
            )
        client.set_tan_mechanism(chosen)
        return str(chosen)

    def _run_interactive_dialog(
        self,
        conn_id: str,
        cfg: dict[str, Any],
        from_data: bytes | None,
        action: Callable[[FinTS3PinTanClient], tuple[dict[str, Any] | None, list[SEPAAccount]]],
    ) -> dict[str, Any]:
        client = self._build_client(cfg, mode=FinTSClientMode.INTERACTIVE, from_data=from_data)
        try:
            pending_payload, sepa_accounts = action(client)
            encoded_state = _b64_enc(client.deconstruct(including_private=True))
            pending_all = self._load_fresh_pending_tans()

            if pending_payload is not None:
                pending_payload["client_data_b64"] = encoded_state
                pending_all[conn_id] = pending_payload
                self._vault.set_json(FINTS_PENDING_TAN_NAMESPACE, pending_all)
                self._update_connection_state(
                    conn_id,
                    tan_mechanism=cfg.get("tan_mechanism"),
                    tan_medium=cfg.get("tan_medium"),
                    client_data_b64=encoded_state,
                    needs_sca=True,
                    last_auth_error=None,
                )
                return {
                    "status": "tan_required",
                    "conn_id": conn_id,
                    "challenge": pending_payload["challenge"],
                    "decoupled": pending_payload["decoupled"],
                }

            if pending_all.pop(conn_id, None) is not None:
                self._vault.set_json(FINTS_PENDING_TAN_NAMESPACE, pending_all)

            discovered = _discover_all_accounts(
                client, sepa_accounts, blz=str(cfg.get("blz") or "")
            )
            self._update_connection_state(
                conn_id,
                tan_mechanism=cfg.get("tan_mechanism"),
                tan_medium=cfg.get("tan_medium"),
                client_data_b64=encoded_state,
                accounts=discovered,
                last_sca_at=datetime.now(UTC).isoformat(),
                needs_sca=False,
                last_auth_error=None,
            )
            card_count = sum(
                1 for a in discovered if a.get("account_type") == AccountType.CREDIT_CARD.value
            )
            return {
                "status": "connected",
                "conn_id": conn_id,
                "institution_name": cfg["institution_name"],
                "account_count": len(discovered),
                "card_count": card_count,
            }
        except Exception as exc:
            sanitized = _sanitize_fints_exception(exc)
            if isinstance(sanitized, FinTSAuthRequiredError):
                self._update_connection_state(
                    conn_id, needs_sca=True, last_auth_error=str(sanitized)
                )
            raise sanitized from exc
        finally:
            _close_client_session(client)

    def _connect_and_discover_sync(self, conn_id: str) -> dict[str, Any]:
        cfg = self._load_connections().get(conn_id)
        if not cfg:
            raise FinTSError(f"Unknown FinTS connection {conn_id!r}")

        def _action(client: FinTS3PinTanClient) -> tuple[dict[str, Any] | None, list[SEPAAccount]]:
            if chosen := self._select_tan_mechanism(client, cfg):
                cfg["tan_mechanism"] = chosen

            mechs = client.get_tan_mechanisms() or {}
            if (
                client.get_current_tan_mechanism() in mechs
                and client.is_tan_media_required()
                and not cfg.get("tan_medium")
            ):
                media = client.get_tan_media()
                if media and len(media) >= 2 and media[1]:
                    first = media[1][0]
                    if getattr(first, "tan_medium_name", None):
                        cfg["tan_medium"] = str(first.tan_medium_name)
                        client.set_tan_medium(first)
                else:
                    client.selected_tan_medium = ""

            client.init_tan_response = None
            with client:
                if client.init_tan_response is not None:
                    return (
                        _extract_tan_challenge_payload(
                            conn_id=conn_id,
                            tan_resp=client.init_tan_response,
                            dialog_data=client.pause_dialog(),
                            client_data=b"",
                        ),
                        [],
                    )
                res = client.get_sepa_accounts()
                if isinstance(res, NeedTANResponse):
                    return (
                        _extract_tan_challenge_payload(
                            conn_id=conn_id,
                            tan_resp=res,
                            dialog_data=client.pause_dialog(),
                            client_data=b"",
                        ),
                        [],
                    )
                return None, list(res or [])

        return self._run_interactive_dialog(
            conn_id, cfg, _b64_dec(cfg.get("client_data_b64")), _action
        )

    def _submit_tan_sync(self, conn_id: str, tan_code: str) -> dict[str, Any]:
        cfg = self._load_connections().get(conn_id)
        if not cfg:
            raise FinTSError(f"Unknown FinTS connection {conn_id!r}")
        pending = self._load_fresh_pending_tans().get(conn_id)
        if not pending:
            raise FinTSError("No active TAN challenge found (it may have expired — start again)")

        client_data = _b64_dec(pending.get("client_data_b64"))
        dialog_data = _b64_dec(pending.get("dialog_data_b64"))
        tan_blob = _b64_dec(pending.get("tan_response_b64"))
        if not client_data or not dialog_data or not tan_blob:
            raise FinTSError("Corrupted pending TAN state — please reconnect")

        tan_resp = NeedTANResponse.from_data(tan_blob)
        tan_resp.decoupled = bool(pending.get("decoupled", False))  # fints==5.0.1 drops this flag

        def _action(client: FinTS3PinTanClient) -> tuple[dict[str, Any] | None, list[SEPAAccount]]:
            with client.resume_dialog(dialog_data):
                res = client.send_tan(tan_resp, tan_code.strip())
                if isinstance(res, NeedTANResponse):
                    return (
                        _extract_tan_challenge_payload(
                            conn_id=conn_id,
                            tan_resp=res,
                            dialog_data=client.pause_dialog(),
                            client_data=b"",
                        ),
                        [],
                    )
                if isinstance(res, list) and res and isinstance(res[0], SEPAAccount):
                    return None, list(res)
                accts_res = client.get_sepa_accounts()
                if isinstance(accts_res, NeedTANResponse):
                    return (
                        _extract_tan_challenge_payload(
                            conn_id=conn_id,
                            tan_resp=accts_res,
                            dialog_data=client.pause_dialog(),
                            client_data=b"",
                        ),
                        [],
                    )
                return None, list(accts_res or [])

        return self._run_interactive_dialog(conn_id, cfg, client_data, _action)

    async def connect_and_discover(self, conn_id: str) -> dict[str, Any]:
        async with self._lock:
            return await asyncio.to_thread(self._connect_and_discover_sync, conn_id)

    async def submit_tan(self, conn_id: str, tan_code: str = "") -> dict[str, Any]:
        async with self._lock:
            return await asyncio.to_thread(self._submit_tan_sync, conn_id, tan_code)

    async def remove_connection(self, conn_id: str) -> bool:
        """Delete one FinTS connection and any pending TAN state from /data/vault."""
        cid = conn_id.strip().lower()
        async with self._lock:
            conns = self._load_connections()
            removed = conns.pop(cid, None) is not None
            if removed:
                self._vault.set_json(FINTS_CONNECTIONS_NAMESPACE, conns)
            pending = self._load_fresh_pending_tans()
            if pending.pop(cid, None) is not None:
                self._vault.set_json(FINTS_PENDING_TAN_NAMESPACE, pending)
            return removed

    async def auth_status(self) -> list[AuthStatus]:
        conns = self._load_connections()
        if not conns:
            return [
                AuthStatus(
                    provider=self.provider_name,
                    account_label="banks",
                    state=AuthState.NOT_CONFIGURED,
                    message="No FinTS connections configured",
                )
            ]

        pending, now = self._load_fresh_pending_tans(), datetime.now(UTC)
        statuses: list[AuthStatus] = []
        for cid, cfg in sorted(conns.items()):
            label = str(cfg.get("institution_name") or cid)
            if cid in pending or cfg.get("needs_sca") or not cfg.get("last_sca_at"):
                msg = str(cfg.get("last_auth_error") or "FinTS TAN / App approval required")
                statuses.append(
                    AuthStatus(
                        provider=self.provider_name,
                        account_label=label,
                        state=AuthState.AUTH_REQUIRED,
                        message=msg,
                    )
                )
                continue

            last_sca = datetime.fromisoformat(str(cfg["last_sca_at"]))
            if last_sca.tzinfo is None:
                last_sca = last_sca.replace(tzinfo=UTC)
            valid_until = last_sca + timedelta(days=_SCA_VALID_DAYS)
            days = int((valid_until - now).total_seconds() // 86400)
            if days <= 0:
                state, msg = AuthState.AUTH_REQUIRED, "FinTS 90-day SCA elapsed — reconnect"
            elif days <= 14:
                state, msg = AuthState.EXPIRING_SOON, f"FinTS 90-day SCA expires in ~{days} days"
            else:
                state, msg = AuthState.OK, f"Connected (~{days}d remaining in 90d SCA window)"
            statuses.append(
                AuthStatus(
                    provider=self.provider_name,
                    account_label=label,
                    state=state,
                    valid_until=valid_until,
                    days_remaining=days,
                    message=msg,
                )
            )
        return statuses

    @staticmethod
    def _active_accounts_for_cfg(cfg: dict[str, Any]) -> list[dict[str, Any]]:
        accts: list[dict[str, Any]] = list(cfg.get("accounts") or [])
        if cfg.get("credit_cards_only"):
            return [a for a in accts if a.get("account_type") == AccountType.CREDIT_CARD.value]
        return accts

    async def fetch_accounts(self) -> list[CanonicalAccount]:
        results: list[CanonicalAccount] = []
        for cid, cfg in sorted(self._load_connections().items()):
            if cfg.get("needs_sca"):
                continue
            for acct in self._active_accounts_for_cfg(cfg):
                stable_id = str(acct["stable_id"])
                suffix = stable_id[-4:] if len(stable_id) >= 4 else stable_id
                raw_type = str(acct.get("account_type") or AccountType.CHECKING.value)
                try:
                    acct_type = AccountType(raw_type)
                except ValueError:
                    acct_type = AccountType.CHECKING
                prod = str(acct.get("product_name") or "").strip()
                inst = str(cfg.get("institution_name") or cid)
                alias = (
                    f"{inst} {prod} ({suffix})"
                    if prod and prod.lower() != inst.lower()
                    else f"{inst} ({suffix})"
                )[:120]
                card_digits = re.sub(r"\D+", "", stable_id)
                card_last4 = (
                    card_digits[-4:]
                    if acct_type == AccountType.CREDIT_CARD and len(card_digits) >= 4
                    else None
                )
                results.append(
                    CanonicalAccount(
                        provider=self.provider_name,
                        institution_name=inst,
                        institution_country=str(cfg.get("country") or "DE"),
                        external_id=stable_id,
                        alias=alias,
                        account_type=acct_type,
                        currency=str(acct.get("currency") or "EUR").upper()[:3],
                        iban=str(acct.get("iban") or "") or None,
                        card_last4=card_last4,
                        metadata={
                            "conn_id": cid,
                            "blz": cfg.get("blz"),
                            "product_name": prod or None,
                        },
                    )
                )
        return results

    def _find_conn_and_account(
        self, account_external_id: str
    ) -> tuple[str, dict[str, Any], dict[str, Any], SEPAAccount]:
        target = account_external_id.strip().upper()
        for cid, cfg in self._load_connections().items():
            for acct in cfg.get("accounts") or []:
                if str(acct.get("stable_id", "")).upper() == target:
                    return cid, cfg, acct, _dict_to_sepa(acct)
        raise FinTSError(f"No configured FinTS account matches {target}")

    def _existing_statement_ids(self, provider_bucket: str) -> set[str]:
        if self._doc_vault is None:
            return set()
        out: set[str] = set()
        for d in self._doc_vault.list_docs(provider_bucket):
            meta = d.get("metadata")
            if isinstance(meta, dict):
                sid = str(meta.get("fints_statement_id") or "").strip()
                if sid:
                    out.add(sid)
        return out

    def _archive_electronic_statements_sync(
        self,
        client: FinTS3PinTanClient,
        *,
        cfg: dict[str, Any],
        acct_meta: dict[str, Any],
        sepa: SEPAAccount,
    ) -> int:
        """Best-effort archive of HKKAU/HKEKA electronic PDF statements into DocumentVault."""
        if self._doc_vault is None or not cfg.get("archive_statements", True):
            return 0
        if not acct_meta.get("supports_statements"):
            return 0
        preset = str(cfg.get("preset") or "dkb").strip().lower()
        provider_bucket = preset if preset in {"dkb", "comdirect"} else "manual"
        stable_id = str(acct_meta["stable_id"])
        existing = self._existing_statement_ids(provider_bucket)
        archived = 0
        try:
            stmts = client.get_statements(sepa)
            if isinstance(stmts, NeedTANResponse) or not stmts:
                return 0
            for item in list(stmts)[:_MAX_STATEMENTS_PER_SYNC]:
                year = getattr(item, "year", None)
                num = getattr(item, "statement_number", None)
                if year is None or num is None:
                    continue
                stmt_id = f"{stable_id}:{year}:{num}"
                if stmt_id in existing:
                    continue
                resp = client.get_statement(
                    sepa, number=int(num), year=int(year), format=StatementFormat.PDF
                )
                if isinstance(resp, NeedTANResponse):
                    break
                raw_pdf = getattr(resp, "data", None)
                if (
                    isinstance(raw_pdf, (bytes, bytearray))
                    and len(raw_pdf) <= MAX_DOC_BYTES
                    and bytes(raw_pdf).startswith(b"%PDF-")
                ):
                    date_created = _to_date(getattr(item, "date_created", None))
                    prefix = date_created.isoformat() if date_created else f"{year}"
                    fname = sanitize_doc_filename(
                        f"{prefix}_{preset}_statement_{year}_{int(num):03d}.pdf",
                        fallback="statement.pdf",
                    )
                    inst_title = cfg.get("institution_name", preset)
                    self._doc_vault.put(
                        provider_bucket,
                        bytes(raw_pdf),
                        filename=fname,
                        content_type="application/pdf",
                        account_external_id=stable_id,
                        metadata={
                            "fints_statement_id": stmt_id,
                            "title": f"{inst_title} Statement {num}/{year}",
                            "date_creation": prefix,
                        },
                    )
                    existing.add(stmt_id)
                    archived += 1
        except (FinTSUnsupportedOperation, FinTSClientError, FinTSDialogError):
            logger.debug("FinTS electronic statements unavailable for %s", stable_id)
        except Exception:
            logger.debug("FinTS statement archival failed for %s", stable_id, exc_info=False)
        return archived

    def _fetch_balances_sync(self) -> list[BalanceSnapshot]:
        snapshots: list[BalanceSnapshot] = []
        now = datetime.now(UTC)

        for cid, cfg in sorted(self._load_connections().items()):
            active_accts = self._active_accounts_for_cfg(cfg)
            if cfg.get("needs_sca") or not active_accts:
                continue
            client = self._build_client(
                cfg,
                mode=FinTSClientMode.INTERACTIVE,
                from_data=_b64_dec(cfg.get("client_data_b64")),
            )
            client._bootstrap_mode = False  # noqa: SLF001
            hit_sca = False
            try:
                with client:
                    if client.init_tan_response is not None:
                        hit_sca = True
                        self._update_connection_state(
                            cid,
                            needs_sca=True,
                            last_auth_error="FinTS SCA required on balance sync",
                        )
                        continue
                    for acct_meta in active_accts:
                        sepa = _dict_to_sepa(acct_meta)
                        # Try standard HKSAL first; fall back to DIKKU balance for DKB Visa cards
                        if acct_meta.get("supports_dkkku") and not acct_meta.get("iban"):
                            card_no = str(
                                acct_meta.get("credit_card_number")
                                or acct_meta.get("accountnumber")
                                or ""
                            )
                            if card_no:
                                try:
                                    res = client.get_credit_card_transactions(
                                        sepa,
                                        credit_card_number=card_no,
                                        start_date=date.today() - timedelta(days=14),
                                        end_date=date.today(),
                                    )
                                    if isinstance(res, NeedTANResponse):
                                        hit_sca = True
                                        self._update_connection_state(
                                            cid,
                                            needs_sca=True,
                                            last_auth_error="FinTS SCA required on card balance",
                                        )
                                        break
                                    card_bal, card_ccy, _ = parse_dikku_responses(
                                        list(res or []),
                                        account_external_id=str(acct_meta["stable_id"]),
                                    )
                                    if card_bal is not None:
                                        snapshots.append(
                                            BalanceSnapshot(
                                                captured_at=now,
                                                account_external_id=str(acct_meta["stable_id"]),
                                                balance=card_bal,
                                                currency=card_ccy,
                                                source=self.provider_name,
                                            )
                                        )
                                except FinTSUnsupportedOperation:
                                    pass
                            continue

                        bal = client.get_balance(sepa)
                        if isinstance(bal, NeedTANResponse):
                            hit_sca = True
                            self._update_connection_state(
                                cid, needs_sca=True, last_auth_error="FinTS SCA required on balance"
                            )
                            break
                        amt = getattr(bal, "amount", None)
                        if amt is not None:
                            snapshots.append(
                                BalanceSnapshot(
                                    captured_at=now,
                                    account_external_id=str(acct_meta["stable_id"]),
                                    balance=Decimal(str(amt.amount)),
                                    currency=str(amt.currency or "EUR").upper(),
                                    source=self.provider_name,
                                )
                            )
                if not hit_sca:
                    self._update_connection_state(
                        cid, client_data_b64=_b64_enc(client.deconstruct(including_private=True))
                    )
            except (
                FinTSClientPINError,
                FinTSClientTemporaryAuthError,
                FinTSSCARequiredError,
            ) as exc:
                sanitized = _sanitize_fints_exception(exc)
                self._update_connection_state(cid, needs_sca=True, last_auth_error=str(sanitized))
                logger.warning("FinTS auth halted during balance sync for %s: %s", cid, sanitized)
            except Exception as exc:
                logger.warning("FinTS balance fetch failed for %s (%s)", cid, type(exc).__name__)
            finally:
                _close_client_session(client)
        return snapshots

    async def fetch_balances(self) -> list[BalanceSnapshot]:
        async with self._lock:
            return await asyncio.to_thread(self._fetch_balances_sync)

    def _fetch_transactions_sync(
        self, account_external_id: str, date_from: date, date_to: date
    ) -> list[CanonicalTransaction]:
        cid, cfg, acct_meta, sepa = self._find_conn_and_account(account_external_id)
        if cfg.get("needs_sca"):
            raise FinTSAuthRequiredError(
                str(
                    cfg.get("last_auth_error")
                    or f"FinTS {cfg.get('institution_name', cid)} needs SCA"
                )
            )

        client = self._build_client(
            cfg, mode=FinTSClientMode.INTERACTIVE, from_data=_b64_dec(cfg.get("client_data_b64"))
        )
        client._bootstrap_mode = False  # noqa: SLF001
        parsed_txs: list[CanonicalTransaction] = []
        try:
            with client:
                if client.init_tan_response is not None:
                    self._update_connection_state(
                        cid, needs_sca=True, last_auth_error="FinTS SCA required on dialog init"
                    )
                    raise FinTSAuthRequiredError("FinTS connection requires TAN approval")

                is_dkkku_card = bool(acct_meta.get("supports_dkkku")) and (
                    acct_meta.get("account_type") == AccountType.CREDIT_CARD.value
                    and not acct_meta.get("supports_hkkaz")
                )
                if is_dkkku_card or (acct_meta.get("supports_dkkku") and not acct_meta.get("iban")):
                    card_no = str(
                        acct_meta.get("credit_card_number") or acct_meta.get("accountnumber") or ""
                    )
                    if not card_no:
                        raise FinTSError("Credit card number missing from FinTS account metadata")
                    raw_res = client.get_credit_card_transactions(
                        sepa,
                        credit_card_number=card_no,
                        start_date=date_from,
                        end_date=date_to,
                    )
                    if isinstance(raw_res, NeedTANResponse):
                        self._update_connection_state(
                            cid,
                            needs_sca=True,
                            last_auth_error="FinTS SCA required on credit card history",
                        )
                        raise FinTSAuthRequiredError(
                            "FinTS credit card history requires TAN approval"
                        )
                    _, _, parsed_txs = parse_dikku_responses(
                        list(raw_res or []),
                        account_external_id=account_external_id,
                        provider=self.provider_name,
                    )
                else:
                    raw_txs = client.get_transactions(
                        sepa, start_date=date_from, end_date=date_to, include_pending=False
                    )
                    if isinstance(raw_txs, NeedTANResponse):
                        self._update_connection_state(
                            cid, needs_sca=True, last_auth_error="FinTS SCA required on tx history"
                        )
                        raise FinTSAuthRequiredError(
                            "FinTS transaction history requires TAN approval"
                        )
                    parsed_txs = [
                        tx
                        for item in (raw_txs or [])
                        if (tx := self._normalize_mt940_tx(account_external_id, item)) is not None
                    ]

                # Best-effort electronic PDF statement archival into DocumentVault
                self._archive_electronic_statements_sync(
                    client, cfg=cfg, acct_meta=acct_meta, sepa=sepa
                )

            self._update_connection_state(
                cid, client_data_b64=_b64_enc(client.deconstruct(including_private=True))
            )
        except FinTSAuthRequiredError:
            raise
        except (FinTSClientPINError, FinTSClientTemporaryAuthError, FinTSSCARequiredError) as exc:
            sanitized = _sanitize_fints_exception(exc)
            self._update_connection_state(cid, needs_sca=True, last_auth_error=str(sanitized))
            raise FinTSAuthRequiredError(str(sanitized)) from exc
        except Exception as exc:
            raise _sanitize_fints_exception(exc) from exc
        finally:
            _close_client_session(client)

        return parsed_txs

    async def fetch_transactions(
        self, *, account_external_id: str, date_from: date, date_to: date
    ) -> list[CanonicalTransaction]:
        async with self._lock:
            return await asyncio.to_thread(
                self._fetch_transactions_sync, account_external_id, date_from, date_to
            )

    def _normalize_mt940_tx(
        self, account_external_id: str, item: Any
    ) -> CanonicalTransaction | None:
        data: dict[str, Any] = dict(getattr(item, "data", {}) or {})
        amt_obj = data.get("amount")
        booked_date_obj = _to_date(data.get("entry_date")) or _to_date(data.get("date"))
        if amt_obj is None or booked_date_obj is None:
            return None

        signed_amount = Decimal(str(getattr(amt_obj, "amount", amt_obj)))
        status_mark = str(data.get("status") or "").strip().upper()
        if status_mark in {"D", "RC"}:
            signed_amount = -abs(signed_amount)
        elif status_mark in {"C", "RD"}:
            signed_amount = abs(signed_amount)

        currency = str(getattr(amt_obj, "currency", None) or data.get("currency") or "EUR").upper()
        counterparty_name = str(data.get("applicant_name") or "").strip() or None
        counterparty_iban = str(data.get("applicant_iban") or "").strip().upper() or None
        description = " | ".join(
            p
            for p in (
                str(data.get("posting_text") or "").strip(),
                str(data.get("purpose") or "").strip(),
            )
            if p
        )
        raw_ref = str(data.get("bank_reference") or "").strip().strip("/")
        provider_tx_id = (
            raw_ref
            if raw_ref and raw_ref.upper() not in PLACEHOLDER_TX_IDS and set(raw_ref) != {"0"}
            else None
        )
        dedup_key = compute_tx_dedup_key(
            provider=self.provider_name,
            account_external_id=account_external_id,
            provider_tx_id=provider_tx_id,
            booked_date=booked_date_obj.isoformat(),
            amount=signed_amount,
            currency=currency,
            description=description,
            counterparty=counterparty_name,
        )
        return CanonicalTransaction(
            provider=self.provider_name,
            account_external_id=account_external_id.strip().upper(),
            booked_at=datetime(
                booked_date_obj.year, booked_date_obj.month, booked_date_obj.day, tzinfo=UTC
            ),
            value_date=_to_date(data.get("date")) or booked_date_obj,
            amount=signed_amount,
            currency=currency,
            status=TransactionStatus.BOOKED,
            counterparty_name=counterparty_name,
            counterparty_iban=counterparty_iban,
            description=description,
            merchant_raw=counterparty_name or description[:120] or "",
            dedup_key=dedup_key,
            raw_external_id=provider_tx_id or dedup_key,
            raw_payload={k: str(v) for k, v in data.items() if v is not None},
        )
