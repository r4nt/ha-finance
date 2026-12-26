"""Strictly read-only FinTS 3.0 (HBCI) connector for DKB and comdirect.

Read-only invariant is enforced at the wire layer by _ReadOnlyFinTSHTTPSConnection,
which inspects every outbound HBCI segment (including HNVSD inner envelopes and HKTAN targets)
against a strict read-only segment allowlist, blocks HTTP redirects, and enforces timeouts.
Only hardcoded DKB and comdirect HTTPS endpoints are allowed (no arbitrary URL SSRF surface).
"""

from __future__ import annotations

import asyncio
import base64
import logging
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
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
)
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
    }
)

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
    return date.fromisoformat(text[:10]) if len(text) >= 10 else None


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

    def __init__(self, vault: SecretVault) -> None:
        self._vault = vault
        self._lock = asyncio.Lock()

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
        return [
            {
                "conn_id": cid,
                "institution_name": c.get("institution_name", cid),
                "blz": c.get("blz", ""),
                "account_count": len(c.get("accounts") or []),
                "needs_sca": bool(c.get("needs_sca") or cid in pending),
            }
            for cid, c in sorted(conns.items())
        ]

    def get_pending_tan(self, conn_id: str | None = None) -> dict[str, Any] | None:
        pending = self._load_fresh_pending_tans()
        item = pending.get(conn_id) if conn_id else next(iter(pending.values()), None)
        if not item:
            return None
        return {
            k: item.get(k)
            for k in ("conn_id", "challenge", "decoupled", "matrix_mime", "matrix_b64")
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
            "user_id": new_uid,
            "customer_id": new_cid,
            "pin": pin,
            "product_id": product_id.strip(),
            "tan_mechanism": new_mech,
            "tan_medium": new_med,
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

            self._update_connection_state(
                conn_id,
                tan_mechanism=cfg.get("tan_mechanism"),
                tan_medium=cfg.get("tan_medium"),
                client_data_b64=encoded_state,
                accounts=[_sepa_to_dict(a) for a in sepa_accounts],
                last_sca_at=datetime.now(UTC).isoformat(),
                needs_sca=False,
                last_auth_error=None,
            )
            return {
                "status": "connected",
                "conn_id": conn_id,
                "institution_name": cfg["institution_name"],
                "account_count": len(sepa_accounts),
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

    async def fetch_accounts(self) -> list[CanonicalAccount]:
        results: list[CanonicalAccount] = []
        for cid, cfg in sorted(self._load_connections().items()):
            if cfg.get("needs_sca"):
                continue
            for acct in cfg.get("accounts") or []:
                stable_id = str(acct["stable_id"])
                suffix = stable_id[-4:] if len(stable_id) >= 4 else stable_id
                results.append(
                    CanonicalAccount(
                        provider=self.provider_name,
                        institution_name=str(cfg.get("institution_name") or cid),
                        institution_country=str(cfg.get("country") or "DE"),
                        external_id=stable_id,
                        alias=f"{cfg.get('institution_name', cid)} ({suffix})",
                        account_type=AccountType.CHECKING,
                        currency="EUR",
                        metadata={"conn_id": cid, "blz": cfg.get("blz"), "iban": acct.get("iban")},
                    )
                )
        return results

    def _find_conn_and_sepa(
        self, account_external_id: str
    ) -> tuple[str, dict[str, Any], SEPAAccount]:
        target = account_external_id.strip().upper()
        for cid, cfg in self._load_connections().items():
            for acct in cfg.get("accounts") or []:
                if str(acct.get("stable_id", "")).upper() == target:
                    return cid, cfg, _dict_to_sepa(acct)
        raise FinTSError(f"No configured FinTS account matches {target}")

    def _fetch_balances_sync(self) -> list[BalanceSnapshot]:
        snapshots: list[BalanceSnapshot] = []
        now = datetime.now(UTC)

        for cid, cfg in sorted(self._load_connections().items()):
            if cfg.get("needs_sca") or not cfg.get("accounts"):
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
                    for acct_meta in cfg.get("accounts") or []:
                        bal = client.get_balance(_dict_to_sepa(acct_meta))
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
        cid, cfg, sepa = self._find_conn_and_sepa(account_external_id)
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
        try:
            with client:
                if client.init_tan_response is not None:
                    self._update_connection_state(
                        cid, needs_sca=True, last_auth_error="FinTS SCA required on dialog init"
                    )
                    raise FinTSAuthRequiredError("FinTS connection requires TAN approval")
                raw_txs = client.get_transactions(
                    sepa, start_date=date_from, end_date=date_to, include_pending=False
                )
                if isinstance(raw_txs, NeedTANResponse):
                    self._update_connection_state(
                        cid, needs_sca=True, last_auth_error="FinTS SCA required on tx history"
                    )
                    raise FinTSAuthRequiredError("FinTS transaction history requires TAN approval")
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

        return [
            tx
            for item in (raw_txs or [])
            if (tx := self._normalize_mt940_tx(account_external_id, item)) is not None
        ]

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
