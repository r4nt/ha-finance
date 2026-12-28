"""Strictly read-only comdirect REST API (Depot + PostBox PDFs) connector.

Security invariants:
- Hardcodes https://api.comdirect.de (HTTPS:443, no redirects, trust_env=False).
- Auth flow ONLY allows POST /oauth/token, POST /api/session/clients/user/v1/sessions/{id}/validate,
  PATCH /api/session/clients/user/v1/sessions/{id}, and DELETE /oauth/revoke.
- Data fetching uses a strictly GET-only client (zero POST/PATCH/PUT on /brokerage or /banking).
- User PIN and OAuth access tokens are NEVER persisted to disk; tokens live strictly in RAM
  for the duration of an on-demand sync and are revoked immediately afterwards.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import re
import time
from datetime import UTC, date, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal
from typing import Any, ClassVar
from uuid import uuid4

import httpx

from app.connectors.base import (
    ConnectorAuthRequiredError,
    ConnectorError,
    WriteMethodBlockedError,
    parse_finite_decimal,
    readonly_http_client,
)
from app.connectors.comdirect.pdf_parser import (
    COMDIRECT_DEFAULT_DEPOT_ACCOUNT_ID,
    combine_comdirect_pdf_events,
    parse_comdirect_pdf,
)
from app.domain.models import (
    AccountType,
    AuthState,
    AuthStatus,
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalBrokerageEvent,
    CanonicalTransaction,
    PositionSnapshot,
    quantize_money,
)
from app.security.doc_vault import DocumentVault, sanitize_doc_filename
from app.security.vault import SecretVault

logger = logging.getLogger(__name__)

COMDIRECT_API_BASE_URL = "https://api.comdirect.de"
COMDIRECT_CONFIG_NAMESPACE = "comdirect_config"
_PENDING_LOGIN_TTL = timedelta(minutes=5)
_MAX_PDF_BYTES = 10 * 1024 * 1024
_MAX_PHOTO_TAN_BYTES = 512 * 1024
_MAX_DOC_PAGES = 60
_DOC_PAGE_SIZE = 50
_MAX_PDFS_PER_SYNC = 1000

_SESSION_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{8,128}\Z", re.ASCII)
_DOC_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{4,128}\Z", re.ASCII)
_DEPOT_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{4,128}\Z", re.ASCII)
_TAN_RE = re.compile(r"\A[0-9A-Za-z]{4,12}\Z", re.ASCII)
_CRED_RE = re.compile(r"\A[\x21-\x7E]{2,128}\Z", re.ASCII)


class ComdirectError(ConnectorError):
    """Sanitized comdirect connector error (never exposes PIN, client_secret, or tokens)."""


class ComdirectAuthRequiredError(ConnectorAuthRequiredError, ComdirectError):
    """Raised when comdirect session is missing, expired, or rejected."""


def _request_info_header(session_id: str) -> str:
    req_id = f"{int(time.time() * 1000) % 1_000_000_000:09d}"
    return json.dumps(
        {"clientRequestId": {"sessionId": session_id[:32], "requestId": req_id}},
        separators=(",", ":"),
    )


def _mask_secret(raw: str) -> str:
    s = raw.strip()
    if len(s) <= 4:
        return "••••"
    return f"{s[:2]}{'•' * max(2, len(s) - 4)}{s[-2:]}"


def _build_auth_client(*, session_id: str | None = None) -> httpx.AsyncClient:
    allowed_posts = ["/oauth/token"]
    allowed_patches: list[str] = []
    if session_id is not None:
        if not _SESSION_ID_RE.fullmatch(session_id):
            raise WriteMethodBlockedError("Invalid comdirect session ID format")
        allowed_posts.append(f"/api/session/clients/user/v1/sessions/{session_id}/validate")
        allowed_patches.append(f"/api/session/clients/user/v1/sessions/{session_id}")
    return readonly_http_client(
        base_url=COMDIRECT_API_BASE_URL,
        allowed_post_urls=allowed_posts,
        allowed_patch_urls=allowed_patches,
        allowed_delete_urls=["/oauth/revoke"],
        timeout=30.0,
    )


def _build_readonly_data_client() -> httpx.AsyncClient:
    """Strictly GET-only client for brokerage depots, positions, and PostBox PDFs."""
    return readonly_http_client(
        base_url=COMDIRECT_API_BASE_URL,
        allowed_delete_urls=["/oauth/revoke"],
        timeout=30.0,
    )


def _safe_error_code(resp: httpx.Response) -> str:
    try:
        data = resp.json()
        if isinstance(data, dict):
            for key in ("code", "error", "error_description"):
                val = data.get(key)
                if isinstance(val, str) and val.strip():
                    clean = re.sub(r"[^A-Za-z0-9_ :\-]", "", val.strip())[:80]
                    if clean:
                        return clean
            msgs = data.get("messages")
            if isinstance(msgs, list) and msgs and isinstance(msgs[0], dict):
                code = str(msgs[0].get("key") or "").strip()
                if code:
                    return re.sub(r"[^A-Za-z0-9_.\-]", "", code)[:80]
    except ValueError:
        pass
    return f"HTTP {resp.status_code}"


def _extract_amount_value(obj: Any) -> tuple[Decimal | None, str | None]:
    """Extract (Decimal, currency) from comdirect AmountValue dicts (flat or nested under price)."""
    if not isinstance(obj, dict):
        return None, None
    inner = obj.get("price") if isinstance(obj.get("price"), dict) else obj
    if not isinstance(inner, dict):
        return None, None
    val = parse_finite_decimal(inner.get("value"))
    unit_raw = inner.get("unit")
    unit = (
        str(unit_raw).strip().upper()[:3]
        if isinstance(unit_raw, str) and unit_raw.strip()
        else None
    )
    return val, unit


def _round_money(val: Decimal) -> Decimal:
    return quantize_money(val.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP))


def _validate_photo_tan_png(challenge_b64: str) -> str | None:
    """Validate that a P_TAN challenge is a genuine PNG image <= 512 KiB; return clean base64."""
    cleaned = re.sub(r"\s+", "", challenge_b64)
    if not cleaned:
        return None
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except (ValueError, TypeError):
        return None
    if len(raw) > _MAX_PHOTO_TAN_BYTES or not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    return base64.b64encode(raw).decode("ascii")


class ComdirectConnector:
    """Strictly read-only comdirect Depot + PostBox PDF connector."""

    provider_name = "comdirect"
    VAULT_NAMESPACES: ClassVar[tuple[str, ...]] = (COMDIRECT_CONFIG_NAMESPACE,)

    def __init__(
        self,
        vault: SecretVault,
        *,
        doc_vault: DocumentVault | None = None,
    ) -> None:
        self._vault = vault
        self._doc_vault = doc_vault
        self._pending_login: dict[str, Any] | None = None
        self._ephemeral_session: dict[str, Any] | None = None

    def _load_config(self) -> dict[str, Any]:
        return dict(self._vault.get_json(COMDIRECT_CONFIG_NAMESPACE) or {})

    def _save_config(self, data: dict[str, Any]) -> None:
        self._vault.set_json(COMDIRECT_CONFIG_NAMESPACE, data)

    def _get_pending_login(self) -> dict[str, Any] | None:
        pending = self._pending_login
        if pending is None:
            return None
        created = pending.get("created_at")
        if not isinstance(created, datetime) or datetime.now(UTC) - created > _PENDING_LOGIN_TTL:
            self._pending_login = None
            return None
        return pending

    def clear_pending_login(self) -> None:
        self._pending_login = None

    async def close_ephemeral_session(self, *, synced_ok: bool = False) -> None:
        """Revoke the short-lived secondary token at comdirect and wipe all tokens from RAM."""
        sess = self._ephemeral_session
        self._ephemeral_session = None
        if sess is not None:
            token = str(sess.get("access_token") or "")
            sid = str(sess.get("session_id") or "")
            if token and sid:
                try:
                    async with _build_readonly_data_client() as client:
                        await client.request(
                            "DELETE",
                            "/oauth/revoke",
                            headers={
                                "Accept": "application/json",
                                "Authorization": f"Bearer {token}",
                                "Content-Type": "application/x-www-form-urlencoded",
                            },
                            content=json.dumps(
                                {
                                    "identifier": sid,
                                    "sessionTanActive": True,
                                    "activated2FA": True,
                                },
                                separators=(",", ":"),
                            ),
                        )
                except Exception:
                    logger.debug("Best-effort comdirect token revoke failed", exc_info=False)
        if synced_ok:
            cfg = self._load_config()
            if cfg:
                cfg["last_synced_at"] = datetime.now(UTC).isoformat()
                self._save_config(cfg)

    def save_credentials(
        self,
        *,
        client_id: str,
        client_secret: str,
        username: str,
    ) -> None:
        cid = client_id.strip()
        csec = client_secret.strip()
        user = username.strip()
        if not _CRED_RE.fullmatch(cid):
            raise ComdirectError("Client ID is required and must be printable ASCII.")
        if not _CRED_RE.fullmatch(csec):
            raise ComdirectError("Client Secret is required and must be printable ASCII.")
        if not _CRED_RE.fullmatch(user):
            raise ComdirectError("Zugangsnummer (username) is required.")
        cfg = self._load_config()
        cfg["client_id"] = cid
        cfg["client_secret"] = csec
        cfg["username"] = user
        self._save_config(cfg)

    async def start_login(
        self,
        *,
        pin: str,
        client_id: str = "",
        client_secret: str = "",
        username: str = "",
        full_backfill: bool = False,
    ) -> dict[str, Any]:
        """Step 1-3: Exchange credentials + PIN for primary token & initiate Session-TAN 2FA."""
        cfg = self._load_config()
        cid = client_id.strip() or str(cfg.get("client_id") or "")
        csec = client_secret.strip() or str(cfg.get("client_secret") or "")
        user = username.strip() or str(cfg.get("username") or "")
        clean_pin = pin.strip()
        if not (cid and csec and user):
            raise ComdirectError(
                "Enter your comdirect API Client ID, Client Secret, and Zugangsnummer first."
            )
        if not _CRED_RE.fullmatch(clean_pin) or len(clean_pin) > 32:
            raise ComdirectError("PIN is required.")

        # Persist non-PIN credentials so subsequent syncs only ask for PIN + 2FA
        if client_id.strip() or client_secret.strip() or username.strip():
            self.save_credentials(client_id=cid, client_secret=csec, username=user)

        self._pending_login = None
        self._ephemeral_session = None

        # Step 1: Primary OAuth token
        try:
            async with _build_auth_client() as client:
                tok_resp = await client.post(
                    "/oauth/token",
                    headers={
                        "Accept": "application/json",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                    data={
                        "client_id": cid,
                        "client_secret": csec,
                        "username": user,
                        "password": clean_pin,
                        "grant_type": "password",
                    },
                )
        except httpx.HTTPError as exc:
            raise ComdirectError(f"comdirect OAuth request failed ({type(exc).__name__})") from exc

        if tok_resp.status_code != 200:
            code = _safe_error_code(tok_resp)
            if tok_resp.status_code in {400, 401, 403}:
                raise ComdirectError(
                    f"comdirect rejected credentials or PIN ({code}). Check Client ID/Secret, "
                    "Zugangsnummer, and PIN."
                )
            raise ComdirectError(f"comdirect OAuth token failed ({code})")

        tok_data = tok_resp.json()
        primary_token = str(tok_data.get("access_token") or "")
        if not primary_token:
            raise ComdirectError("comdirect OAuth response missing access_token")

        # Step 2: Fetch session identifier
        client_sid = uuid4().hex
        try:
            async with _build_auth_client() as client:
                sess_resp = await client.get(
                    "/api/session/clients/user/v1/sessions",
                    headers={
                        "Accept": "application/json",
                        "Authorization": f"Bearer {primary_token}",
                        "x-http-request-info": _request_info_header(client_sid),
                    },
                )
        except httpx.HTTPError as exc:
            raise ComdirectError(f"comdirect session lookup failed ({type(exc).__name__})") from exc

        if sess_resp.status_code != 200:
            raise ComdirectError(f"comdirect session lookup failed ({_safe_error_code(sess_resp)})")
        sessions = sess_resp.json()
        if not isinstance(sessions, list) or not sessions or not isinstance(sessions[0], dict):
            raise ComdirectError("comdirect returned empty session list")
        session_id = str(sessions[0].get("identifier") or "").strip()
        if not _SESSION_ID_RE.fullmatch(session_id):
            raise ComdirectError("comdirect returned invalid session identifier")

        # Step 3: Request Session-TAN 2FA challenge
        try:
            async with _build_auth_client(session_id=session_id) as client:
                val_resp = await client.post(
                    f"/api/session/clients/user/v1/sessions/{session_id}/validate",
                    headers={
                        "Accept": "application/json",
                        "Authorization": f"Bearer {primary_token}",
                        "x-http-request-info": _request_info_header(session_id),
                        "Content-Type": "application/json",
                    },
                    json={
                        "identifier": session_id,
                        "sessionTanActive": True,
                        "activated2FA": True,
                    },
                )
        except httpx.HTTPError as exc:
            raise ComdirectError(
                f"comdirect 2FA challenge request failed ({type(exc).__name__})"
            ) from exc

        if val_resp.status_code != 201:
            raise ComdirectError(f"comdirect 2FA challenge failed ({_safe_error_code(val_resp)})")

        auth_hdr = val_resp.headers.get("x-once-authentication-info") or ""
        try:
            auth_info = json.loads(auth_hdr)
        except json.JSONDecodeError as exc:
            raise ComdirectError(
                "comdirect 2FA response missing x-once-authentication-info"
            ) from exc

        challenge_id = str(auth_info.get("id") or "").strip()
        tan_type = str(auth_info.get("typ") or "").strip().upper()
        if not challenge_id or tan_type not in {"P_TAN_PUSH", "P_TAN", "M_TAN"}:
            raise ComdirectError(f"Unsupported comdirect TAN method: {tan_type or 'unknown'}")

        photo_tan_b64: str | None = None
        challenge_text: str | None = None
        raw_challenge = auth_info.get("challenge")
        if tan_type == "P_TAN" and isinstance(raw_challenge, str):
            photo_tan_b64 = _validate_photo_tan_png(raw_challenge)
            if photo_tan_b64 is None:
                raise ComdirectError("comdirect returned invalid photoTAN PNG graphic")
        elif tan_type == "M_TAN" and isinstance(raw_challenge, str):
            challenge_text = raw_challenge.strip()[:120]

        self._pending_login = {
            "primary_token": primary_token,
            "session_id": session_id,
            "challenge_id": challenge_id,
            "tan_type": tan_type,
            "photo_tan_b64": photo_tan_b64,
            "challenge_text": challenge_text,
            "full_backfill": bool(full_backfill),
            "auto_polling": False,
            "created_at": datetime.now(UTC),
        }
        return {
            "tan_type": tan_type,
            "challenge_id": challenge_id,
            "has_photo_tan_image": photo_tan_b64 is not None,
            "full_backfill": bool(full_backfill),
        }

    def mark_auto_polling(self, active: bool = True) -> None:
        if self._pending_login is not None:
            self._pending_login["auto_polling"] = active

    async def complete_2fa(
        self,
        *,
        tan: str | None = None,
        poll_timeout_seconds: float = 0.0,
        poll_interval_seconds: float = 3.0,
    ) -> dict[str, Any]:
        """Step 4-5: Activate Session-TAN (with optional P_TAN_PUSH polling) & exchange token."""
        pending = self._get_pending_login()
        if pending is None:
            raise ComdirectError(
                "No active comdirect 2FA challenge (or it expired after 5 minutes). Start again."
            )
        cfg = self._load_config()
        cid = str(cfg.get("client_id") or "")
        csec = str(cfg.get("client_secret") or "")
        if not (cid and csec):
            self.clear_pending_login()
            raise ComdirectError("comdirect API credentials missing.")

        tan_type = str(pending["tan_type"])
        clean_tan = (tan or "").strip()
        if tan_type in {"P_TAN", "M_TAN"} and not _TAN_RE.fullmatch(clean_tan):
            raise ComdirectError("Enter the 6-digit TAN from your photoTAN app / SMS.")

        session_id = str(pending["session_id"])
        challenge_id = str(pending["challenge_id"])
        primary_token = str(pending["primary_token"])

        def _make_patch_headers() -> dict[str, str]:
            hdrs: dict[str, str] = {
                "Accept": "application/json",
                "Authorization": f"Bearer {primary_token}",
                "x-http-request-info": _request_info_header(session_id),
                "Content-Type": "application/json",
                "x-once-authentication-info": json.dumps(
                    {"id": challenge_id}, separators=(",", ":")
                ),
            }
            if clean_tan:
                hdrs["x-once-authentication"] = clean_tan
            return hdrs

        # Step 4: Activate Session-TAN (auto-poll on P_TAN_PUSH until approved on phone)
        deadline = time.monotonic() + max(0.0, poll_timeout_seconds)
        patch_resp: httpx.Response | None = None
        try:
            async with _build_auth_client(session_id=session_id) as client:
                while True:
                    if self._pending_login is None:
                        raise ComdirectError("comdirect 2FA login was cancelled.")
                    patch_resp = await client.patch(
                        f"/api/session/clients/user/v1/sessions/{session_id}",
                        headers=_make_patch_headers(),
                        json={
                            "identifier": session_id,
                            "sessionTanActive": True,
                            "activated2FA": True,
                        },
                    )
                    if patch_resp.status_code == 200:
                        break
                    if tan_type == "P_TAN_PUSH" and patch_resp.status_code in {412, 422}:
                        remaining = deadline - time.monotonic()
                        if remaining > 0:
                            await asyncio.sleep(min(max(poll_interval_seconds, 0.05), remaining))
                            continue
                        raise ComdirectError(
                            "photoTAN Push is not approved yet — tap Approve on your phone, "
                            "then click Confirm again."
                        )
                    code = _safe_error_code(patch_resp)
                    if patch_resp.status_code in {401, 403, 404, 410}:
                        self.clear_pending_login()
                    raise ComdirectError(f"comdirect 2FA confirmation failed ({code})")
        except ComdirectError:
            raise
        except httpx.HTTPError as exc:
            raise ComdirectError(
                f"comdirect Session-TAN activation failed ({type(exc).__name__})"
            ) from exc

        assert patch_resp is not None
        patch_data = patch_resp.json()
        confirmed_sid = str(patch_data.get("identifier") or session_id).strip()
        if not _SESSION_ID_RE.fullmatch(confirmed_sid):
            confirmed_sid = session_id

        # Step 5: Secondary token exchange (cd_secondary)
        try:
            async with _build_auth_client() as client:
                sec_resp = await client.post(
                    "/oauth/token",
                    headers={
                        "Accept": "application/json",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                    data={
                        "client_id": cid,
                        "client_secret": csec,
                        "grant_type": "cd_secondary",
                        "token": primary_token,
                    },
                )
        except httpx.HTTPError as exc:
            self.clear_pending_login()
            raise ComdirectError(
                f"comdirect secondary token exchange failed ({type(exc).__name__})"
            ) from exc

        if sec_resp.status_code != 200:
            self.clear_pending_login()
            raise ComdirectError(f"comdirect secondary token failed ({_safe_error_code(sec_resp)})")

        sec_data = sec_resp.json()
        secondary_token = str(sec_data.get("access_token") or "")
        if not secondary_token:
            self.clear_pending_login()
            raise ComdirectError("comdirect cd_secondary response missing access_token")

        full_backfill = bool(pending.get("full_backfill"))
        self.clear_pending_login()
        self._ephemeral_session = {
            "access_token": secondary_token,
            "session_id": confirmed_sid,
            "created_at": datetime.now(UTC),
            "depots": None,
            "postbox_synced": False,
        }
        return {
            "connected": True,
            "full_backfill": full_backfill,
            "lookback_days": 3650 if full_backfill else None,
        }

    async def disconnect(self) -> bool:
        self.clear_pending_login()
        await self.close_ephemeral_session(synced_ok=False)
        cfg = self._load_config()
        if not cfg:
            return False
        self._vault.set_json(COMDIRECT_CONFIG_NAMESPACE, {})
        return True

    def get_ui_status(self) -> dict[str, Any]:
        cfg = self._load_config()
        has_creds = bool(cfg.get("client_id") and cfg.get("client_secret") and cfg.get("username"))
        pending = self._get_pending_login()
        pending_view: dict[str, Any] | None = None
        if pending is not None:
            pending_view = {
                "tan_type": pending["tan_type"],
                "photo_tan_b64": pending.get("photo_tan_b64"),
                "challenge_text": pending.get("challenge_text"),
                "full_backfill": bool(pending.get("full_backfill")),
                "auto_polling": bool(pending.get("auto_polling")),
            }
        return {
            "configured": has_creds,
            "connected": self._ephemeral_session is not None,
            "username_masked": _mask_secret(str(cfg.get("username") or "")) if has_creds else None,
            "client_id_masked": _mask_secret(str(cfg.get("client_id") or ""))
            if has_creds
            else None,
            "last_synced_at": (
                str(cfg.get("last_synced_at"))[:19].replace("T", " ")
                if cfg.get("last_synced_at")
                else None
            ),
            "pending_2fa": pending_view,
        }

    async def auth_status(self) -> list[AuthStatus]:
        cfg = self._load_config()
        has_creds = bool(cfg.get("client_id") and cfg.get("client_secret") and cfg.get("username"))
        if not has_creds:
            return [
                AuthStatus(
                    provider=self.provider_name,
                    account_label="comdirect Depot",
                    state=AuthState.NOT_CONFIGURED,
                    message="Not configured (optional REST API for Depot + PostBox PDFs)",
                )
            ]
        if self._ephemeral_session is not None:
            return [
                AuthStatus(
                    provider=self.provider_name,
                    account_label="comdirect Depot",
                    state=AuthState.OK,
                    message="Active read-only Session-TAN",
                )
            ]
        if self._get_pending_login() is not None:
            return [
                AuthStatus(
                    provider=self.provider_name,
                    account_label="comdirect Depot",
                    state=AuthState.AUTH_REQUIRED,
                    message="photoTAN confirmation pending in Ingress UI",
                )
            ]
        last_sync = cfg.get("last_synced_at")
        msg = (
            f"On-demand Depot & PostBox sync (last: {str(last_sync)[:16].replace('T', ' ')})"
            if last_sync
            else "On-demand Depot & PostBox sync (enter PIN + photoTAN on Re-Auth)"
        )
        return [
            AuthStatus(
                provider=self.provider_name,
                account_label="comdirect Depot",
                state=AuthState.NOT_CONFIGURED,
                message=msg,
            )
        ]

    def _require_session(self) -> dict[str, Any]:
        sess = self._ephemeral_session
        if sess is None or not sess.get("access_token"):
            raise ComdirectAuthRequiredError(
                "comdirect requires an on-demand PIN + photoTAN login before syncing"
            )
        return sess

    async def _get_json(self, path: str, *, params: dict[str, Any] | None = None) -> Any:
        sess = self._require_session()
        async with _build_readonly_data_client() as client:
            resp = await client.get(
                path,
                params=params,
                headers={
                    "Accept": "application/json",
                    "Authorization": f"Bearer {sess['access_token']}",
                    "x-http-request-info": _request_info_header(str(sess["session_id"])),
                },
            )
        if resp.status_code in {401, 403}:
            raise ComdirectAuthRequiredError(
                f"comdirect session expired ({_safe_error_code(resp)})"
            )
        if resp.status_code != 200:
            raise ComdirectError(f"comdirect GET {path} failed ({_safe_error_code(resp)})")
        return resp.json()

    async def _get_pdf_bytes(self, document_id: str) -> bytes | None:
        if not _DOC_ID_RE.fullmatch(document_id):
            return None
        sess = self._require_session()
        async with _build_readonly_data_client() as client:
            resp = await client.get(
                f"/api/messages/v2/documents/{document_id}",
                headers={
                    "Accept": "application/pdf",
                    "Authorization": f"Bearer {sess['access_token']}",
                    "x-http-request-info": _request_info_header(str(sess["session_id"])),
                },
            )
        if resp.status_code in {401, 403}:
            raise ComdirectAuthRequiredError(
                f"comdirect session expired downloading document ({_safe_error_code(resp)})"
            )
        if resp.status_code != 200:
            return None
        raw = resp.content
        if len(raw) > _MAX_PDF_BYTES or not raw.startswith(b"%PDF-"):
            return None
        return raw

    async def _list_depots(self) -> list[dict[str, Any]]:
        sess = self._require_session()
        cached = sess.get("depots")
        if isinstance(cached, list):
            return cached
        data = await self._get_json(
            "/api/brokerage/clients/user/v3/depots",
            params={"paging-first": 0, "paging-count": 100},
        )
        raw_values = data.get("values") if isinstance(data, dict) else None
        depots = [d for d in (raw_values or []) if isinstance(d, dict) and d.get("depotId")]
        sess["depots"] = depots
        return depots

    async def fetch_accounts(self) -> list[CanonicalAccount]:
        depots = await self._list_depots()
        accounts: list[CanonicalAccount] = []
        multiple = len(depots) > 1
        for d in depots:
            depot_id = str(d["depotId"]).strip()
            if not _DEPOT_ID_RE.fullmatch(depot_id):
                continue
            display_id = str(d.get("depotDisplayId") or depot_id).strip()
            suffix = re.sub(r"[^a-z0-9]+", "_", display_id.lower()).strip("_")[-12:]
            alias = f"comdirect_depot_{suffix}" if (multiple and suffix) else "comdirect_depot"
            accounts.append(
                CanonicalAccount(
                    provider=self.provider_name,
                    institution_name="comdirect",
                    institution_country="DE",
                    external_id=f"comdirect:depot:{depot_id}",
                    alias=alias,
                    account_type=AccountType.BROKERAGE,
                    currency="EUR",
                )
            )
        return accounts

    async def fetch_balances(self) -> list[BalanceSnapshot]:
        # Cash Girokonto/Tagesgeld accounts are handled by Enable Banking / Banking4
        return []

    async def fetch_transactions(
        self, *, account_external_id: str, date_from: date, date_to: date
    ) -> list[CanonicalTransaction]:
        # Strictly Depot + PostBox PDFs so Girokonto transactions are never duplicated
        return []

    async def fetch_positions(self) -> list[PositionSnapshot]:
        depots = await self._list_depots()
        now = datetime.now(UTC)
        snapshots: list[PositionSnapshot] = []
        for d in depots:
            depot_id = str(d["depotId"]).strip()
            if not _DEPOT_ID_RE.fullmatch(depot_id):
                continue
            data = await self._get_json(
                f"/api/brokerage/v3/depots/{depot_id}/positions",
                params={"with-attr": "instrument"},
            )
            values = data.get("values") if isinstance(data, dict) else None
            if not isinstance(values, list):
                continue
            ext_id = f"comdirect:depot:{depot_id}"
            for pos in values:
                if not isinstance(pos, dict):
                    continue
                qty, _ = _extract_amount_value(pos.get("quantity"))
                if qty is None or qty <= 0:
                    continue
                raw_inst = pos.get("instrument")
                instrument: dict[str, Any] = raw_inst if isinstance(raw_inst, dict) else {}
                isin_raw = instrument.get("isin") or pos.get("isin")
                isin = (
                    str(isin_raw).strip().upper()
                    if isinstance(isin_raw, str) and isin_raw.strip()
                    else None
                )
                wkn_raw = pos.get("wkn") or instrument.get("wkn")
                wkn = (
                    str(wkn_raw).strip().upper()
                    if isinstance(wkn_raw, str) and wkn_raw.strip()
                    else None
                )
                sec_key = isin or wkn
                if not sec_key:
                    continue
                name_raw = (
                    instrument.get("name")
                    or instrument.get("shortName")
                    or pos.get("name")
                    or sec_key
                )
                name = str(name_raw).strip()[:160]
                cur_val, cur_ccy = _extract_amount_value(pos.get("currentValue"))
                cur_px, px_ccy = _extract_amount_value(pos.get("currentPrice"))
                cost_val, cost_ccy = _extract_amount_value(pos.get("purchaseValue"))
                ccy = cur_ccy or px_ccy or cost_ccy or "EUR"
                if cur_px is None and cur_val is not None and qty > 0:
                    cur_px = (cur_val / qty).quantize(Decimal("0.000001"))
                snapshots.append(
                    PositionSnapshot(
                        captured_at=now,
                        account_external_id=ext_id,
                        security_key=sec_key,
                        isin=isin,
                        wkn=wkn,
                        name=name,
                        quantity=qty,
                        unit_price=cur_px,
                        market_value=_round_money(cur_val) if cur_val is not None else None,
                        cost_basis=_round_money(cost_val) if cost_val is not None else None,
                        currency=ccy,
                        source="comdirect_api",
                    )
                )
        return snapshots

    def _existing_vault_doc_map(self) -> dict[str, str]:
        """Map comdirect_doc_id -> doc_key for already-archived PostBox PDFs."""
        if self._doc_vault is None:
            return {}
        out: dict[str, str] = {}
        for item in self._doc_vault.list_docs(self.provider_name):
            meta = item.get("metadata")
            if isinstance(meta, dict):
                did = str(meta.get("comdirect_doc_id") or "").strip()
                if did:
                    out[did] = str(item["doc_key"])
        return out

    async def fetch_brokerage_events(
        self, *, account_external_id: str, date_from: date, date_to: date
    ) -> list[CanonicalBrokerageEvent]:
        """Paginate PostBox PDFs, archive ALL in DocumentVault, and parse securities PDFs."""
        sess = self._require_session()
        if sess.get("postbox_synced"):
            return []
        sess["postbox_synced"] = True

        existing_by_id = self._existing_vault_doc_map()
        parsed_events: list[CanonicalBrokerageEvent] = []
        downloaded = 0
        offset = 0

        for _ in range(_MAX_DOC_PAGES):
            data = await self._get_json(
                "/api/messages/clients/user/v2/documents",
                params={"paging-first": offset, "paging-count": _DOC_PAGE_SIZE},
            )
            values = data.get("values") if isinstance(data, dict) else None
            if not isinstance(values, list) or not values:
                break

            reached_older = False
            for doc in values:
                if not isinstance(doc, dict):
                    continue
                if str(doc.get("mimeType") or "").lower() != "application/pdf":
                    continue
                doc_id = str(doc.get("documentId") or "").strip()
                if not _DOC_ID_RE.fullmatch(doc_id):
                    continue

                raw_date = str(doc.get("dateCreation") or "").strip()[:10]
                doc_date: date | None = None
                try:
                    doc_date = date.fromisoformat(raw_date)
                except ValueError:
                    doc_date = None

                if doc_date is not None and doc_date < date_from:
                    reached_older = True
                    continue
                if doc_date is not None and doc_date > date_to + timedelta(days=2):
                    continue

                title = str(doc.get("name") or "comdirect_document").strip()
                raw_pdf: bytes | None = None
                doc_key: str | None = existing_by_id.get(doc_id)

                if doc_key is not None and self._doc_vault is not None:
                    found = self._doc_vault.get(doc_key)
                    if found is not None:
                        raw_pdf = found[0]

                if raw_pdf is None:
                    if downloaded >= _MAX_PDFS_PER_SYNC:
                        break
                    raw_pdf = await self._get_pdf_bytes(doc_id)
                    if raw_pdf is None:
                        continue
                    downloaded += 1
                    if self._doc_vault is not None:
                        safe_title = sanitize_doc_filename(title, fallback="document")
                        if safe_title.lower().endswith(".pdf"):
                            safe_title = safe_title[:-4]
                        fname = f"{raw_date or 'undated'}_{safe_title}_{doc_id[:8]}.pdf"
                        doc_key = self._doc_vault.put(
                            self.provider_name,
                            raw_pdf,
                            filename=fname,
                            content_type="application/pdf",
                            account_external_id=account_external_id
                            or COMDIRECT_DEFAULT_DEPOT_ACCOUNT_ID,
                            metadata={
                                "comdirect_doc_id": doc_id,
                                "title": title[:160],
                                "date_creation": raw_date,
                            },
                        )

                try:
                    ev = await asyncio.to_thread(
                        parse_comdirect_pdf,
                        raw_pdf,
                        account_external_id=account_external_id,
                    )
                except ValueError:
                    # Non-transaction PDF (Finanzreport, Kosteninformation, etc.) — archived only
                    continue

                ev = ev.model_copy(
                    update={
                        "source_doc_key": doc_key,
                        "raw_payload": {
                            **ev.raw_payload,
                            "comdirect_doc_id": doc_id,
                            "comdirect_doc_title": title[:160],
                        },
                    }
                )
                parsed_events.append(ev)

            if len(values) < _DOC_PAGE_SIZE or downloaded >= _MAX_PDFS_PER_SYNC or reached_older:
                break
            offset += _DOC_PAGE_SIZE

        return combine_comdirect_pdf_events(parsed_events)
