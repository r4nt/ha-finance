"""Strictly read-only multi-account Gmail connector (gmail.readonly scope only, zero SMTP)."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import io
import re
import secrets
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

import httpx
from pypdf import PdfReader

from app.connectors.base import (
    ALIAS_RE,
    ConnectorError,
    extract_oauth_code_and_state,
    latest_pending_oauth,
    load_fresh_vault_map,
    readonly_http_client,
)
from app.domain.models import AuthState, AuthStatus
from app.security.doc_vault import DocumentVault
from app.security.vault import SecretVault, VaultError

GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"  # noqa: S105
GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"

GMAIL_CLIENT_NAMESPACE = "gmail_oauth_client"
GMAIL_ACCOUNTS_NAMESPACE = "gmail_accounts"
GMAIL_PENDING_NAMESPACE = "gmail_pending_auth"

_PENDING_STATE_TTL = timedelta(minutes=30)
MAX_CLEAN_BODY_CHARS = 24_000
_MAX_PDF_ATTACHMENTS_PER_MSG = 2
_MAX_PDF_ATTACHMENT_BYTES = 5 * 1024 * 1024
_MAX_PDF_ATTACHMENT_B64_RESP_BYTES = 7_500_000
_MAX_PDF_ATTACHMENT_PAGES = 10
_MAX_PDF_ATTACHMENT_CHARS = 12_000
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _extract_pdf_attachment_text(pdf_bytes: bytes) -> str:
    """Fail-closed plain-text extractor for Gmail PDF invoice attachments."""
    if (
        not pdf_bytes
        or len(pdf_bytes) > _MAX_PDF_ATTACHMENT_BYTES
        or not pdf_bytes.startswith(b"%PDF-")
    ):
        return ""
    try:
        reader = PdfReader(io.BytesIO(pdf_bytes))
        if len(reader.pages) > _MAX_PDF_ATTACHMENT_PAGES:
            return ""
        chunks: list[str] = []
        total = 0
        for page in reader.pages:
            text = (page.extract_text() or "").strip()
            if not text:
                continue
            remaining = _MAX_PDF_ATTACHMENT_CHARS - total
            if remaining <= 0:
                break
            chunks.append(text[:remaining])
            total += min(len(text), remaining)
        return "\n\n".join(chunks).strip()
    except Exception:
        return ""


class GmailConnectorError(ConnectorError):
    """Raised on Gmail OAuth, scope validation, or read-only API errors."""


class _HtmlTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._skip_depth = 0
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "body":
            # Reset skip depth for valid HTML5 documents that omit </head>
            self._skip_depth = 0
            return
        if t in {"script", "style", "head"}:
            self._skip_depth += 1
        elif t in {"br", "p", "div", "tr", "li", "h1", "h2", "h3"}:
            self._parts.append("\n")
        elif t in {"td", "th"}:
            self._parts.append(" | ")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style", "head"} and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._parts.append(data)

    def get_text(self) -> str:
        raw = "".join(self._parts)
        lines = [" ".join(line.split()).strip(" |") for line in raw.splitlines()]
        cleaned = "\n".join(line for line in lines if line)
        return re.sub(r"\n{3,}", "\n\n", cleaned).strip()


def html_to_clean_text(html_body: str) -> str:
    parser = _HtmlTextExtractor()
    parser.feed(html_body)
    return parser.get_text()


class GmailReadOnlyConnector:
    """Multi-account Gmail evidence connector enforcing strict gmail.readonly access."""

    provider_name = "gmail"
    VAULT_NAMESPACES = (
        GMAIL_CLIENT_NAMESPACE,
        GMAIL_ACCOUNTS_NAMESPACE,
        GMAIL_PENDING_NAMESPACE,
    )

    def __init__(self, vault: SecretVault, *, doc_vault: DocumentVault | None = None) -> None:
        self._vault = vault
        self._doc_vault = doc_vault
        self._token_lock = asyncio.Lock()

    def _http(self) -> httpx.AsyncClient:
        # POST is strictly restricted to Google OAuth2 token exchange/refresh.
        # All Gmail API requests use GET only (cannot send, draft, modify, or delete).
        return readonly_http_client(
            allowed_post_urls=(GOOGLE_TOKEN_URL,),
            allowed_hosts=("gmail.googleapis.com", "oauth2.googleapis.com"),
        )

    def configure_oauth_client(
        self, *, client_id: str, client_secret: str, redirect_url: str
    ) -> None:
        self._vault.set_json(
            GMAIL_CLIENT_NAMESPACE,
            {
                "client_id": client_id.strip(),
                "client_secret": client_secret.strip(),
                "redirect_url": redirect_url.strip(),
            },
        )

    def get_oauth_client(self) -> dict[str, Any] | None:
        return self._vault.get_json(GMAIL_CLIENT_NAMESPACE)

    def list_account_aliases(self) -> list[str]:
        stored = self._vault.get_json(GMAIL_ACCOUNTS_NAMESPACE) or {}
        return sorted(stored.keys())

    def list_accounts_summary(self) -> list[dict[str, Any]]:
        """Return non-sensitive metadata for Ingress UI display (never returns tokens)."""
        stored = self._vault.get_json(GMAIL_ACCOUNTS_NAMESPACE) or {}
        return [
            {
                "alias": alias,
                "needs_reauth": bool(acct.get("needs_reauth") or not acct.get("refresh_token")),
                "reauth_reason": acct.get("reauth_reason") or "",
            }
            for alias, acct in sorted(stored.items())
        ]

    async def disconnect_account(self, account_alias: str) -> bool:
        """Delete stored OAuth tokens for one Gmail alias from /data/vault."""
        alias = account_alias.strip().lower()
        async with self._token_lock:
            accounts = dict(self._vault.get_json(GMAIL_ACCOUNTS_NAMESPACE) or {})
            if alias not in accounts:
                return False
            accounts.pop(alias)
            self._vault.set_json(GMAIL_ACCOUNTS_NAMESPACE, accounts)
            return True

    def _load_fresh_pending(self) -> dict[str, dict[str, Any]]:
        return load_fresh_vault_map(self._vault, GMAIL_PENDING_NAMESPACE, _PENDING_STATE_TTL)

    def _mark_account_needs_reauth(self, account_alias: str, reason: str) -> None:
        accounts = self._vault.get_json(GMAIL_ACCOUNTS_NAMESPACE) or {}
        if account_alias in accounts:
            accounts[account_alias]["needs_reauth"] = True
            accounts[account_alias]["reauth_reason"] = reason
            self._vault.set_json(GMAIL_ACCOUNTS_NAMESPACE, accounts)

    def get_pending_auth(self) -> dict[str, str] | None:
        """Return the latest unexpired pending OAuth authorization link for Ingress UI display."""
        latest = latest_pending_oauth(self._vault, GMAIL_PENDING_NAMESPACE, _PENDING_STATE_TTL)
        if not latest:
            return None
        return {
            "account_alias": str(latest.get("account_alias") or ""),
            "url": str(latest["url"]),
        }

    def start_authorization(self, *, account_alias: str) -> dict[str, str]:
        cfg = self.get_oauth_client()
        if not cfg:
            raise GmailConnectorError("Configure Google OAuth client_id and client_secret first")
        alias = account_alias.strip().lower()
        if not ALIAS_RE.match(alias):
            raise GmailConnectorError(
                "account_alias must be 1-48 lowercase letters, digits, hyphens, or underscores"
            )

        state = secrets.token_urlsafe(24)
        query = urlencode(
            {
                "client_id": cfg["client_id"],
                "redirect_uri": cfg["redirect_url"],
                "response_type": "code",
                "scope": GMAIL_READONLY_SCOPE,
                "access_type": "offline",
                "prompt": "consent",
                "state": state,
            }
        )
        url = f"{GOOGLE_AUTH_URL}?{query}"
        pending = self._load_fresh_pending()
        pending[state] = {
            "account_alias": alias,
            "url": url,
            "created_at": datetime.now(UTC).isoformat(),
        }
        self._vault.set_json(GMAIL_PENDING_NAMESPACE, pending)
        return {"url": url, "state": state}

    async def complete_authorization(
        self, callback_input: str, *, fallback_alias: str | None = None
    ) -> dict[str, Any]:
        cfg = self.get_oauth_client()
        if not cfg:
            raise GmailConnectorError("Google OAuth client is not configured")

        try:
            code, state, was_url = extract_oauth_code_and_state(callback_input)
        except ValueError as exc:
            raise GmailConnectorError(str(exc)) from exc

        if was_url and not state:
            raise GmailConnectorError("Gmail callback URL is missing required 'state' parameter")

        pending = self._load_fresh_pending()
        alias = fallback_alias.strip().lower() if fallback_alias else None
        if state:
            if state not in pending:
                raise GmailConnectorError("Gmail OAuth state mismatch or expired flow")
            alias = str(pending.pop(state)["account_alias"])
            self._vault.set_json(GMAIL_PENDING_NAMESPACE, pending)
        if not alias or not ALIAS_RE.match(alias):
            raise GmailConnectorError("Could not determine valid Gmail account alias")

        async with self._http() as client:
            resp = await client.post(
                GOOGLE_TOKEN_URL,
                data={
                    "client_id": cfg["client_id"],
                    "client_secret": cfg["client_secret"],
                    "code": code,
                    "grant_type": "authorization_code",
                    "redirect_uri": cfg["redirect_url"],
                },
            )
            if resp.status_code >= 400:
                raise GmailConnectorError(f"Google token exchange failed ({resp.status_code})")
            tok = resp.json()

        # Fail-closed security check: require exact gmail.readonly scope (never empty/broader)
        granted_scopes = set(str(tok.get("scope") or "").split())
        if granted_scopes != {GMAIL_READONLY_SCOPE}:
            raise GmailConnectorError(
                f"Refusing non-readonly or missing Gmail scope: {sorted(granted_scopes)}"
            )

        expires_in = int(tok.get("expires_in") or 3600)
        expires_at = (datetime.now(UTC) + timedelta(seconds=expires_in - 60)).isoformat()

        async with self._token_lock:
            accounts = self._vault.get_json(GMAIL_ACCOUNTS_NAMESPACE) or {}
            existing_refresh = (accounts.get(alias) or {}).get("refresh_token")
            refresh_token = tok.get("refresh_token") or existing_refresh
            if not refresh_token:
                raise GmailConnectorError(
                    "Google did not return a refresh_token; re-run OAuth with prompt=consent"
                )

            accounts[alias] = {
                "access_token": tok["access_token"],
                "refresh_token": refresh_token,
                "expires_at": expires_at,
                "scope": GMAIL_READONLY_SCOPE,
                "connected_at": datetime.now(UTC).isoformat(),
                "needs_reauth": False,
                "reauth_reason": None,
            }
            self._vault.set_json(GMAIL_ACCOUNTS_NAMESPACE, accounts)
        return {"account_alias": alias, "scope": GMAIL_READONLY_SCOPE}

    async def _get_access_token(self, account_alias: str) -> str:
        async with self._token_lock:
            cfg = self.get_oauth_client()
            accounts = self._vault.get_json(GMAIL_ACCOUNTS_NAMESPACE) or {}
            acct = accounts.get(account_alias)
            if not cfg or not acct:
                raise GmailConnectorError(f"Gmail account {account_alias!r} is not configured")

            expires_at = datetime.fromisoformat(acct["expires_at"])
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=UTC)
            if datetime.now(UTC) < expires_at and acct.get("access_token"):
                return str(acct["access_token"])

            async with self._http() as client:
                resp = await client.post(
                    GOOGLE_TOKEN_URL,
                    data={
                        "client_id": cfg["client_id"],
                        "client_secret": cfg["client_secret"],
                        "refresh_token": acct["refresh_token"],
                        "grant_type": "refresh_token",
                    },
                )
                if resp.status_code >= 400:
                    msg = f"Gmail token refresh failed for {account_alias!r} ({resp.status_code})"
                    if resp.status_code in {400, 401, 403}:
                        self._mark_account_needs_reauth(
                            account_alias, f"Google refresh rejected ({resp.status_code})"
                        )
                    raise GmailConnectorError(msg)
                tok = resp.json()

            # Reject any broadened scope if returned on refresh
            if tok.get("scope"):
                refreshed_scopes = set(str(tok["scope"]).split())
                if refreshed_scopes != {GMAIL_READONLY_SCOPE}:
                    raise GmailConnectorError(
                        f"Refusing broadened Gmail refresh scope: {sorted(refreshed_scopes)}"
                    )

            expires_in = int(tok.get("expires_in") or 3600)
            # Re-read right before writing to avoid clobbering concurrent account additions
            latest_accounts = self._vault.get_json(GMAIL_ACCOUNTS_NAMESPACE) or {}
            latest_acct = latest_accounts.get(account_alias, acct)
            latest_acct["access_token"] = tok["access_token"]
            if tok.get("refresh_token"):
                latest_acct["refresh_token"] = tok["refresh_token"]
            latest_acct["expires_at"] = (
                datetime.now(UTC) + timedelta(seconds=expires_in - 60)
            ).isoformat()
            latest_acct["needs_reauth"] = False
            latest_acct["reauth_reason"] = None
            latest_accounts[account_alias] = latest_acct
            self._vault.set_json(GMAIL_ACCOUNTS_NAMESPACE, latest_accounts)
            return str(latest_acct["access_token"])

    async def auth_status(self) -> list[AuthStatus]:
        if not self.get_oauth_client():
            return [
                AuthStatus(
                    provider=self.provider_name,
                    account_label="oauth_client",
                    state=AuthState.NOT_CONFIGURED,
                    message="Google OAuth client not configured",
                )
            ]
        accounts = self._vault.get_json(GMAIL_ACCOUNTS_NAMESPACE) or {}
        if not accounts:
            return [
                AuthStatus(
                    provider=self.provider_name,
                    account_label="accounts",
                    state=AuthState.AUTH_REQUIRED,
                    message="No Gmail accounts connected yet",
                )
            ]
        statuses: list[AuthStatus] = []
        for alias, acct in sorted(accounts.items()):
            if acct.get("needs_reauth") or not acct.get("refresh_token"):
                statuses.append(
                    AuthStatus(
                        provider=self.provider_name,
                        account_label=alias,
                        state=AuthState.AUTH_REQUIRED,
                        message=str(
                            acct.get("reauth_reason") or "Reconnect Gmail OAuth (gmail.readonly)"
                        ),
                    )
                )
            else:
                statuses.append(
                    AuthStatus(
                        provider=self.provider_name,
                        account_label=alias,
                        state=AuthState.OK,
                        message="Connected (gmail.readonly)",
                    )
                )
        return statuses

    async def search_and_fetch(
        self,
        *,
        account_alias: str,
        query: str,
        max_results: int = 6,
        skip_keys: set[str] | None = None,
        per_msg_pause: float = 0.0,
    ) -> list[dict[str, Any]]:
        """Run a read-only Gmail search query and fetch cleaned message payloads."""
        token = await self._get_access_token(account_alias)
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        clamped = max(1, min(max_results, 25))
        known = skip_keys or set()

        async with self._http() as client:
            list_resp: httpx.Response | None = None
            for delay in (0.0, 1.5, 4.0, 8.0):
                if delay:
                    await asyncio.sleep(delay)
                list_resp = await client.get(
                    f"{GMAIL_API_BASE}/messages",
                    headers=headers,
                    params={"q": query, "maxResults": clamped},
                )
                is_rate_limit = list_resp.status_code == 429 or (
                    list_resp.status_code == 403 and "ratelimitexceeded" in list_resp.text.lower()
                )
                if not is_rate_limit:
                    break
            assert list_resp is not None
            if list_resp.status_code == 401:
                async with self._token_lock:
                    self._mark_account_needs_reauth(
                        account_alias, "Gmail API rejected access token (401)"
                    )
            if list_resp.status_code >= 400:
                raise GmailConnectorError(f"Gmail search failed ({list_resp.status_code})")
            msg_refs = list_resp.json().get("messages") or []

            fetched: list[dict[str, Any]] = []
            for idx, ref in enumerate(msg_refs[:clamped]):
                msg_id = str(ref["id"])
                ev_key = f"gmail:{account_alias}:{msg_id}"
                if ev_key in known:
                    continue
                if idx > 0 and per_msg_pause > 0:
                    await asyncio.sleep(per_msg_pause)
                safe_id = quote(msg_id, safe="")
                msg_resp: httpx.Response | None = None
                for delay in (0.0, 1.5, 4.0):
                    if delay:
                        await asyncio.sleep(delay)
                    msg_resp = await client.get(
                        f"{GMAIL_API_BASE}/messages/{safe_id}",
                        headers=headers,
                        params={"format": "full"},
                    )
                    is_rl = msg_resp.status_code == 429 or (
                        msg_resp.status_code == 403 and "ratelimitexceeded" in msg_resp.text.lower()
                    )
                    if not is_rl:
                        break
                if msg_resp is None or msg_resp.status_code >= 400:
                    continue
                raw_msg = msg_resp.json()
                pdf_texts = await self._fetch_pdf_attachments(
                    client,
                    headers=headers,
                    safe_msg_id=safe_id,
                    raw_msg_id=msg_id,
                    account_alias=account_alias,
                    payload=raw_msg.get("payload"),
                )
                fetched.append(self._parse_message(account_alias, raw_msg, pdf_texts=pdf_texts))
        return fetched

    async def search_and_fetch_paginated(
        self,
        *,
        account_alias: str,
        query: str,
        max_results: int = 150,
        skip_keys: set[str] | None = None,
        per_msg_pause: float = 0.08,
        concurrency: int = 1,
    ) -> list[dict[str, Any]]:
        """Paginated read-only Gmail search for merchant bulk sweeps (skips already-cached IDs)."""
        token = await self._get_access_token(account_alias)
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        clamped = max(1, min(max_results, 250))
        workers = max(1, min(concurrency, 8))
        known = skip_keys or set()
        msg_ids: list[str] = []

        async with self._http() as client:
            page_token: str | None = None
            while len(msg_ids) < clamped:
                page_size = min(100, clamped - len(msg_ids))
                params: dict[str, Any] = {"q": query, "maxResults": page_size}
                if page_token:
                    params["pageToken"] = page_token
                list_resp: httpx.Response | None = None
                for delay in (0.0, 1.5, 4.0, 8.0):
                    if delay:
                        await asyncio.sleep(delay)
                    list_resp = await client.get(
                        f"{GMAIL_API_BASE}/messages",
                        headers=headers,
                        params=params,
                    )
                    is_rl = list_resp.status_code == 429 or (
                        list_resp.status_code == 403
                        and "ratelimitexceeded" in list_resp.text.lower()
                    )
                    if not is_rl:
                        break
                assert list_resp is not None
                if list_resp.status_code == 401:
                    async with self._token_lock:
                        self._mark_account_needs_reauth(
                            account_alias, "Gmail API rejected access token (401)"
                        )
                if list_resp.status_code >= 400:
                    raise GmailConnectorError(f"Gmail search failed ({list_resp.status_code})")
                data = list_resp.json()
                for ref in data.get("messages") or []:
                    mid = str(ref.get("id") or "")
                    if mid:
                        msg_ids.append(mid)
                page_token = data.get("nextPageToken")
                if not page_token or not (data.get("messages") or []):
                    break

            uncached_ids = [
                mid for mid in msg_ids[:clamped] if f"gmail:{account_alias}:{mid}" not in known
            ]
            if not uncached_ids:
                return []

            rate_limited = False

            async def _fetch_one(idx: int, msg_id: str) -> dict[str, Any] | None:
                nonlocal rate_limited
                if rate_limited:
                    return None
                if workers == 1 and idx > 0 and per_msg_pause > 0:
                    await asyncio.sleep(per_msg_pause)
                safe_id = quote(msg_id, safe="")
                msg_resp: httpx.Response | None = None
                is_rl = False
                for delay in (0.0, 1.5, 4.0):
                    if rate_limited:
                        return None
                    if delay:
                        await asyncio.sleep(delay)
                    msg_resp = await client.get(
                        f"{GMAIL_API_BASE}/messages/{safe_id}",
                        headers=headers,
                        params={"format": "full"},
                    )
                    is_rl = msg_resp.status_code == 429 or (
                        msg_resp.status_code == 403 and "ratelimitexceeded" in msg_resp.text.lower()
                    )
                    if not is_rl:
                        break
                if is_rl:
                    rate_limited = True
                    return None
                if msg_resp is None or msg_resp.status_code >= 400:
                    return None
                raw_msg = msg_resp.json()
                pdf_texts = await self._fetch_pdf_attachments(
                    client,
                    headers=headers,
                    safe_msg_id=safe_id,
                    raw_msg_id=msg_id,
                    account_alias=account_alias,
                    payload=raw_msg.get("payload"),
                )
                return self._parse_message(account_alias, raw_msg, pdf_texts=pdf_texts)

            if workers == 1:
                fetched = []
                for idx, mid in enumerate(uncached_ids):
                    item = await _fetch_one(idx, mid)
                    if item is not None:
                        fetched.append(item)
                    if rate_limited:
                        break
            else:
                sem = asyncio.Semaphore(workers)

                async def _bounded(idx: int, mid: str) -> dict[str, Any] | None:
                    async with sem:
                        return await _fetch_one(idx, mid)

                raw_items = await asyncio.gather(
                    *(_bounded(idx, mid) for idx, mid in enumerate(uncached_ids))
                )
                fetched = [item for item in raw_items if item is not None]

            if rate_limited and not fetched:
                raise GmailConnectorError("Gmail message fetch rate limited (429)")
        return fetched

    async def _fetch_pdf_attachments(
        self,
        client: httpx.AsyncClient,
        *,
        headers: dict[str, str],
        safe_msg_id: str,
        raw_msg_id: str,
        account_alias: str,
        payload: Any,
    ) -> list[tuple[str, str]]:
        if not isinstance(payload, dict):
            return []
        refs: list[tuple[str, str | None, str | None]] = []
        self._collect_pdf_refs(payload, refs)
        extracted: list[tuple[str, str]] = []
        for name, att_id, inline_b64 in refs[:_MAX_PDF_ATTACHMENTS_PER_MSG]:
            raw_b64 = inline_b64
            if not raw_b64 and att_id:
                safe_att = quote(att_id, safe="")
                try:
                    resp = await client.get(
                        f"{GMAIL_API_BASE}/messages/{safe_msg_id}/attachments/{safe_att}",
                        headers=headers,
                    )
                except httpx.HTTPError:
                    continue
                if not (200 <= resp.status_code < 300) or (
                    len(resp.content) > _MAX_PDF_ATTACHMENT_B64_RESP_BYTES
                ):
                    continue
                try:
                    data = resp.json()
                except ValueError:
                    continue
                raw_b64 = str(data.get("data") or "") if isinstance(data, dict) else ""
            if not raw_b64:
                continue
            try:
                pdf_bytes = base64.urlsafe_b64decode(raw_b64 + "===")
            except ValueError:
                continue
            if self._doc_vault is not None and pdf_bytes.startswith(b"%PDF-"):
                with contextlib.suppress(VaultError, OSError):
                    self._doc_vault.put(
                        "gmail",
                        pdf_bytes,
                        filename=name,
                        content_type="application/pdf",
                        metadata={"account_alias": account_alias, "gmail_message_id": raw_msg_id},
                    )
            if text := await asyncio.to_thread(_extract_pdf_attachment_text, pdf_bytes):
                extracted.append((name, text))
        return extracted

    @classmethod
    def _parse_message(
        cls,
        account_alias: str,
        raw: dict[str, Any],
        *,
        pdf_texts: list[tuple[str, str]] | None = None,
    ) -> dict[str, Any]:
        payload = raw.get("payload") or {}
        hdrs = {
            str(h.get("name", "")).lower(): str(h.get("value", ""))
            for h in (payload.get("headers") or [])
        }
        plain_parts: list[str] = []
        html_parts: list[str] = []
        cls._collect_parts(payload, plain_parts, html_parts)

        plain_text = "\n\n".join(p.strip() for p in plain_parts if p.strip())
        html_text = html_to_clean_text("\n".join(html_parts)) if html_parts else ""

        # Prefer HTML when text/plain is empty or just a short "view in HTML" stub
        if html_text and (
            not plain_text or (len(plain_text) < 80 and len(html_text) > len(plain_text))
        ):
            body_text = html_text
        elif plain_text:
            body_text = plain_text
        else:
            body_text = str(raw.get("snippet") or "")

        for att_name, att_text in pdf_texts or ():
            body_text = f"{body_text}\n\n--- Attachment: {att_name} ---\n{att_text}".strip()

        if len(body_text) > MAX_CLEAN_BODY_CHARS:
            body_text = body_text[:MAX_CLEAN_BODY_CHARS] + "\n...[truncated]"

        msg_id = str(raw.get("id") or "")
        return {
            "evidence_key": f"gmail:{account_alias}:{msg_id}",
            "source_type": "gmail_receipt",
            "account_alias": account_alias,
            "gmail_message_id": msg_id,
            "thread_id": str(raw.get("threadId") or ""),
            "date": hdrs.get("date", ""),
            "from": hdrs.get("from", ""),
            "to": hdrs.get("to", ""),
            "subject": hdrs.get("subject", ""),
            "snippet": str(raw.get("snippet") or ""),
            "text_body": body_text,
            "fetched_at": datetime.now(UTC).isoformat(),
        }

    @classmethod
    def _collect_parts(
        cls, part: dict[str, Any], plain_parts: list[str], html_parts: list[str]
    ) -> None:
        mime = str(part.get("mimeType") or "").lower()
        body_data = (part.get("body") or {}).get("data")
        if body_data and mime in {"text/plain", "text/html"}:
            decoded = base64.urlsafe_b64decode(body_data + "===").decode("utf-8", errors="replace")
            if mime == "text/plain":
                plain_parts.append(decoded)
            else:
                html_parts.append(decoded)
        for child in part.get("parts") or []:
            cls._collect_parts(child, plain_parts, html_parts)

    @classmethod
    def _collect_pdf_refs(
        cls, part: dict[str, Any], out: list[tuple[str, str | None, str | None]]
    ) -> None:
        if len(out) >= _MAX_PDF_ATTACHMENTS_PER_MSG:
            return
        mime = str(part.get("mimeType") or "").lower()
        raw_name = str(part.get("filename") or "").strip()
        is_pdf = mime == "application/pdf" or (
            mime == "application/octet-stream" and raw_name.lower().endswith(".pdf")
        )
        if is_pdf:
            raw_body = part.get("body")
            body: dict[str, Any] = raw_body if isinstance(raw_body, dict) else {}
            size = int(body.get("size") or 0)
            if size <= _MAX_PDF_ATTACHMENT_BYTES:
                safe_name = _CONTROL_RE.sub("", Path(raw_name or "attachment.pdf").name)[:120]
                att_id = str(body.get("attachmentId") or "").strip() or None
                inline = str(body.get("data") or "").strip() or None
                if att_id or inline:
                    out.append((safe_name or "attachment.pdf", att_id, inline))
        for child in part.get("parts") or []:
            if isinstance(child, dict):
                cls._collect_pdf_refs(child, out)
