"""Unit tests for Vault, TokenManager, HTTP guard, Auth/CSRF, Settings, Models, and Packaging."""

from __future__ import annotations

import stat
import tomllib
from decimal import Decimal
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
import respx
from fastapi import HTTPException
from pydantic import ValidationError
from starlette.requests import Request

from app.config import Settings
from app.connectors.base import WriteMethodBlockedError, readonly_http_client
from app.domain.models import (
    AllocationInput,
    CategoryUpsertRequest,
    FlowType,
    ListBrokerageEventsQuery,
    ListTransactionsQuery,
)
from app.runner import _ManagedUvicornServer
from app.security.auth import (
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


def _fake_post_request(headers: dict[str, str]) -> Request:
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/admin/agent-token/rotate",
        "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()],
    }
    return Request(scope)


def test_vault_encrypts_at_rest_with_strict_permissions(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    vault = SecretVault(vault_dir)

    secret_val = "super-sensitive-oauth-refresh-token-12345"
    vault.set_json("gmail_accounts", {"personal": {"refresh_token": secret_val}})

    enc_file = vault_dir / "gmail_accounts.enc"
    key_file = vault_dir / ".master.key"
    assert enc_file.is_file()
    assert key_file.is_file()

    assert stat.S_IMODE(vault_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(enc_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600

    raw_bytes = enc_file.read_bytes()
    assert secret_val.encode() not in raw_bytes

    reloaded = SecretVault(vault_dir)
    assert reloaded.get_json("gmail_accounts") == {"personal": {"refresh_token": secret_val}}

    enc_file.write_bytes(raw_bytes[:-4] + b"XXXX")
    with pytest.raises(VaultError):
        reloaded.get_json("gmail_accounts")


def test_vault_rejects_path_traversal_namespaces(tmp_path: Path) -> None:
    vault = SecretVault(tmp_path / "vault")
    for bad in ("../outside", "a/b", ".hidden", "UPPER", "", "agent_token\n"):
        with pytest.raises(VaultError):
            vault.set_json(bad, {"x": 1})

    # SEC-CONN-12 & SEC-ISO-3: scoped vault enforces namespace isolation including re-scoping
    scoped = vault.scoped("enable_banking_config", "enable_banking_sessions")
    scoped.set_json("enable_banking_config", {"ok": True})
    assert scoped.get_json("enable_banking_config") == {"ok": True}
    narrower = scoped.scoped("enable_banking_config")
    assert narrower.get_json("enable_banking_config") == {"ok": True}
    with pytest.raises(VaultError, match="outside component scope"):
        narrower.get_json("enable_banking_sessions")
    with pytest.raises(VaultError, match="outside component scope"):
        scoped.scoped("agent_token")
    with pytest.raises(VaultError, match="outside component scope"):
        scoped.get_json("agent_token")
    with pytest.raises(VaultError, match="outside component scope"):
        scoped.set_json("fints_connections", {"x": 1})


def test_agent_token_manager_caches_stat_tuple_and_rotates(tmp_path: Path) -> None:
    vault = SecretVault(tmp_path / "vault")
    mgr = AgentTokenManager(vault)
    assert not mgr.is_configured()
    assert not mgr.verify("anything")

    token = mgr.rotate_token()
    assert token.startswith("haf_")
    assert mgr.is_configured()
    assert mgr.verify(token)
    assert not mgr.verify(token + "x")
    assert mgr._cached_stat is not None and len(mgr._cached_stat) == 3

    stored = vault.get_json(AgentTokenManager.NAMESPACE)
    assert stored is not None
    assert token not in str(stored)

    new_token = mgr.rotate_token()
    assert new_token != token
    assert not mgr.verify(token)
    assert mgr.verify(new_token)


@pytest.mark.asyncio
async def test_readonly_http_client_blocks_mutations_http_ports_and_empty_allowlist() -> None:
    """Regression tests (SEC-8): fail closed on empty allowlist, plaintext http, and non-443."""
    with pytest.raises(ValueError, match="at least one allowed host"):
        readonly_http_client()

    with pytest.raises(WriteMethodBlockedError, match="https://"):
        readonly_http_client(base_url="http://api.enablebanking.com")

    with pytest.raises(WriteMethodBlockedError, match="443"):
        readonly_http_client(base_url="https://api.enablebanking.com:8443")

    with respx.mock(base_url="https://example.test") as mock_api:
        mock_api.post("/auth").mock(return_value=httpx.Response(200, json={"ok": True}))
        mock_api.get("/accounts").mock(return_value=httpx.Response(200, json=[]))

        async with readonly_http_client(
            base_url="https://example.test",
            allowed_post_urls=("/auth",),
        ) as client:
            assert client._trust_env is False
            assert (await client.get("/accounts")).status_code == 200
            assert (await client.post("/auth")).status_code == 200

            with pytest.raises(WriteMethodBlockedError):
                await client.put("/accounts/1")
            with pytest.raises(WriteMethodBlockedError):
                await client.patch("/accounts/1")
            with pytest.raises(WriteMethodBlockedError):
                await client.delete("/accounts/1")
            with pytest.raises(WriteMethodBlockedError):
                await client.get("http://example.test/accounts")
            with pytest.raises(WriteMethodBlockedError):
                await client.get("https://example.test:8443/accounts")
            with pytest.raises(WriteMethodBlockedError, match="userinfo"):
                await client.get("https://user:secret@example.test/accounts")

            for bad_url in (
                "/payments",
                "/auth_transfer",
                "/auth?secret=123",
                "/%61uth",
                "/auth/../payments",
                "/auth/%2e%2e/payments",
                "https://evil.example/auth",
            ):
                with pytest.raises(WriteMethodBlockedError) as exc_info:
                    await client.post(bad_url)
                assert "secret=123" not in str(exc_info.value)


def test_csrf_guard_blocks_same_site_and_origin_mismatch_but_allows_lan_http() -> None:
    """Regression tests (SEC-5): block same-site/cross-site/bad Origin; allow HA OS LAN HTTP."""
    # Allowed: same-origin fetch metadata + matching Origin
    ensure_same_origin_post(
        _fake_post_request(
            {
                "Sec-Fetch-Site": "same-origin",
                "Origin": "https://ha.example.com",
                "Host": "ha.example.com",
            }
        )
    )
    # Allowed: same-origin fetch metadata (even if privacy mode/extension sends Origin: null)
    ensure_same_origin_post(
        _fake_post_request(
            {
                "Sec-Fetch-Site": "same-origin",
                "Origin": "null",
                "Host": "127.0.0.1:8099",
            }
        )
    )
    # Allowed: LAN HTTP HA OS (no Sec-Fetch-Site, Origin matches X-Forwarded-Host)
    ensure_same_origin_post(
        _fake_post_request(
            {
                "Origin": "http://homeassistant.local:8123",
                "Host": "172.30.32.1:8099",
                "X-Forwarded-Host": "homeassistant.local:8123",
            }
        )
    )
    # Allowed: HA Companion App / WebKit iframe POST sending Origin: null with same-origin
    # Referer matching BOTH host and X-Ingress-Path prefix
    ensure_same_origin_post(
        _fake_post_request(
            {
                "Origin": "null",
                "Host": "172.30.33.5:8099",
                "X-Forwarded-Host": "example.ui.nabu.casa",
                "X-Ingress-Path": "/api/hassio_ingress/session_tok_123",
                "Referer": "https://example.ui.nabu.casa/api/hassio_ingress/session_tok_123/rules",
            }
        )
    )

    # Blocked: headerless, same-site, cross-site, bad Origin, bad Referer/Ingress path (SEC-CORE-2)
    for bad_hdrs in (
        {},
        {"Host": "127.0.0.1:8099"},
        {"Sec-Fetch-Site": "cross-site"},
        {"Sec-Fetch-Site": "same-site"},
        {"Origin": "null", "Host": "127.0.0.1:8099"},
        {
            "Origin": "null",
            "Host": "172.30.33.5:8099",
            "X-Forwarded-Host": "example.ui.nabu.casa",
            "X-Ingress-Path": "/api/hassio_ingress/session_tok_123",
            "Referer": "https://evil.example.com/api/hassio_ingress/session_tok_123/rules",
        },
        {
            "Origin": "null",
            "Host": "172.30.33.5:8099",
            "X-Forwarded-Host": "example.ui.nabu.casa",
            "X-Ingress-Path": "/api/hassio_ingress/session_tok_123",
            "Referer": "https://example.ui.nabu.casa/api/hassio_ingress/other_addon/page",
        },
        {"Origin": "http://127.0.0.1:3000", "Host": "127.0.0.1:8099"},
        {"Origin": "http://ha.example.com", "Host": "ha.example.com:443"},
        {"Origin": "https://evil.example.com", "Host": "ha.example.com"},
    ):
        with pytest.raises(HTTPException) as exc_info:
            ensure_same_origin_post(_fake_post_request(bad_hdrs))
        assert exc_info.value.status_code == 403

    # Allowed: HA Companion App / WebKit POST with Origin: null + NO Referer + NO X-Forwarded-Host,
    # authenticated via server-signed HMAC CSRF token bound to X-Ingress-Path
    csrf_secret = b"0" * 32
    ingress_path = "/api/hassio_ingress/session_tok_xyz"
    valid_tok = make_csrf_token(csrf_secret, ingress_path)
    ensure_same_origin_post(
        _fake_post_request(
            {
                "Origin": "null",
                "Host": "172.30.33.5:8099",
                "X-Ingress-Path": ingress_path,
                "X-CSRF-Token": valid_tok,
            }
        ),
        csrf_secret=csrf_secret,
    )
    # Blocked: forged CSRF token, wrong X-Ingress-Path, or explicit cross-site Fetch Metadata
    for bad_csrf_hdrs in (
        {
            "Origin": "null",
            "Host": "172.30.33.5:8099",
            "X-Ingress-Path": ingress_path,
            "X-CSRF-Token": "0" * 32,
        },
        {
            "Origin": "null",
            "Host": "172.30.33.5:8099",
            "X-Ingress-Path": "/api/hassio_ingress/other_session",
            "X-CSRF-Token": valid_tok,
        },
        {
            "Sec-Fetch-Site": "cross-site",
            "X-Ingress-Path": ingress_path,
            "X-CSRF-Token": valid_tok,
        },
    ):
        with pytest.raises(HTTPException) as exc_info:
            ensure_same_origin_post(_fake_post_request(bad_csrf_hdrs), csrf_secret=csrf_secret)
        assert exc_info.value.status_code == 403


def test_settings_dsn_validation_and_model_payload_bounds() -> None:
    """Regression tests (SEC-7, SEC-12, SIMP-7): DSN validation, no ',public', payload caps."""
    ok = Settings(db_name="finance_prod", db_host="db.internal")
    assert "search_path%3Dfinance" in ok.ingestor_dsn
    assert "public" not in ok.ingestor_dsn

    for bad_db in ("postgres", "homeassistant", "bad;drop", "123bad"):
        with pytest.raises(ValidationError):
            Settings(db_name=bad_db)

    for bad_host in ("host?sslmode=disable", "u@host", "host name", "a/b"):
        with pytest.raises(ValidationError):
            Settings(db_host=bad_host)

    with pytest.raises(ValidationError):
        Settings(gmail_max_search_window_days=15)

    # SEC-CORE-1: ingestor and agent DB roles must differ
    with pytest.raises(ValidationError, match="differ"):
        Settings(db_ingestor_user="same_role", db_agent_user="same_role")

    # SEC-CORE-6: bounded offsets prevent bigint overflow / full-table scan DoS
    with pytest.raises(ValidationError):
        ListTransactionsQuery(offset=100_001)
    with pytest.raises(ValidationError):
        ListBrokerageEventsQuery(offset=10**12)

    # SEC-12: oversized metadata / tags / note rejected
    with pytest.raises(ValidationError, match="maximum size"):
        CategoryUpsertRequest(slug="big", name="Big", metadata={"blob": "x" * 9000})
    with pytest.raises(ValidationError):
        AllocationInput(
            amount=Decimal("-10.00"),
            flow_type=FlowType.EXPENSE,
            tags=[f"t{i}" for i in range(30)],
        )
    with pytest.raises(ValidationError):
        AllocationInput(
            amount=Decimal("-10.00"),
            flow_type=FlowType.EXPENSE,
            category_id=uuid4(),
            note="a" * 1001,
        )


def test_sanitize_ingress_base_path_and_managed_uvicorn_server() -> None:
    import uvicorn

    assert (
        sanitize_ingress_base_path("/api/hassio_ingress/abc-123/") == "/api/hassio_ingress/abc-123"
    )
    assert sanitize_ingress_base_path(None) == ""
    for bad in (
        "//evil.example",
        "https://evil.example",
        "/a/../b",
        "javascript:alert(1)",
        "/a?b=1",
    ):
        assert sanitize_ingress_base_path(bad) == ""

    srv = _ManagedUvicornServer(uvicorn.Config(app=lambda *a: None))
    with srv.capture_signals():
        pass


def test_requirements_txt_matches_pyproject_dependencies() -> None:
    root = Path(__file__).resolve().parents[2]
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    py_deps = sorted(pyproject["project"]["dependencies"])
    req_deps = sorted(
        line.strip()
        for line in (root / "ha-finance" / "requirements.txt")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip() and not line.strip().startswith("#")
    )
    assert req_deps == py_deps
    assert not any(d.startswith(("sqlalchemy", "alembic", "pydantic-settings")) for d in py_deps)


def test_document_vault_encrypts_dedups_and_rejects_traversal(tmp_path: Path) -> None:
    vault = SecretVault(tmp_path / "vault")
    doc_dir = tmp_path / "doc_vault"
    doc_vault = DocumentVault(doc_dir, vault)

    pdf_bytes = b"%PDF-1.4\nConfidential Trade Republic Dividend Statement 12345\n%%EOF\n"
    doc_key = doc_vault.put(
        "trade_republic",
        pdf_bytes,
        filename="../../evil/statement;name.pdf",
        content_type="application/pdf; charset=utf-8",
        account_external_id="trade_republic:depot",
        metadata={"timeline_item_id": "item-42"},
    )
    assert doc_key.startswith("doc:trade_republic:")
    assert doc_vault.count() == 1
    assert doc_vault.count("trade_republic") == 1

    # Duplicate bytes reuse the same doc_key and merge metadata without duplicating blobs
    doc_key2 = doc_vault.put(
        "trade_republic",
        pdf_bytes,
        filename="ignored.pdf",
        metadata={"title": "Apple Inc."},
    )
    assert doc_key2 == doc_key
    assert doc_vault.count() == 1

    # Verify strict permissions and ciphertext-only storage on disk
    provider, digest = parse_doc_key(doc_key)
    blob_path = doc_dir / provider / f"{digest}.blob.enc"
    meta_path = doc_dir / provider / f"{digest}.meta.enc"
    assert stat.S_IMODE(doc_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(blob_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(meta_path.stat().st_mode) == 0o600
    assert b"Confidential" not in blob_path.read_bytes()
    assert b"Apple Inc." not in meta_path.read_bytes()

    found = doc_vault.get(doc_key)
    assert found is not None
    raw_out, meta_out = found
    assert raw_out == pdf_bytes
    assert meta_out["filename"] == "statement_name.pdf"
    assert meta_out["content_type"] == "application/pdf"
    assert meta_out["metadata"] == {"timeline_item_id": "item-42", "title": "Apple Inc."}
    assert len(doc_vault.list_docs()) == 1
    assert len(doc_vault.list_docs("schwab")) == 0

    # Fail closed on traversal, malformed keys, empty/oversized blobs
    for bad_prov in ("../etc", "a/b", "UPPER", ""):
        with pytest.raises(VaultError):
            doc_vault.put(bad_prov, b"%PDF-1.4\n")
    for bad_key in ("doc:../etc:" + "a" * 64, "doc:tr:short", "bad", ""):
        with pytest.raises(VaultError):
            parse_doc_key(bad_key)
    with pytest.raises(VaultError):
        doc_vault.put("manual", b"")
    with pytest.raises(VaultError):
        doc_vault.put("manual", b"x" * (MAX_DOC_BYTES + 1))
    assert sanitize_doc_filename('a/b\\c"d;e.pdf') == "c_d_e.pdf"
