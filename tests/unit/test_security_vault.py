"""Unit tests for SecretVault, AgentTokenManager, readonly_http_client, and packaging parity."""

from __future__ import annotations

import stat
import tomllib
from pathlib import Path

import httpx
import pytest
import respx

from app.connectors.base import WriteMethodBlockedError, readonly_http_client
from app.security.auth import sanitize_ingress_base_path
from app.security.vault import AgentTokenManager, SecretVault, VaultError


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
    for bad in ("../outside", "a/b", ".hidden", "UPPER", ""):
        with pytest.raises(VaultError):
            vault.set_json(bad, {"x": 1})


def test_agent_token_manager_caches_hash_and_rotates(tmp_path: Path) -> None:
    vault = SecretVault(tmp_path / "vault")
    mgr = AgentTokenManager(vault)
    assert not mgr.is_configured()
    assert not mgr.verify("anything")

    token = mgr.rotate_token()
    assert token.startswith("haf_")
    assert mgr.is_configured()
    assert mgr.verify(token)
    assert not mgr.verify(token + "x")

    stored = vault.get_json(AgentTokenManager.NAMESPACE)
    assert stored is not None
    assert token not in str(stored)

    new_token = mgr.rotate_token()
    assert new_token != token
    assert not mgr.verify(token)
    assert mgr.verify(new_token)


@pytest.mark.asyncio
async def test_readonly_http_client_blocks_mutations_and_traversals() -> None:
    with respx.mock(base_url="https://example.test") as mock_api:
        mock_api.post("/auth").mock(return_value=httpx.Response(200, json={"ok": True}))
        mock_api.get("/accounts").mock(return_value=httpx.Response(200, json=[]))

        async with readonly_http_client(
            base_url="https://example.test",
            allowed_post_urls=("/auth",),
        ) as client:
            assert (await client.get("/accounts")).status_code == 200
            assert (await client.post("/auth")).status_code == 200

            # Mutating verbs blocked
            with pytest.raises(WriteMethodBlockedError):
                await client.put("/accounts/1")
            with pytest.raises(WriteMethodBlockedError):
                await client.patch("/accounts/1")
            with pytest.raises(WriteMethodBlockedError):
                await client.delete("/accounts/1")

            # Non-allowlisted POST, prefix spoofing, traversal, and host escape blocked (SEC-6)
            for bad_url in (
                "/payments",
                "/auth_transfer",
                "/auth/../payments",
                "/auth/%2e%2e/payments",
                "https://evil.example/auth",
            ):
                with pytest.raises(WriteMethodBlockedError):
                    await client.post(bad_url)


def test_sanitize_ingress_base_path_blocks_open_redirects() -> None:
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


def test_requirements_txt_matches_pyproject_dependencies() -> None:
    """Regression test (SIMP-8 / REL-6): keep requirements.txt in sync with pyproject.toml."""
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
