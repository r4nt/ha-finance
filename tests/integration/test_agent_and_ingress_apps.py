"""Real-Postgres integration tests for Agent REST+MCP (:8080) & Ingress UI (:8099) boundaries."""

from __future__ import annotations

import base64
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
import respx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.api.agent_rest import create_agent_app
from app.api.ingress_ui import create_ingress_app
from app.config import Settings
from app.connectors.enable_banking import EnableBankingConnector
from app.connectors.gmail import (
    GMAIL_ACCOUNTS_NAMESPACE,
    GMAIL_READONLY_SCOPE,
    GOOGLE_TOKEN_URL,
    GmailReadOnlyConnector,
)
from app.db.pool import DualRolePools
from app.db.repositories import AgentRepository, IngestorRepository
from app.domain.models import AccountType, CanonicalAccount, CanonicalTransaction
from app.evidence.kv_store import EvidenceKVStore
from app.evidence.matcher import EvidenceService
from app.ha.supervisor import HASupervisorClient
from app.scheduler.runner import SyncOrchestrator
from app.security.vault import AgentTokenManager, SecretVault


def _test_rsa_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


async def _mcp_call(
    client: httpx.AsyncClient,
    headers: dict[str, str],
    name: str,
    arguments: dict[str, Any],
    req_id: int = 10,
) -> dict[str, Any]:
    resp = await client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    )
    assert resp.status_code == 200
    result: dict[str, Any] = resp.json()["result"]
    return result


@pytest.mark.asyncio
async def test_agent_api_rest_mcp_full_surface_and_security_isolation(
    live_pg_settings: Settings, clean_pools: DualRolePools, tmp_path: Path
) -> None:
    ingestor = IngestorRepository(clean_pools)
    agent_repo = AgentRepository(clean_pools)

    dkb_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="enable_banking",
            institution_name="DKB",
            institution_country="DE",
            external_id="DE89370400440532013000",
            alias="DKB Giro",
            account_type=AccountType.CHECKING,
            currency="EUR",
            metadata={"iban": "DE89370400440532013000", "uid": "secret-uid"},
        )
    )
    com_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="enable_banking",
            institution_name="comdirect",
            institution_country="DE",
            external_id="DE12200411330123456789",
            alias="comdirect Giro",
            account_type=AccountType.CHECKING,
            currency="EUR",
        )
    )

    dkb_txs = await ingestor.insert_transactions(
        dkb_id,
        [
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="DE89370400440532013000",
                booked_at=datetime(2026, 12, 20, tzinfo=UTC),
                value_date=date(2026, 12, 20),
                amount=Decimal("-85.00"),
                currency="EUR",
                counterparty_name="AMZN Mktp DE",
                description="AMZN Mktp DE*9911",
                merchant_raw="AMZN Mktp DE",
                dedup_key="eb:tx1",
                raw_external_id="tx1",
                raw_payload={"id": "tx1"},
            ),
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="DE89370400440532013000",
                booked_at=datetime(2026, 12, 21, tzinfo=UTC),
                value_date=date(2026, 12, 21),
                amount=Decimal("-1000.00"),
                currency="EUR",
                counterparty_name="Self",
                description="Transfer to comdirect",
                merchant_raw="Self",
                dedup_key="eb:tx2",
                raw_external_id="tx2",
                raw_payload={"id": "tx2"},
            ),
        ],
    )
    com_txs = await ingestor.insert_transactions(
        com_id,
        [
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="DE12200411330123456789",
                booked_at=datetime(2026, 12, 21, tzinfo=UTC),
                value_date=date(2026, 12, 21),
                amount=Decimal("1000.00"),
                currency="EUR",
                counterparty_name="Self",
                description="Transfer from DKB",
                merchant_raw="Self",
                dedup_key="eb:tx3",
                raw_external_id="tx3",
                raw_payload={"id": "tx3"},
            )
        ],
    )
    tx_amzn = UUID(str(dkb_txs[0]["id"]))
    tx_out = UUID(str(dkb_txs[1]["id"]))
    tx_in = UUID(str(com_txs[0]["id"]))

    await ingestor.link_evidence(
        transaction_id=tx_amzn,
        evidence_key="gmail:personal:msg-1",
        source_account="personal",
    )

    vault = SecretVault(tmp_path / "vault")
    token_mgr = AgentTokenManager(vault)
    valid_token = token_mgr.rotate_token()

    kv = EvidenceKVStore(tmp_path / "evidence_kv.sqlite")
    kv.put(
        "gmail:personal:msg-1",
        {
            "evidence_key": "gmail:personal:msg-1",
            "source_type": "gmail_receipt",
            "account_alias": "personal",
            "subject": "Amazon.de order #9911",
            "text_body": "Item 1: Detergent 50,00 EUR\nItem 2: USB-C Hub 35,00 EUR",
        },
    )
    gmail = GmailReadOnlyConnector(vault)
    gmail.configure_oauth_client(
        client_id="cid", client_secret="csec", redirect_url="https://localhost/gmail"
    )
    vault.set_json(
        GMAIL_ACCOUNTS_NAMESPACE,
        {
            "personal": {
                "access_token": "tok-ok",
                "refresh_token": "ref-ok",
                "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                "scope": GMAIL_READONLY_SCOPE,
            }
        },
    )
    ev_svc = EvidenceService(gmail, kv, max_searches_per_tx_hour=2, max_searches_global_hour=10)
    agent_app = create_agent_app(
        agent_repo=agent_repo,
        evidence_service=ev_svc,
        token_manager=token_mgr,
    )

    async with (
        agent_app.router.lifespan_context(agent_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=agent_app), base_url="http://agent.local"
        ) as client,
    ):
        assert (await client.get("/health")).status_code == 200
        assert (await client.get("/api/v1/transactions")).status_code == 401
        assert (
            await client.post(
                "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
            )
        ).status_code == 401

        headers = {"Authorization": f"Bearer {valid_token}"}

        # Admin routes do not exist on :8080
        assert (await client.post("/admin/agent-token/rotate", headers=headers)).status_code == 404
        assert (await client.get("/reauth", headers=headers)).status_code == 404

        # SIMP-2 / SEC-8: list_accounts must NOT leak IBAN or metadata
        accts = (await client.get("/api/v1/accounts", headers=headers)).json()
        assert len(accts) == 2
        for a in accts:
            assert "metadata" not in a and "external_id" not in a

        # get_transaction 200 & 404
        assert (
            await client.get(f"/api/v1/transactions/{tx_amzn}", headers=headers)
        ).status_code == 200
        assert (
            await client.get(f"/api/v1/transactions/{uuid4()}", headers=headers)
        ).status_code == 404
        assert (
            await client.get(f"/api/v1/transactions/{uuid4()}/evidence", headers=headers)
        ).status_code == 404

        # Read KV evidence + on-demand Gmail search (200, then 502 upstream error, then 429 limit)
        ev_resp = await client.get(f"/api/v1/transactions/{tx_amzn}/evidence", headers=headers)
        assert ev_resp.status_code == 200 and "USB-C Hub" in ev_resp.json()[0]["text_body"]

        msg_b64 = base64.urlsafe_b64encode(b"Amazon Hub 35,00 EUR").decode()
        with respx.mock(assert_all_called=False) as mock_api:
            mock_api.get("https://gmail.googleapis.com/gmail/v1/users/me/messages").mock(
                side_effect=[
                    httpx.Response(200, json={"messages": [{"id": "msg-2"}]}),
                    httpx.Response(503, text="unavailable"),
                ]
            )
            mock_api.get("https://gmail.googleapis.com/gmail/v1/users/me/messages/msg-2").mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "id": "msg-2",
                        "payload": {
                            "mimeType": "text/plain",
                            "headers": [{"name": "Subject", "value": "Hub Receipt"}],
                            "body": {"data": msg_b64},
                        },
                    },
                )
            )
            s1 = await client.post(
                f"/api/v1/transactions/{tx_amzn}/evidence/search",
                headers=headers,
                json={"keywords": ["Hub"], "days_before": 5, "days_after": 2},
            )
            assert s1.status_code == 200 and len(s1.json()) == 1

            # Upstream failure returns clean sanitized 502
            s2 = await client.post(
                f"/api/v1/transactions/{tx_amzn}/evidence/search",
                headers=headers,
                json={"keywords": ["Hub"]},
            )
            assert s2.status_code == 502

            # 3rd search on same tx hits per-tx rate limit (429)
            s3 = await client.post(
                f"/api/v1/transactions/{tx_amzn}/evidence/search",
                headers=headers,
                json={"keywords": ["Hub"]},
            )
            assert s3.status_code == 429

        # Categories CRUD: create root + child, move, archive, 404/422 errors
        root_id = (
            await client.post(
                "/api/v1/categories",
                headers=headers,
                json={"slug": "living", "name": "Living", "default_flow_type": "expense"},
            )
        ).json()["id"]
        child_id = (
            await client.post(
                "/api/v1/categories",
                headers=headers,
                json={
                    "slug": "household",
                    "name": "Household",
                    "parent_id": root_id,
                    "default_flow_type": "expense",
                },
            )
        ).json()["id"]
        temp_id = (
            await client.post(
                "/api/v1/categories",
                headers=headers,
                json={"slug": "temp_cat", "name": "Temp"},
            )
        ).json()["id"]

        assert (await client.get("/api/v1/categories", headers=headers)).status_code == 200
        assert (
            await client.post(
                f"/api/v1/categories/{temp_id}/move",
                headers=headers,
                json={"new_parent_id": root_id},
            )
        ).status_code == 200
        assert (
            await client.post(f"/api/v1/categories/{temp_id}/archive", headers=headers)
        ).status_code == 200
        assert (
            await client.post(f"/api/v1/categories/{uuid4()}/archive", headers=headers)
        ).status_code == 404
        assert (
            await client.post(
                f"/api/v1/categories/{root_id}/move",
                headers=headers,
                json={"new_parent_id": child_id},
            )
        ).status_code == 422

        # Untracked account creation
        assert (
            await client.post(
                "/api/v1/accounts/untracked",
                headers=headers,
                json={"slug": "external_savings", "name": "External Savings"},
            )
        ).status_code == 200

        # Reject mismatched split sum (422) & unknown tx (404)
        assert (
            await client.post(
                "/api/v1/classify",
                headers=headers,
                json={
                    "batch_reason": "bad split",
                    "items": [
                        {
                            "tx_id": str(tx_amzn),
                            "allocations": [
                                {
                                    "amount": "-50.00",
                                    "flow_type": "expense",
                                    "category_id": child_id,
                                }
                            ],
                        }
                    ],
                },
            )
        ).status_code == 422
        assert (
            await client.post(
                "/api/v1/classify",
                headers=headers,
                json={
                    "batch_reason": "missing",
                    "items": [
                        {
                            "tx_id": str(uuid4()),
                            "allocations": [{"amount": "-10.00", "flow_type": "expense"}],
                        }
                    ],
                },
            )
        ).status_code == 404

        # Dry-run + real commit
        dry_resp = await client.post(
            "/api/v1/classify",
            headers=headers,
            json={
                "batch_reason": "split amazon receipt",
                "dry_run": True,
                "items": [
                    {
                        "tx_id": str(tx_amzn),
                        "allocations": [
                            {"amount": "-50.00", "flow_type": "expense", "category_id": child_id},
                            {"amount": "-35.00", "flow_type": "expense", "tags": ["electronics"]},
                        ],
                    }
                ],
            },
        )
        assert dry_resp.status_code == 200 and dry_resp.json()["dry_run"] is True
        assert (await client.get("/api/v1/audit", headers=headers)).json() == []

        commit_resp = await client.post(
            "/api/v1/classify",
            headers=headers,
            json={
                "batch_reason": "split amazon receipt",
                "items": [
                    {
                        "tx_id": str(tx_amzn),
                        "allocations": [
                            {"amount": "-50.00", "flow_type": "expense", "category_id": child_id},
                            {"amount": "-35.00", "flow_type": "expense", "tags": ["electronics"]},
                        ],
                    }
                ],
            },
        )
        assert commit_resp.status_code == 200
        audit = (await client.get("/api/v1/audit", headers=headers)).json()
        assert audit[0]["actor"] == "agent_api"

        # Exercise all list_transactions filters (date/account/flow/category/tag/search)
        filtered = (
            await client.get(
                f"/api/v1/transactions?classified=classified"
                f"&since=2026-12-19T00:00:00Z&until=2026-12-25T00:00:00Z"
                f"&account_id={dkb_id}&flow_type=expense&category_id={root_id}"
                f"&include_descendants=true&tag=electronics&search=AMZN",
                headers=headers,
            )
        ).json()
        assert len(filtered) == 1
        assert isinstance(filtered[0]["allocations"][0]["amount"], str)

        direct_only = (
            await client.get(
                f"/api/v1/transactions?classified=all&category_id={root_id}&include_descendants=false",
                headers=headers,
            )
        ).json()
        assert direct_only == []

        # Transfer candidates + link_transfer (200 & 422 same-account)
        cands = await client.get(
            f"/api/v1/transactions/{tx_out}/transfer-candidates", headers=headers
        )
        assert cands.status_code == 200 and len(cands.json()) == 1
        assert (
            await client.get(f"/api/v1/transactions/{uuid4()}/transfer-candidates", headers=headers)
        ).status_code == 404

        assert (
            await client.post(
                "/api/v1/transfers/link",
                headers=headers,
                json={"tx_id_a": str(tx_amzn), "tx_id_b": str(tx_out)},
            )
        ).status_code == 422
        link_resp = await client.post(
            "/api/v1/transfers/link",
            headers=headers,
            json={"tx_id_a": str(tx_out), "tx_id_b": str(tx_in)},
        )
        assert link_resp.status_code == 200 and "transfer_group_id" in link_resp.json()

        # REL-11: POST /mcp (WITHOUT trailing slash) AND /mcp/ both return 200 (zero 307!)
        mcp_headers = {**headers, "Accept": "application/json, text/event-stream"}
        for mcp_path in ("/mcp", "/mcp/"):
            init_resp = await client.post(
                mcp_path,
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "test-claude", "version": "1.0"},
                    },
                },
            )
            assert init_resp.status_code == 200

        # Exercise MCP tool calls end-to-end
        assert not (await _mcp_call(client, mcp_headers, "list_accounts", {}))["isError"]
        assert not (
            await _mcp_call(client, mcp_headers, "list_transactions", {"classified": "all"})
        )["isError"]
        assert (await _mcp_call(client, mcp_headers, "list_transactions", {"classified": "false"}))[
            "isError"
        ] is True
        assert not (
            await _mcp_call(client, mcp_headers, "get_transaction", {"tx_id": str(tx_amzn)})
        )["isError"]
        assert not (await _mcp_call(client, mcp_headers, "get_evidence", {"tx_id": str(tx_amzn)}))[
            "isError"
        ]
        assert not (await _mcp_call(client, mcp_headers, "list_categories", {}))["isError"]
        assert not (
            await _mcp_call(
                client,
                mcp_headers,
                "upsert_category",
                {"slug": "mcp_cat", "name": "MCP Cat", "dry_run": True},
            )
        )["isError"]
        assert not (
            await _mcp_call(
                client,
                mcp_headers,
                "move_category",
                {"category_id": child_id, "new_parent_id": root_id, "dry_run": True},
            )
        )["isError"]
        assert not (
            await _mcp_call(
                client,
                mcp_headers,
                "archive_category",
                {"category_id": child_id, "dry_run": True},
            )
        )["isError"]
        assert not (
            await _mcp_call(
                client,
                mcp_headers,
                "upsert_untracked_account",
                {"slug": "tr_mcp", "name": "TR MCP", "dry_run": True},
            )
        )["isError"]
        assert not (
            await _mcp_call(
                client,
                mcp_headers,
                "find_transfer_candidates",
                {"tx_id": str(tx_out)},
            )
        )["isError"]
        assert not (
            await _mcp_call(
                client,
                mcp_headers,
                "classify_transactions",
                {
                    "batch_reason": "mcp dry run",
                    "dry_run": True,
                    "items": [
                        {
                            "tx_id": str(tx_amzn),
                            "allocations": [{"amount": "-85.00", "flow_type": "expense"}],
                        }
                    ],
                },
            )
        )["isError"]
        assert not (
            await _mcp_call(
                client,
                mcp_headers,
                "link_transfer",
                {"tx_id_a": str(tx_out), "tx_id_b": str(tx_in), "dry_run": True},
            )
        )["isError"]
        assert not (
            await _mcp_call(
                client,
                mcp_headers,
                "get_classification_history",
                {"tx_id": str(tx_amzn)},
            )
        )["isError"]


@pytest.mark.asyncio
async def test_ingress_ui_all_routes_oauth_flows_and_hardening(
    live_pg_settings: Settings, clean_pools: DualRolePools, tmp_path: Path
) -> None:
    """Tests all Ingress GET/POST routes, Enable Banking & Gmail flows, rollback, and hardening."""
    ingestor = IngestorRepository(clean_pools)
    agent = AgentRepository(clean_pools)
    vault = SecretVault(tmp_path / "vault")
    token_mgr = AgentTokenManager(vault)
    kv = EvidenceKVStore(tmp_path / "evidence_kv.sqlite")
    eb = EnableBankingConnector(vault)
    gmail = GmailReadOnlyConnector(vault)
    ev_svc = EvidenceService(gmail, kv)

    prod_settings = live_pg_settings.model_copy(update={"dev_mode": False, "data_dir": tmp_path})
    orch = SyncOrchestrator(
        settings=prod_settings,
        ingestor_repo=ingestor,
        connectors=[eb],
        gmail_connector=gmail,
        evidence_service=ev_svc,
        ha_client=HASupervisorClient(prod_settings),
    )
    prod_app = create_ingress_app(
        settings=prod_settings,
        ingestor_repo=ingestor,
        enable_banking=eb,
        gmail=gmail,
        kv_store=kv,
        orchestrator=orch,
        token_manager=token_mgr,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=prod_app), base_url="http://ingress.local"
    ) as client:
        assert (await client.get("/health")).status_code == 200
        assert (await client.get("/")).status_code == 403

    # Seed one classified tx so /inspector, /agent, and /admin/rollback/{batch_id} render real rows
    dkb_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="enable_banking",
            institution_name="DKB",
            external_id="DE89370400440532013000",
            alias="DKB Giro",
            account_type=AccountType.CHECKING,
            currency="EUR",
        )
    )
    txs = await ingestor.insert_transactions(
        dkb_id,
        [
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="DE89370400440532013000",
                booked_at=datetime(2026, 12, 20, tzinfo=UTC),
                amount=Decimal("-20.00"),
                currency="EUR",
                description="Coffee",
                dedup_key="ing:tx1",
                raw_external_id="tx1",
                raw_payload={"id": "tx1"},
            )
        ],
    )
    from app.domain.models import AllocationInput, ClassifyBatchRequest, ClassifyItemInput, FlowType

    batch = await agent.classify_transactions(
        ClassifyBatchRequest(
            batch_reason="seed batch",
            items=[
                ClassifyItemInput(
                    tx_id=UUID(str(txs[0]["id"])),
                    allocations=[
                        AllocationInput(amount=Decimal("-20.00"), flow_type=FlowType.EXPENSE)
                    ],
                )
            ],
        )
    )
    batch_id = batch["batch_id"]

    dev_settings = live_pg_settings.model_copy(update={"dev_mode": True, "data_dir": tmp_path})
    dev_app = create_ingress_app(
        settings=dev_settings,
        ingestor_repo=ingestor,
        enable_banking=eb,
        gmail=gmail,
        kv_store=kv,
        orchestrator=orch,
        token_manager=token_mgr,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=dev_app), base_url="http://ingress.local"
    ) as client:
        for path in ("/", "/reauth", "/inspector", "/agent"):
            r = await client.get(path, headers={"X-Ingress-Path": "/api/hassio_ingress/xyz"})
            assert r.status_code == 200
            assert r.headers["cache-control"] == "no-store, private"
            assert "frame-ancestors 'self'" in r.headers["content-security-policy"]

        # SEC-2: GET /reauth ignores auth_url query param
        reauth = await client.get("/reauth?auth_url=javascript:alert(1)")
        assert "javascript:alert(1)" not in reauth.text

        # SEC-3 & SEC-4: bad X-Ingress-Path & cross-site POST rejected
        spoof = await client.get("/", headers={"X-Ingress-Path": "//evil.example"})
        assert "//evil.example" not in spoof.text
        assert (
            await client.post("/admin/agent-token/rotate", headers={"Sec-Fetch-Site": "cross-site"})
        ).status_code == 403

        # Enable Banking & Gmail config + start + complete flows through Ingress UI
        assert (
            await client.post(
                "/reauth/enable-banking/config",
                data={
                    "application_id": "a",
                    "private_key_pem": "bad",
                    "redirect_url": "https://localhost/cb",
                },
            )
        ).status_code == 303
        assert (
            await client.post(
                "/reauth/enable-banking/config",
                data={
                    "application_id": "app-1",
                    "private_key_pem": _test_rsa_pem(),
                    "redirect_url": "https://localhost/cb",
                },
            )
        ).status_code == 303

        with respx.mock(assert_all_called=False) as mock_api:
            mock_api.post("https://api.enablebanking.com/auth").mock(
                return_value=httpx.Response(200, json={"url": "https://bank.test/sca"})
            )
            mock_api.post("https://api.enablebanking.com/sessions").mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "session_id": "s1",
                        "aspsp": {"name": "DKB", "country": "DE"},
                        "accounts": [],
                    },
                )
            )
            eb_start = await client.post(
                "/reauth/enable-banking/start",
                data={"aspsp_name": "DKB", "aspsp_country": "DE", "valid_days": "180"},
            )
            assert eb_start.status_code == 200 and "https://bank.test/sca" in eb_start.text
            eb_comp = await client.post(
                "/reauth/enable-banking/complete",
                data={"callback_input": "raw-code"},
            )
            assert eb_comp.status_code == 303 and "Connected+DKB" in eb_comp.headers["location"]

            # Gmail UI flow
            assert (
                await client.post(
                    "/reauth/gmail/config",
                    data={
                        "client_id": "cid",
                        "client_secret": "csec",
                        "redirect_url": "https://localhost/g",
                    },
                )
            ).status_code == 303
            g_start = await client.post("/reauth/gmail/start", data={"account_alias": "personal"})
            assert g_start.status_code == 200 and "accounts.google.com" in g_start.text

            mock_api.post(GOOGLE_TOKEN_URL).mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "access_token": "tok",
                        "refresh_token": "ref",
                        "expires_in": 3600,
                        "scope": GMAIL_READONLY_SCOPE,
                    },
                )
            )
            g_comp = await client.post(
                "/reauth/gmail/complete",
                data={"callback_input": "raw-g-code", "fallback_alias": "personal"},
            )
            assert g_comp.status_code == 303 and "Connected+Gmail" in g_comp.headers["location"]

        # Rollback route (first succeeds, second redirects with superseded error)
        rb1 = await client.post(f"/admin/rollback/{batch_id}")
        assert rb1.status_code == 303 and "Rolled+back+batch" in rb1.headers["location"]
        rb2 = await client.post(f"/admin/rollback/{batch_id}")
        assert rb2.status_code == 303 and "err=" in rb2.headers["location"]

        # Manual background sync & token rotation
        sync_resp = await client.post("/sync/now", data={"lookback_days": "7"})
        assert sync_resp.status_code == 303
        rot = await client.post("/admin/agent-token/rotate")
        assert rot.status_code == 200 and "haf_" in rot.text
