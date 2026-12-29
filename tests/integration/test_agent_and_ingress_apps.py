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

from app.api.agent_rest import create_agent_app
from app.api.ingress_ui import create_ingress_app
from app.config import Settings
from app.connectors.enable_banking import (
    EnableBankingConnector,
    build_enable_banking_plugin,
)
from app.connectors.fints import FinTSConnector, FinTSError, build_fints_plugin
from app.connectors.gmail import GmailReadOnlyConnector, build_gmail_plugin
from app.connectors.gmail.connector import (
    GMAIL_ACCOUNTS_NAMESPACE,
    GMAIL_READONLY_SCOPE,
    GOOGLE_TOKEN_URL,
)
from app.connectors.schwab import SchwabConnector, build_schwab_plugin
from app.connectors.trade_republic import TradeRepublicConnector, build_trade_republic_plugin
from app.db.pool import DualRolePools
from app.db.repositories import AgentRepository, IngestorRepository
from app.domain.models import (
    AccountType,
    AllocationInput,
    BrokerageEventType,
    BrokerageTaxType,
    CanonicalAccount,
    CanonicalBrokerageEvent,
    CanonicalTaxLine,
    CanonicalTransaction,
    ClassifyBatchRequest,
    ClassifyItemInput,
    FlowType,
    PositionSnapshot,
)
from app.evidence.kv_store import EvidenceKVStore
from app.evidence.matcher import EvidenceService
from app.ha.supervisor import HASupervisorClient
from app.scheduler.runner import SyncOrchestrator
from app.security.doc_vault import DocumentVault
from app.security.vault import AgentTokenManager, SecretVault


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


async def _seed_agent_fixture(
    clean_pools: DualRolePools, tmp_path: Path
) -> tuple[Any, dict[str, str], dict[str, UUID]]:
    ingestor = IngestorRepository(clean_pools)
    agent_repo = AgentRepository(clean_pools)

    dkb_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="fints",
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
            provider="fints",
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
                provider="fints",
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
                provider="fints",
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
                provider="fints",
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
    ids = {
        "dkb_id": dkb_id,
        "com_id": com_id,
        "tx_amzn": UUID(str(dkb_txs[0]["id"])),
        "tx_out": UUID(str(dkb_txs[1]["id"])),
        "tx_in": UUID(str(com_txs[0]["id"])),
    }

    await ingestor.link_evidence(
        transaction_id=ids["tx_amzn"],
        evidence_key="gmail:personal:msg-1",
        source_account="personal",
    )
    await ingestor.insert_position_snapshots(
        com_id,
        [
            PositionSnapshot(
                captured_at=datetime(2026, 12, 24, 10, 0, tzinfo=UTC),
                account_external_id="DE12200411330123456789",
                security_key="IE00BK5BQT80",
                isin="IE00BK5BQT80",
                ticker="VWCE",
                name="Vanguard FTSE All-World",
                quantity=Decimal("10.50000000"),
                unit_price=Decimal("120.00"),
                market_value=Decimal("1260.00"),
                currency="EUR",
                source="fints",
            )
        ],
    )
    await ingestor.insert_brokerage_events(
        com_id,
        [
            CanonicalBrokerageEvent(
                provider="fints",
                account_external_id="DE12200411330123456789",
                event_type=BrokerageEventType.DIVIDEND,
                isin="IE00BK5BQT80",
                ticker="VWCE",
                name="Vanguard FTSE All-World",
                gross_amount=Decimal("50.00"),
                net_amount=Decimal("36.81"),
                settlement_currency="EUR",
                trade_date=date(2026, 12, 15),
                tax_year=2026,
                dedup_key="div:vwce:2026-12-15",
                raw_external_id="div-1",
                tax_lines=[
                    CanonicalTaxLine(
                        tax_type=BrokerageTaxType.CAPITAL_GAINS_TAX,
                        jurisdiction="DE",
                        amount=Decimal("-12.50"),
                        currency="EUR",
                        taxable_base=Decimal("50.00"),
                    ),
                    CanonicalTaxLine(
                        tax_type=BrokerageTaxType.SOLIDARITY_SURCHARGE,
                        jurisdiction="DE",
                        amount=Decimal("-0.69"),
                        currency="EUR",
                    ),
                ],
                raw_payload={"id": "div-1"},
            )
        ],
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
    return agent_app, {"Authorization": f"Bearer {valid_token}"}, ids


@pytest.mark.asyncio
async def test_agent_api_rest_full_surface_and_security_isolation(
    clean_pools: DualRolePools, tmp_path: Path
) -> None:
    """Tests :8080 REST auth isolation, evidence search, categories, splits, and transfer links."""
    agent_app, headers, ids = await _seed_agent_fixture(clean_pools, tmp_path)
    tx_amzn, tx_out, tx_in, dkb_id = ids["tx_amzn"], ids["tx_out"], ids["tx_in"], ids["dkb_id"]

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

        # Admin & Document Vault routes do not exist on :8080
        assert (await client.post("/admin/agent-token/rotate", headers=headers)).status_code == 404
        assert (await client.get("/reauth", headers=headers)).status_code == 404
        assert (await client.get("/vault", headers=headers)).status_code == 404
        assert (
            await client.get(f"/vault/download/doc:manual:{'a' * 64}", headers=headers)
        ).status_code == 404

        # list_accounts never leaks IBAN or metadata
        accts = (await client.get("/api/v1/accounts", headers=headers)).json()
        assert len(accts) == 2
        for a in accts:
            assert "metadata" not in a and "external_id" not in a

        # Phase 2 brokerage read-only endpoints (positions & brokerage events with tax lines)
        pos_resp = await client.get("/api/v1/positions", headers=headers)
        assert pos_resp.status_code == 200 and pos_resp.json()[0]["isin"] == "IE00BK5BQT80"
        ev_br = await client.get("/api/v1/brokerage-events?tax_year=2026", headers=headers)
        assert ev_br.status_code == 200 and len(ev_br.json()[0]["tax_lines"]) == 2
        assert "source_doc_key" not in ev_br.json()[0]

        # get_transaction & evidence 200/404
        assert (
            await client.get(f"/api/v1/transactions/{tx_amzn}", headers=headers)
        ).status_code == 200
        assert (
            await client.get(f"/api/v1/transactions/{uuid4()}", headers=headers)
        ).status_code == 404
        assert (
            await client.get(f"/api/v1/transactions/{uuid4()}/evidence", headers=headers)
        ).status_code == 404

        ev_resp = await client.get(f"/api/v1/transactions/{tx_amzn}/evidence", headers=headers)
        assert ev_resp.status_code == 200 and "USB-C Hub" in ev_resp.json()[0]["text_body"]

        # On-demand Gmail search: 200, then sanitized 502, then 429 rate limit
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
            s2 = await client.post(
                f"/api/v1/transactions/{tx_amzn}/evidence/search",
                headers=headers,
                json={"keywords": ["Hub"]},
            )
            assert s2.status_code == 502
            s3 = await client.post(
                f"/api/v1/transactions/{tx_amzn}/evidence/search",
                headers=headers,
                json={"keywords": ["Hub"]},
            )
            assert s3.status_code == 429

        # Categories CRUD + cycle & 404/422 precedence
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
        missing_cat = uuid4()
        assert (
            await client.post(
                f"/api/v1/categories/{missing_cat}/move",
                headers=headers,
                json={"new_parent_id": str(missing_cat)},
            )
        ).status_code == 404
        assert (
            await client.post(
                f"/api/v1/categories/{root_id}/move",
                headers=headers,
                json={"new_parent_id": child_id},
            )
        ).status_code == 422

        assert (
            await client.post(
                "/api/v1/accounts/untracked",
                headers=headers,
                json={"slug": "external_savings", "name": "External Savings"},
            )
        ).status_code == 200

        # Reject bad split (422) & unknown tx (404)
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

        # Dry-run leaves DB untouched; commit persists allocations & actor='agent_api'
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

        # Transfer candidates + link_transfer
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


@pytest.mark.asyncio
async def test_agent_api_mcp_tools_bounds_and_dry_run_rollback(
    clean_pools: DualRolePools, tmp_path: Path
) -> None:
    """Regression test (SIMP-1, SIMP-10): native MCP typing, bounds, and real dry_run rollback."""
    agent_app, headers, ids = await _seed_agent_fixture(clean_pools, tmp_path)
    tx_amzn, tx_out, tx_in = ids["tx_amzn"], ids["tx_out"], ids["tx_in"]
    mcp_headers = {**headers, "Accept": "application/json, text/event-stream"}

    async with (
        agent_app.router.lifespan_context(agent_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=agent_app), base_url="http://agent.local"
        ) as client,
    ):
        # POST /mcp and /mcp/ both return 200 (zero 307 redirects)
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

        # Seed one real category so move/archive dry_run can target it
        root_id = (
            await client.post(
                "/api/v1/categories",
                headers=headers,
                json={"slug": "base_cat", "name": "Base Cat"},
            )
        ).json()["id"]
        child_id = (
            await client.post(
                "/api/v1/categories",
                headers=headers,
                json={"slug": "sub_cat", "name": "Sub Cat", "parent_id": root_id},
            )
        ).json()["id"]

        assert not (await _mcp_call(client, mcp_headers, "list_accounts", {}))["isError"]
        assert not (await _mcp_call(client, mcp_headers, "list_positions", {}))["isError"]
        assert not (
            await _mcp_call(client, mcp_headers, "list_brokerage_events", {"tax_year": 2026})
        )["isError"]
        assert not (
            await _mcp_call(client, mcp_headers, "list_transactions", {"classified": "all"})
        )["isError"]
        assert (await _mcp_call(client, mcp_headers, "list_transactions", {"classified": "false"}))[
            "isError"
        ] is True
        # SIMP-1: native MCP Field(ge=1, le=200) bound enforced on get_classification_history
        assert (await _mcp_call(client, mcp_headers, "get_classification_history", {"limit": 500}))[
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
                "find_transfer_candidates",
                {"tx_id": str(tx_out), "amount_tolerance": "0.05"},
            )
        )["isError"]

        # SIMP-10: verify EVERY mutating MCP tool with dry_run=True actually rolls back in Postgres!
        assert not (
            await _mcp_call(
                client,
                mcp_headers,
                "upsert_category",
                {"slug": "mcp_dry_cat", "name": "MCP Dry", "dry_run": True},
            )
        )["isError"]
        cats_after = (await client.get("/api/v1/categories", headers=headers)).json()
        assert all(c["slug"] != "mcp_dry_cat" for c in cats_after)

        assert not (
            await _mcp_call(
                client,
                mcp_headers,
                "move_category",
                {"category_id": child_id, "new_parent_id": None, "dry_run": True},
            )
        )["isError"]
        child_row = next(
            c
            for c in (await client.get("/api/v1/categories", headers=headers)).json()
            if c["id"] == child_id
        )
        assert child_row["parent_id"] == root_id

        assert not (
            await _mcp_call(
                client,
                mcp_headers,
                "archive_category",
                {"category_id": child_id, "dry_run": True},
            )
        )["isError"]
        active_ids = {
            c["id"] for c in (await client.get("/api/v1/categories", headers=headers)).json()
        }
        assert child_id in active_ids

        assert not (
            await _mcp_call(
                client,
                mcp_headers,
                "upsert_untracked_account",
                {"slug": "tr_mcp_dry", "name": "TR Dry", "dry_run": True},
            )
        )["isError"]
        accts_after = (await client.get("/api/v1/accounts", headers=headers)).json()
        assert all(a["alias"] != "TR Dry" for a in accts_after)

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
        assert (await client.get("/api/v1/audit", headers=headers)).json() == []

        assert not (
            await _mcp_call(
                client,
                mcp_headers,
                "link_transfer",
                {"tx_id_a": str(tx_out), "tx_id_b": str(tx_in), "dry_run": True},
            )
        )["isError"]
        assert (await client.get("/api/v1/audit", headers=headers)).json() == []
        assert not (
            await _mcp_call(
                client, mcp_headers, "get_classification_history", {"tx_id": str(tx_amzn)}
            )
        )["isError"]


@pytest.mark.asyncio
async def test_ingress_ui_all_routes_fints_oauth_and_hardening(
    live_pg_settings: Settings,
    clean_pools: DualRolePools,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tests all Ingress GET/POST routes including FinTS UI flows, OAuth, rollback, and CSRF."""
    ingestor = IngestorRepository(clean_pools)
    agent = AgentRepository(clean_pools)
    vault = SecretVault(tmp_path / "vault")
    token_mgr = AgentTokenManager(vault)
    kv = EvidenceKVStore(tmp_path / "evidence_kv.sqlite")
    enable_banking = EnableBankingConnector(vault)
    fints = FinTSConnector(vault)
    trade_republic = TradeRepublicConnector(vault)
    schwab = SchwabConnector(vault)
    gmail = GmailReadOnlyConnector(vault)
    ev_svc = EvidenceService(gmail, kv)

    prod_settings = live_pg_settings.model_copy(update={"dev_mode": False, "data_dir": tmp_path})
    orch = SyncOrchestrator(
        settings=prod_settings,
        ingestor_repo=ingestor,
        connectors=[enable_banking, fints, trade_republic, schwab],
        gmail_connector=gmail,
        evidence_service=ev_svc,
        ha_client=HASupervisorClient(prod_settings),
    )
    all_plugins = [
        build_enable_banking_plugin(enable_banking),
        build_fints_plugin(fints),
        build_trade_republic_plugin(trade_republic),
        build_schwab_plugin(schwab),
        build_gmail_plugin(gmail),
    ]
    prod_app = create_ingress_app(
        settings=prod_settings,
        ingestor_repo=ingestor,
        kv_store=kv,
        orchestrator=orch,
        token_manager=token_mgr,
        reauth_plugins=all_plugins,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=prod_app), base_url="http://ingress.local"
    ) as client:
        assert (await client.get("/health")).status_code == 200
        assert (await client.get("/")).status_code == 403

    dkb_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="fints",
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
                provider="fints",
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
        kv_store=kv,
        orchestrator=orch,
        token_manager=token_mgr,
        reauth_plugins=all_plugins,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=dev_app),
        base_url="http://ingress.local",
        headers={"Origin": "http://ingress.local"},
    ) as client:
        for path in ("/", "/reauth", "/inspector", "/transactions", "/agent", "/info"):
            r = await client.get(path, headers={"X-Ingress-Path": "/api/hassio_ingress/xyz"})
            assert r.status_code == 200
            assert r.headers["cache-control"] == "no-store, private"
            assert r.headers["referrer-policy"] == "same-origin"
            assert "frame-ancestors 'self'" in r.headers["content-security-policy"]
            assert "/api/hassio_ingress/xyz/static/app.css" in r.text

        # Static assets served locally with strict allowlist (no traversal)
        r_css = await client.get("/static/app.css")
        assert r_css.status_code == 200 and "text/css" in r_css.headers["content-type"]
        r_js = await client.get("/static/app.js")
        assert r_js.status_code == 200 and "javascript" in r_js.headers["content-type"]
        assert (await client.get("/static/../config.py")).status_code == 404

        # SIMP-5: unconfigured connectors render with neutral pill-muted (not bright red pill-err)
        dash_html = (await client.get("/")).text
        assert "pill-muted" in dash_html
        assert "Overview" in dash_html and "Sync Accounts" in dash_html

        # Inspector + Transactions linked Gmail evidence & brokerage sections
        await ingestor.link_evidence(
            transaction_id=UUID(str(txs[0]["id"])),
            evidence_key="gmail:personal:msg123",
            source_account="personal",
        )
        kv.put(
            "gmail:personal:msg123",
            {
                "source_type": "gmail_receipt",
                "account_alias": "personal",
                "gmail_message_id": "abc123def",
                "from": "service@paypal.de",
                "subject": "Coffee Receipt",
                "text_body": "Espresso 20,00 EUR",
            },
        )
        insp_html = (await client.get("/inspector")).text
        assert "Holdings" in insp_html
        assert "Brokerage &amp; Tax Events" in insp_html
        txs_html = (await client.get("/transactions?q=Coffee")).text
        assert "Coffee" in txs_html
        assert f"/inspector/tx/{txs[0]['id']}" in txs_html
        ev_page = await client.get(f"/inspector/tx/{txs[0]['id']}")
        assert ev_page.status_code == 200
        assert "Coffee Receipt" in ev_page.text and "Espresso 20,00 EUR" in ev_page.text
        assert "https://mail.google.com/mail/u/0/#all/abc123def" in ev_page.text
        assert (await client.get(f"/inspector/tx/{uuid4()}")).status_code == 404

        # GET /reauth ignores auth_url query param; bad X-Ingress-Path stripped
        reauth = await client.get("/reauth?auth_url=javascript:alert(1)")
        assert "javascript:alert(1)" not in reauth.text
        spoof = await client.get("/", headers={"X-Ingress-Path": "//evil.example"})
        assert "//evil.example" not in spoof.text

        # SEC-5 & SEC-CORE-2: headerless, cross-site, same-site & bad-Origin POSTs rejected
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=dev_app), base_url="http://ingress.local"
        ) as bare_client:
            no_hdr = await bare_client.post("/admin/agent-token/rotate")
            assert no_hdr.status_code == 403
            assert no_hdr.headers["cache-control"] == "no-store, private"
        for bad_hdrs in (
            {"Sec-Fetch-Site": "cross-site"},
            {"Sec-Fetch-Site": "same-site"},
            {"Origin": "http://127.0.0.1:3000"},
        ):
            assert (
                await client.post("/admin/agent-token/rotate", headers=bad_hdrs)
            ).status_code == 403

        # PROD-15 / SEC-3 / SIMP-10: FinTS Ingress UI routes (/reauth/fints/config, connect, tan)
        bad_fints = await client.post(
            "/reauth/fints/config",
            data={
                "preset": "custom",
                "conn_id": "dkb",
                "user_id": "u",
                "pin": "p",
                "product_id": "PID",
            },
        )
        assert bad_fints.status_code == 303 and "err=" in bad_fints.headers["location"]

        ok_fints = await client.post(
            "/reauth/fints/config",
            data={
                "preset": "dkb",
                "conn_id": "dkb",
                "user_id": "myuser",
                "pin": "SECRET_PIN_XYZ",
                "product_id": "TEST-PID",
            },
        )
        assert ok_fints.status_code == 303 and "Saved+FinTS" in ok_fints.headers["location"]

        # Simulate FinTS connect returning photoTAN QR challenge
        async def _fake_connect(cid: str) -> dict[str, Any]:
            vault.set_json(
                "fints_pending_tan",
                {
                    cid: {
                        "conn_id": cid,
                        "challenge": "Scan photoTAN QR",
                        "decoupled": False,
                        "matrix_mime": "image/png",
                        "matrix_b64": base64.b64encode(b"\x89PNG").decode("ascii"),
                        "created_at": datetime.now(UTC).isoformat(),
                    }
                },
            )
            return {"status": "tan_required", "conn_id": cid}

        monkeypatch.setattr(fints, "connect_and_discover", _fake_connect)
        conn_resp = await client.post("/reauth/fints/connect", data={"conn_id": "dkb"})
        assert conn_resp.status_code == 303 and "2FA" in conn_resp.headers["location"]
        reauth_tan = await client.get("/reauth")
        assert "Scan photoTAN QR" in reauth_tan.text
        assert "data:image/png;base64," in reauth_tan.text

        # Simulate unexpected raw exception containing PIN -> MUST NOT appear in Location header!
        async def _boom_tan(cid: str, code: str = "") -> dict[str, Any]:
            raise RuntimeError("boom SECRET_PIN_XYZ leaked")

        monkeypatch.setattr(fints, "submit_tan", _boom_tan)
        tan_err = await client.post(
            "/reauth/fints/tan", data={"conn_id": "dkb", "tan_code": "123456"}
        )
        assert tan_err.status_code == 303
        assert "SECRET_PIN_XYZ" not in tan_err.headers["location"]
        assert "RuntimeError" in tan_err.headers["location"]

        # Simulate controlled FinTSError & successful TAN submission
        async def _ok_tan(cid: str, code: str = "") -> dict[str, Any]:
            if code == "bad":
                raise FinTSError("Bank rejected TAN")
            return {"status": "connected", "institution_name": "DKB", "account_count": 2}

        monkeypatch.setattr(fints, "submit_tan", _ok_tan)
        tan_bad = await client.post("/reauth/fints/tan", data={"conn_id": "dkb", "tan_code": "bad"})
        assert tan_bad.status_code == 303 and "Bank+rejected+TAN" in tan_bad.headers["location"]
        tan_ok = await client.post(
            "/reauth/fints/tan", data={"conn_id": "dkb", "tan_code": "654321"}
        )
        assert tan_ok.status_code == 303 and "Connected+FinTS+DKB" in tan_ok.headers["location"]
        fints_rm = await client.post("/reauth/fints/disconnect", data={"conn_id": "dkb"})
        assert fints_rm.status_code == 303 and "Removed+FinTS" in fints_rm.headers["location"]

        # Gmail UI flow
        with respx.mock(assert_all_called=False) as mock_api:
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
            assert g_start.status_code == 303
            g_reauth = await client.get("/reauth")
            assert g_reauth.status_code == 200 and "accounts.google.com" in g_reauth.text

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
            g_rm = await client.post("/reauth/gmail/disconnect", data={"account_alias": "personal"})
            assert g_rm.status_code == 303 and "Disconnected+Gmail" in g_rm.headers["location"]

        # Rollback route (first succeeds, second redirects with superseded error)
        rb1 = await client.post(f"/admin/rollback/{batch_id}")
        assert rb1.status_code == 303 and "Rolled+back+batch" in rb1.headers["location"]
        rb2 = await client.post(f"/admin/rollback/{batch_id}")
        assert rb2.status_code == 303 and "err=" in rb2.headers["location"]

        # SEC-ISO-2: plugin router cannot mount paths outside /reauth/<provider>/ (e.g. /health)
        from fastapi import APIRouter

        from app.connectors.base import ReauthPlugin

        bad_router = APIRouter()
        bad_router.add_api_route("/health", lambda: {"hijack": True}, methods=["GET"])
        with pytest.raises(ValueError, match="must start with"):
            create_ingress_app(
                settings=dev_settings,
                ingestor_repo=ingestor,
                kv_store=kv,
                orchestrator=orch,
                token_manager=token_mgr,
                reauth_plugins=[
                    ReauthPlugin(
                        provider_name="evil",
                        card_template="gmail/reauth_card.html",
                        router=bad_router,
                        card_context=dict,
                    )
                ],
            )

        # Manual background sync & token rotation
        sync_resp = await client.post("/sync/now", data={"lookback_days": "7"})
        assert sync_resp.status_code == 303
        await orch.shutdown()
        rot = await client.post("/admin/agent-token/rotate")
        assert rot.status_code == 200 and "haf_" in rot.text


@pytest.mark.asyncio
async def test_link_evidence_keeps_only_closest_date_tx_per_account(
    clean_pools: DualRolePools,
) -> None:
    """Closest-TX ownership prevents weekly recurring receipts from leaking across weeks."""
    ingestor = IngestorRepository(clean_pools)
    paypal_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="enable_banking",
            institution_name="PayPal",
            external_id="pp-ev-closest",
            alias="PayPal",
            account_type=AccountType.PAYMENT,
            currency="EUR",
        )
    )
    dkb_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="fints",
            institution_name="DKB",
            external_id="dkb-ev-closest",
            alias="DKB",
            account_type=AccountType.CHECKING,
            currency="EUR",
        )
    )
    pp_txs = await ingestor.insert_transactions(
        paypal_id,
        [
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="pp-ev-closest",
                booked_at=datetime(2026, 12, 9, tzinfo=UTC),
                amount=Decimal("-39.50"),
                currency="EUR",
                counterparty_name="MealBox Co",
                dedup_key="mb-dec09",
                raw_external_id="mb-dec09",
                raw_payload={},
            ),
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="pp-ev-closest",
                booked_at=datetime(2026, 12, 16, tzinfo=UTC),
                amount=Decimal("-39.50"),
                currency="EUR",
                counterparty_name="MealBox Co",
                dedup_key="mb-dec16",
                raw_external_id="mb-dec16",
                raw_payload={},
            ),
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="pp-ev-closest",
                booked_at=datetime(2026, 12, 11, tzinfo=UTC),
                amount=Decimal("-5.00"),
                currency="EUR",
                counterparty_name="Friend",
                dedup_key="tie-a",
                raw_external_id="tie-a",
                raw_payload={},
            ),
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="pp-ev-closest",
                booked_at=datetime(2026, 12, 11, tzinfo=UTC),
                amount=Decimal("-5.00"),
                currency="EUR",
                counterparty_name="Friend",
                dedup_key="tie-b",
                raw_external_id="tie-b",
                raw_payload={},
            ),
        ],
    )
    dkb_txs = await ingestor.insert_transactions(
        dkb_id,
        [
            CanonicalTransaction(
                provider="fints",
                account_external_id="dkb-ev-closest",
                booked_at=datetime(2026, 12, 11, tzinfo=UTC),
                amount=Decimal("-39.50"),
                currency="EUR",
                counterparty_name="PayPal MealBox Co",
                dedup_key="dkb-mb-dec11",
                raw_external_id="dkb-mb-dec11",
                raw_payload={},
            )
        ],
    )
    tx_dec09, tx_dec16, tx_tie_a, tx_tie_b = (UUID(str(r["id"])) for r in pp_txs)
    tx_dkb = UUID(str(dkb_txs[0]["id"]))

    # 1. Reverse-chronological: Dec 16 linked first (7d away), then Dec 9 (0d) evicts Dec 16
    assert await ingestor.link_evidence(
        transaction_id=tx_dec16,
        evidence_key="gmail:m:mb_dec09",
        source_account="m",
        evidence_date=date(2026, 12, 9),
    )
    assert await ingestor.link_evidence(
        transaction_id=tx_dec09,
        evidence_key="gmail:m:mb_dec09",
        source_account="m",
        evidence_date=date(2026, 12, 9),
    )
    # 2. Chronological: Dec 16 trying again is rejected because Dec 9 is strictly closer
    assert not await ingestor.link_evidence(
        transaction_id=tx_dec16,
        evidence_key="gmail:m:mb_dec09",
        source_account="m",
        evidence_date=date(2026, 12, 9),
    )
    # 3. Different account (DKB debit 2d later) is NOT blocked by PayPal's 0d link
    assert await ingestor.link_evidence(
        transaction_id=tx_dkb,
        evidence_key="gmail:m:mb_dec09",
        source_account="m",
        evidence_date=date(2026, 12, 9),
    )
    # 4. Same-day tie keeps both links
    assert await ingestor.link_evidence(
        transaction_id=tx_tie_a,
        evidence_key="gmail:m:tie_dec11",
        source_account="m",
        evidence_date=date(2026, 12, 11),
    )
    assert await ingestor.link_evidence(
        transaction_id=tx_tie_b,
        evidence_key="gmail:m:tie_dec11",
        source_account="m",
        evidence_date=date(2026, 12, 11),
    )

    async with clean_pools.ingestor_conn() as conn:
        mb_owners = {
            UUID(str(r["transaction_id"]))
            for r in await (
                await conn.execute(
                    "SELECT transaction_id FROM finance.evidence_links WHERE evidence_key = %s",
                    ("gmail:m:mb_dec09",),
                )
            ).fetchall()
        }
        tie_owners = {
            UUID(str(r["transaction_id"]))
            for r in await (
                await conn.execute(
                    "SELECT transaction_id FROM finance.evidence_links WHERE evidence_key = %s",
                    ("gmail:m:tie_dec11",),
                )
            ).fetchall()
        }
    assert mb_owners == {tx_dec09, tx_dkb}
    assert tie_owners == {tx_tie_a, tx_tie_b}


def _make_minimal_pdf(lines: list[str]) -> bytes:
    def _esc(text: str) -> bytes:
        out = bytearray()
        for b in text.encode("cp1252"):
            if b in (ord("\\"), ord("("), ord(")")):
                out.append(ord("\\"))
            out.append(b)
        return bytes(out)

    parts = [b"BT\n/F1 10 Tf\n40 760 Td\n14 TL\n"]
    for i, line in enumerate(lines):
        parts.append((b"" if i == 0 else b"T* ") + b"(" + _esc(line) + b") Tj\n")
    parts.append(b"ET\n")
    stream = b"".join(parts)
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [5 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
        b"/Encoding /WinAnsiEncoding >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
        + stream
        + b"endstream\nendobj\n",
        b"5 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
        b"/Resources << /Font << /F1 3 0 R >> >> /Contents 4 0 R >>\nendobj\n",
    ]
    buf = bytearray(b"%PDF-1.4\n")
    offs = [0]
    for obj in objs:
        offs.append(len(buf))
        buf.extend(obj)
    xref = len(buf)
    buf.extend(f"xref\n0 {len(offs)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offs[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(offs)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode("ascii")
    )
    return bytes(buf)


@pytest.mark.asyncio
async def test_ingress_document_vault_upload_download_and_reanalyze(
    clean_pools: DualRolePools, tmp_path: Path
) -> None:
    """End-to-end Ingress Document Vault: upload, encrypted storage, safe download, re-analyze."""
    settings = Settings(
        data_dir=tmp_path / "data",
        dev_mode=True,
        supervisor_token="",
    )
    vault = SecretVault(settings.vault_dir)
    doc_vault = DocumentVault(settings.doc_vault_dir, vault)
    token_mgr = AgentTokenManager(vault.scoped(AgentTokenManager.NAMESPACE))
    kv = EvidenceKVStore(settings.evidence_kv_path)
    ingestor = IngestorRepository(clean_pools)
    gmail = GmailReadOnlyConnector(
        vault.scoped(*GmailReadOnlyConnector.VAULT_NAMESPACES), doc_vault=doc_vault
    )
    orch = SyncOrchestrator(
        settings=settings,
        ingestor_repo=ingestor,
        connectors=[],
        gmail_connector=gmail,
        evidence_service=EvidenceService(gmail, kv),
        ha_client=HASupervisorClient(settings),
    )
    ingress_app = create_ingress_app(
        settings=settings,
        ingestor_repo=ingestor,
        kv_store=kv,
        doc_vault=doc_vault,
        orchestrator=orch,
        token_manager=token_mgr,
        reauth_plugins=[],
    )

    tr_pdf = _make_minimal_pdf(
        [
            "TRADE REPUBLIC BANK GMBH",
            "DIVIDENDE",
            "Datum: 15.05.2026",
            "Apple Inc.",
            "ISIN: US0378331005",
            "Anzahl: 20 Stk.",
            "Bruttobetrag: 100,00 EUR",
            "Quellensteuer (US): -15,00 EUR",
            "Kapitalertragsteuer: -10,00 EUR",
            "Ausmachender Betrag: 75,00 EUR",
        ]
    )
    schwab_json = (
        b'{"BrokerageTransactions":[{"Date":"05/20/2026","Action":"Dividend",'
        b'"Symbol":"MSFT","Description":"MICROSOFT CORP","Quantity":"",'
        b'"Price":"","Fees & Comm":"","Amount":"$42.00"}]}'
    )
    manual_pdf = b"%PDF-1.4\nManual Bank Statement Archive\n%%EOF\n"
    hdrs = {"Origin": "http://127.0.0.1:8099", "Host": "127.0.0.1:8099"}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=ingress_app), base_url="http://127.0.0.1:8099"
    ) as client:
        # 1. Vault page renders cleanly
        r0 = await client.get("/vault")
        assert r0.status_code == 200 and "Encrypted Document Vault" in r0.text

        # 2. Upload TR PDF (auto-parsed), Schwab JSON (auto-parsed), and manual PDF (archive only)
        r_tr = await client.post(
            "/vault/upload",
            headers=hdrs,
            data={"provider": "trade_republic", "parse_now": "true"},
            files=[("files", ("tr_div_2026.pdf", tr_pdf, "application/pdf"))],
        )
        assert r_tr.status_code == 303 and "1+brokerage+event" in r_tr.headers["location"]

        r_sw = await client.post(
            "/vault/upload",
            headers=hdrs,
            data={"provider": "schwab", "parse_now": "true"},
            files=[("files", ("EAC_Transactions_2026.json", schwab_json, "application/json"))],
        )
        assert r_sw.status_code == 303 and "1+brokerage+event" in r_sw.headers["location"]

        r_man = await client.post(
            "/vault/upload",
            headers=hdrs,
            data={"provider": "manual"},
            files=[("files", ("comdirect_tax_2026.pdf", manual_pdf, "application/pdf"))],
        )
        assert r_man.status_code == 303
        assert doc_vault.count() == 3

        # 3. Safe download returns exact bytes with attachment + nosniff; invalid keys fail closed
        docs = doc_vault.list_docs("trade_republic")
        assert len(docs) == 1
        tr_key = str(docs[0]["doc_key"])
        r_dl = await client.get(f"/vault/download/{tr_key}")
        assert r_dl.status_code == 200
        assert r_dl.content == tr_pdf
        assert r_dl.headers["content-type"] == "application/pdf"
        assert 'attachment; filename="tr_div_2026.pdf"' in r_dl.headers["content-disposition"]
        assert r_dl.headers["x-content-type-options"] == "nosniff"
        assert (await client.get("/vault/download/doc:../etc:bad")).status_code == 400

        # 4. Re-analyze all archived documents — updates in place without duplicating events/taxes
        r_re = await client.post("/vault/reanalyze", headers=hdrs, data={"provider": "all"})
        assert r_re.status_code == 303
        assert "Re-analyzed+2+document" in r_re.headers["location"]

        brokerage = await ingestor.get_brokerage_inspector_data(limit=50)
        assert len(brokerage["brokerage_events"]) == 2
        tr_events = [e for e in brokerage["brokerage_events"] if e["isin"] == "US0378331005"]
        assert len(tr_events) == 1
        assert tr_events[0]["source_doc_key"] == tr_key
        assert len(tr_events[0]["tax_lines"]) == 2

        # 5. Inspector page shows Download link backed by vault doc_key
        r_insp = await client.get("/inspector")
        assert r_insp.status_code == 200
        assert f"/vault/download/{tr_key}" in r_insp.text


@pytest.mark.asyncio
async def test_first_class_trips_agent_rest_rollback_and_ingress_ui(
    live_pg_settings: Settings, clean_pools: DualRolePools, tmp_path: Path
) -> None:
    """End-to-end test for Trips across Agent REST API, audit rollback, and Ingress UI."""
    settings = live_pg_settings.model_copy(update={"dev_mode": True, "data_dir": tmp_path})
    ingestor = IngestorRepository(clean_pools)
    agent = AgentRepository(clean_pools)
    vault = SecretVault(settings.vault_dir)
    token_mgr = AgentTokenManager(vault.scoped(AgentTokenManager.NAMESPACE))
    token = token_mgr.rotate_token()
    kv = EvidenceKVStore(settings.evidence_kv_path)
    gmail = GmailReadOnlyConnector(vault.scoped(*GmailReadOnlyConnector.VAULT_NAMESPACES))
    ev_svc = EvidenceService(gmail, kv)
    orch = SyncOrchestrator(
        settings=settings,
        ingestor_repo=ingestor,
        connectors=[],
        gmail_connector=gmail,
        evidence_service=ev_svc,
        ha_client=HASupervisorClient(settings),
    )
    agent_app = create_agent_app(agent_repo=agent, evidence_service=ev_svc, token_manager=token_mgr)
    ingress_app = create_ingress_app(
        settings=settings,
        ingestor_repo=ingestor,
        kv_store=kv,
        orchestrator=orch,
        token_manager=token_mgr,
        reauth_plugins=[],
    )

    acct_id = await ingestor.upsert_account(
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
        acct_id,
        [
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="DE89370400440532013000",
                booked_at=datetime(2025, 11, 5, tzinfo=UTC),
                amount=Decimal("-1200.00"),
                currency="EUR",
                counterparty_name="Lufthansa",
                description="Flights for spring 2026 trip",
                dedup_key="trip:tx1",
                raw_external_id="trip_tx1",
                raw_payload={},
            ),
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="DE89370400440532013000",
                booked_at=datetime(2026, 4, 4, tzinfo=UTC),
                amount=Decimal("-180.00"),
                currency="EUR",
                counterparty_name="Ramen Bar",
                description="Dinner on trip",
                dedup_key="trip:tx2",
                raw_external_id="trip_tx2",
                raw_payload={},
            ),
        ],
    )
    tx1_id, tx2_id = str(txs[0]["id"]), str(txs[1]["id"])

    auth_hdr = {"Authorization": f"Bearer {token}"}
    async with (
        agent_app.router.lifespan_context(agent_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=agent_app), base_url="http://agent.local"
        ) as aclient,
    ):
        # 1. Dry-run trip creation rolls back cleanly
        r_dry = await aclient.post(
            "/api/v1/trips",
            headers=auth_hdr,
            json={
                "slug": "2026-japan",
                "name": "Japan 2026",
                "start_date": "2026-04-01",
                "end_date": "2026-04-14",
                "country": "Japan",
                "region": "Asia",
                "trip_type": "long-haul",
                "travelers_count": 2,
                "tags": ["family", "spring"],
                "dry_run": True,
            },
        )
        assert r_dry.status_code == 200 and r_dry.json()["dry_run"] is True
        assert (await aclient.get("/api/v1/trips", headers=auth_hdr)).json() == []

        # 2. Real trip creation + vacation subcategory creation
        r_trip = await aclient.post(
            "/api/v1/trips",
            headers=auth_hdr,
            json={
                "slug": "2026-japan",
                "name": "Japan 2026",
                "start_date": "2026-04-01",
                "end_date": "2026-04-14",
                "destination": "Tokyo & Kyoto",
                "country": "Japan",
                "region": "Asia",
                "trip_type": "long-haul",
                "travelers_count": 2,
                "tags": ["family", "spring"],
            },
        )
        assert r_trip.status_code == 200
        trip_id = r_trip.json()["id"]

        cat_fl = (
            await aclient.post(
                "/api/v1/categories",
                headers=auth_hdr,
                json={"slug": "vacation_flights", "name": "Flights & Rail"},
            )
        ).json()["id"]
        cat_fd = (
            await aclient.post(
                "/api/v1/categories",
                headers=auth_hdr,
                json={"slug": "vacation_food", "name": "Food & Dining"},
            )
        ).json()["id"]

        # 3. Classify both cross-year transactions with trip_id
        r_cls = await aclient.post(
            "/api/v1/classify",
            headers=auth_hdr,
            json={
                "batch_reason": "Assign Japan 2026 trip expenses",
                "items": [
                    {
                        "tx_id": tx1_id,
                        "allocations": [
                            {
                                "amount": "-1200.00",
                                "flow_type": "expense",
                                "category_id": cat_fl,
                                "trip_id": trip_id,
                            }
                        ],
                    },
                    {
                        "tx_id": tx2_id,
                        "allocations": [
                            {
                                "amount": "-180.00",
                                "flow_type": "expense",
                                "category_id": cat_fd,
                                "trip_id": trip_id,
                            }
                        ],
                    },
                ],
            },
        )
        assert r_cls.status_code == 200

        # Filter transactions by trip_id returns both
        r_txs = await aclient.get(
            f"/api/v1/transactions?classified=all&trip_id={trip_id}", headers=auth_hdr
        )
        assert r_txs.status_code == 200 and len(r_txs.json()) == 2
        assert r_txs.json()[0]["allocations"][0]["trip_id"] == trip_id

        # Analytics: trip_year -> €1,380 in 2026; payment_year -> €1,200 (2025) & €180 (2026)
        an_acc = (
            await aclient.get("/api/v1/trips/analytics?year_mode=trip_year", headers=auth_hdr)
        ).json()
        assert an_acc["total_spend_eur"] == "1380.00"
        assert an_acc["cross_year_trips"] == 1
        assert an_acc["years"][0]["year"] == 2026
        assert an_acc["years"][0]["total_eur"] == "1380.00"

        an_pay = (
            await aclient.get("/api/v1/trips/analytics?year_mode=payment_year", headers=auth_hdr)
        ).json()
        by_yr = {y["year"]: y["total_eur"] for y in an_pay["years"]}
        assert by_yr == {2025: "1200.00", 2026: "180.00"}

        # Reclassify tx2 without trip_id, then roll back via Ingestor -> trip_id must be restored!
        r_cls2 = await aclient.post(
            "/api/v1/classify",
            headers=auth_hdr,
            json={
                "batch_reason": "Clear trip temporarily",
                "items": [
                    {
                        "tx_id": tx2_id,
                        "allocations": [
                            {"amount": "-180.00", "flow_type": "expense", "category_id": cat_fd}
                        ],
                    }
                ],
            },
        )
        assert r_cls2.status_code == 200
        batch2 = UUID(r_cls2.json()["batch_id"])
        await ingestor.rollback_batch(batch2)
        tx2_after = (await aclient.get(f"/api/v1/transactions/{tx2_id}", headers=auth_hdr)).json()
        assert tx2_after["allocations"][0]["trip_id"] == trip_id

    # 4. Ingress UI /vacations & /transactions?trip_id=...
    hdrs = {"Origin": "http://127.0.0.1:8099"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=ingress_app), base_url="http://127.0.0.1:8099"
    ) as iclient:
        r_vac = await iclient.get("/vacations")
        assert r_vac.status_code == 200
        assert "Japan 2026" in r_vac.text
        assert "1,380.00" in r_vac.text
        assert "Paid across 2025" in r_vac.text

        r_seed = await iclient.post("/vacations/seed-categories", headers=hdrs)
        assert r_seed.status_code == 303

        r_tx = await iclient.get(f"/transactions?trip_id={trip_id}")
        assert r_tx.status_code == 200
        assert "Lufthansa" in r_tx.text and "Ramen Bar" in r_tx.text


@pytest.mark.asyncio
async def test_static_matching_pipeline_and_portable_config_export_import(
    live_pg_settings: Settings, clean_pools: DualRolePools, tmp_path: Path
) -> None:
    """End-to-end test for static rules, PayPal dedup, rollback, and portable config export."""
    settings = live_pg_settings.model_copy(update={"dev_mode": True, "data_dir": tmp_path})
    ingestor = IngestorRepository(clean_pools)
    agent = AgentRepository(clean_pools)
    vault = SecretVault(settings.vault_dir)
    token_mgr = AgentTokenManager(vault.scoped(AgentTokenManager.NAMESPACE))
    token = token_mgr.rotate_token()
    kv = EvidenceKVStore(settings.evidence_kv_path)
    gmail = GmailReadOnlyConnector(vault.scoped(*GmailReadOnlyConnector.VAULT_NAMESPACES))
    ev_svc = EvidenceService(gmail, kv)
    orch = SyncOrchestrator(
        settings=settings,
        ingestor_repo=ingestor,
        connectors=[],
        gmail_connector=gmail,
        evidence_service=ev_svc,
        ha_client=HASupervisorClient(settings),
    )
    agent_app = create_agent_app(agent_repo=agent, evidence_service=ev_svc, token_manager=token_mgr)
    ingress_app = create_ingress_app(
        settings=settings,
        ingestor_repo=ingestor,
        kv_store=kv,
        orchestrator=orch,
        token_manager=token_mgr,
        reauth_plugins=[],
    )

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
    pp_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="enable_banking",
            institution_name="PayPal",
            external_id="PP_ACCOUNT_1",
            alias="PayPal",
            account_type=AccountType.CHECKING,
            currency="EUR",
        )
    )
    await ingestor.insert_transactions(
        dkb_id,
        [
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="DE89370400440532013000",
                booked_at=datetime(2026, 4, 30, tzinfo=UTC),
                amount=Decimal("4500.00"),
                currency="EUR",
                counterparty_name="Employer AG",
                description="Lohn/Gehalt 04/2026",
                dedup_key="sm:sal1",
                raw_external_id="sm_sal1",
                raw_payload={},
            ),
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="DE89370400440532013000",
                booked_at=datetime(2026, 4, 12, tzinfo=UTC),
                amount=Decimal("-19.99"),
                currency="EUR",
                counterparty_name="PayPal Europe S.a.r.l.",
                description="PP.9999.PP STREAMING",
                dedup_key="sm:ppbank1",
                raw_external_id="sm_ppbank1",
                raw_payload={},
            ),
        ],
    )
    await ingestor.insert_transactions(
        pp_id,
        [
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="PP_ACCOUNT_1",
                booked_at=datetime(2026, 4, 10, tzinfo=UTC),
                amount=Decimal("-19.99"),
                currency="EUR",
                counterparty_name="Streaming Co",
                description="Monthly plan",
                dedup_key="sm:ppreal1",
                raw_external_id="sm_ppreal1",
                raw_payload={},
            ),
        ],
    )

    auth_hdr = {"Authorization": f"Bearer {token}"}
    async with (
        agent_app.router.lifespan_context(agent_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=agent_app), base_url="http://agent.local"
        ) as aclient,
    ):
        r_seed = await aclient.post("/api/v1/rules/seed-starter", headers=auth_hdr)
        assert r_seed.status_code == 200
        assert r_seed.json()["categories_created"] > 10
        assert r_seed.json()["rules_created"] >= 10

        # Dry run matches salary + PayPal pass-through (leaving real PayPal spend unclassified)
        r_dry = await aclient.post(
            "/api/v1/static-match/run", headers=auth_hdr, json={"dry_run": True}
        )
        assert r_dry.status_code == 200
        body = r_dry.json()
        assert body["dry_run"] is True
        assert body["stage_counts"]["paypal_passthrough"] == 1
        assert body["stage_counts"]["rules"] == 1
        assert await ingestor.get_unclassified_count() == 3

        # Apply commits atomically with batch_id
        r_apply = await aclient.post(
            "/api/v1/static-match/run", headers=auth_hdr, json={"dry_run": False}
        )
        assert r_apply.status_code == 200
        batch_id = UUID(r_apply.json()["batch_id"])
        assert await ingestor.get_unclassified_count() == 1  # only Streaming Co on PayPal remains

        # One-click rollback restores all 3 back to unclassified
        await ingestor.rollback_batch(batch_id)
        assert await ingestor.get_unclassified_count() == 3

        # Discovery endpoints & MCP playbook / prompts work over HTTP
        r_ov = await aclient.get("/api/v1/overview", headers=auth_hdr)
        assert r_ov.status_code == 200
        assert r_ov.json()["total_transactions"] == 3
        assert r_ov.json()["unclassified_count"] == 3

        r_cp = await aclient.get(
            "/api/v1/unclassified/counterparties?min_count=1", headers=auth_hdr
        )
        assert r_cp.status_code == 200
        cps = {c["counterparty"]: c for c in r_cp.json()}
        # Bank PayPal wrapper ('PP.9999.PP STREAMING') is unwrapped to its inner merchant
        assert cps["STREAMING"]["paypal_wrapped_count"] == 1
        assert cps["STREAMING"]["is_opaque_hint"] is False
        assert cps["Employer AG"]["is_opaque_hint"] is False

        r_vd = await aclient.get("/api/v1/trips/discover", headers=auth_hdr)
        assert r_vd.status_code == 200
        assert "candidate_trips" in r_vd.json()

        # MCP prompts & playbook resource accessible over Streamable HTTP
        mcp_hdrs = {
            **auth_hdr,
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        r_pr = await aclient.post(
            "/mcp",
            headers=mcp_hdrs,
            json={"jsonrpc": "2.0", "id": 1, "method": "prompts/list", "params": {}},
        )
        assert r_pr.status_code == 200
        prompt_names = {p["name"] for p in r_pr.json()["result"]["prompts"]}
        assert {
            "onboarding_full_classification",
            "incremental_sync_classification",
            "discover_and_tag_vacations",
        }.issubset(prompt_names)

        r_res = await aclient.post(
            "/mcp",
            headers=mcp_hdrs,
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": {"uri": "ha-finance://playbook"},
            },
        )
        assert r_res.status_code == 200
        assert "Deterministic first, LLM second" in r_res.json()["result"]["contents"][0]["text"]

    # Ingress UI /rules + portable config export/import round-trip
    hdrs = {"Origin": "http://127.0.0.1:8099"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=ingress_app), base_url="http://127.0.0.1:8099"
    ) as iclient:
        r_pg = await iclient.get("/rules?preview=1")
        assert r_pg.status_code == 200
        assert "Dry-Run Preview" in r_pg.text

        r_exp = await iclient.get("/rules/export.json")
        assert r_exp.status_code == 200
        exp_json = r_exp.json()
        assert len(exp_json["categories"]) > 10 and len(exp_json["rules"]) >= 10

        r_imp = await iclient.post(
            "/rules/import",
            headers=hdrs,
            files=[("config_file", ("cfg.json", r_exp.content, "application/json"))],
        )
        assert r_imp.status_code == 303 and "Imported+" in r_imp.headers["location"]


@pytest.mark.asyncio
async def test_overwrite_agent_protects_manual_pins_and_detects_new_receipts(
    live_pg_settings: Settings,
    clean_pools: DualRolePools,
    tmp_path: Path,
) -> None:
    """Verifies overwrite_agent upgrades LLM guesses, protects pins/UI edits, and rolls back."""
    from app.domain.models import TripUpsertRequest

    ingestor = IngestorRepository(clean_pools)
    agent = AgentRepository(clean_pools)
    dev_settings = live_pg_settings.model_copy(update={"dev_mode": True, "data_dir": tmp_path})
    vault = SecretVault(dev_settings.vault_dir)
    token_mgr = AgentTokenManager(vault.scoped(AgentTokenManager.NAMESPACE))
    token = token_mgr.rotate_token()
    kv = EvidenceKVStore(dev_settings.evidence_kv_path)
    gmail = GmailReadOnlyConnector(vault.scoped(*GmailReadOnlyConnector.VAULT_NAMESPACES))
    ev_svc = EvidenceService(gmail, kv)
    orch = SyncOrchestrator(
        settings=dev_settings,
        ingestor_repo=ingestor,
        connectors=[],
        gmail_connector=gmail,
        evidence_service=ev_svc,
        ha_client=HASupervisorClient(dev_settings),
    )
    agent_app = create_agent_app(agent_repo=agent, token_manager=token_mgr, evidence_service=ev_svc)
    ingress_app = create_ingress_app(
        settings=dev_settings,
        ingestor_repo=ingestor,
        kv_store=kv,
        orchestrator=orch,
        token_manager=token_mgr,
        reauth_plugins=[],
    )

    giro_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="enable_banking",
            institution_name="Main Bank",
            external_id="DE89370400440532013000",
            alias="Main Giro",
            account_type=AccountType.CHECKING,
            currency="EUR",
        )
    )
    await ingestor.seed_starter_categories_and_rules()
    cats = {c["slug"]: UUID(str(c["id"])) for c in await agent.list_categories()}
    trip = await ingestor.upsert_trip_ui(
        TripUpsertRequest(
            slug="summer_alps",
            name="Summer Alps",
            start_date=date(2026, 7, 1),
            end_date=date(2026, 7, 10),
        )
    )
    trip_id = UUID(str(trip["id"]))

    tx_rows = await ingestor.insert_transactions(
        giro_id,
        [
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="DE89370400440532013000",
                booked_at=datetime(2026, 7, 2, tzinfo=UTC),
                amount=Decimal("-29.90"),
                currency="EUR",
                counterparty_name="AMAZON PAYMENTS EUROPE",
                description="304-1111111-2222222 AMZN Mktp DE",
                dedup_key="ow:amz1",
                raw_external_id="ow_amz1",
                raw_payload={},
            ),
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="DE89370400440532013000",
                booked_at=datetime(2026, 7, 3, tzinfo=UTC),
                amount=Decimal("-35.00"),
                currency="EUR",
                counterparty_name="REWE Markt",
                description="Card payment",
                dedup_key="ow:pinned1",
                raw_external_id="ow_pinned1",
                raw_payload={},
            ),
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="DE89370400440532013000",
                booked_at=datetime(2026, 7, 4, tzinfo=UTC),
                amount=Decimal("-45.00"),
                currency="EUR",
                counterparty_name="REWE Markt",
                description="Card payment 2",
                dedup_key="ow:manual1",
                raw_external_id="ow_manual1",
                raw_payload={},
            ),
        ],
    )
    tx_amz, tx_pinned, tx_manual = (UUID(str(r["id"])) for r in tx_rows)

    # Link a receipt to tx_manual BEFORE the agent classifies it -> must NOT flag as "new receipt"
    await ingestor.link_evidence(
        transaction_id=tx_manual,
        evidence_key="gmail:primary:preexisting",
        source_account="primary",
    )

    # Step 1: LLM classifies all 3 as generic 'shopping' without receipts
    await agent.classify_transactions(
        ClassifyBatchRequest(
            batch_reason="initial LLM pass",
            items=[
                ClassifyItemInput(
                    tx_id=tx_amz,
                    allocations=[
                        AllocationInput(
                            amount=Decimal("-29.90"),
                            flow_type=FlowType.EXPENSE,
                            category_id=cats["shopping"],
                            trip_id=trip_id,
                        )
                    ],
                ),
                ClassifyItemInput(
                    tx_id=tx_pinned,
                    allocations=[
                        AllocationInput(
                            amount=Decimal("-35.00"),
                            flow_type=FlowType.EXPENSE,
                            category_id=cats["shopping"],
                            tags=["pinned"],
                        )
                    ],
                ),
                ClassifyItemInput(
                    tx_id=tx_manual,
                    allocations=[
                        AllocationInput(
                            amount=Decimal("-45.00"),
                            flow_type=FlowType.EXPENSE,
                            category_id=cats["shopping"],
                        )
                    ],
                ),
            ],
        )
    )

    # Verify auto-attachment of pre-existing evidence_links when agent omitted evidence_keys
    tx_man_before = await agent.get_transaction(tx_manual)
    assert tx_man_before["allocations"][0]["evidence_keys"] == ["gmail:primary:preexisting"]

    # Step 2: User manually edits tx_manual via Ingress UI (actor='ingress_ui')
    await agent.classify_transactions(
        ClassifyBatchRequest(
            batch_reason="Manual UI edit",
            items=[
                ClassifyItemInput(
                    tx_id=tx_manual,
                    allocations=[
                        AllocationInput(
                            amount=Decimal("-45.00"),
                            flow_type=FlowType.EXPENSE,
                            category_id=cats["shopping"],
                        )
                    ],
                )
            ],
        ),
        actor="ingress_ui",
    )

    # Step 3: Later, an Amazon GDPR CSV receipt arrives for tx_amz (single grocery item)
    ev_key = "amazon_csv:304-1111111-2222222"
    kv.put(
        ev_key,
        {
            "evidence_key": ev_key,
            "source_type": "amazon_order_csv",
            "account_alias": "gdpr",
            "subject": "Amazon Order CSV: „Bio Espresso Kaffeebohnen 1kg“",
            "text_body": (
                "Amazon Order ID : 304-1111111-2222222\n"
                "1. 1x Bio Espresso Kaffeebohnen 1kg — 29.90 EUR"
            ),
        },
    )
    await ingestor.link_evidence(transaction_id=tx_amz, evidence_key=ev_key, source_account="gdpr")

    auth_hdr = {"Authorization": f"Bearer {token}"}
    async with (
        agent_app.router.lifespan_context(agent_app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=agent_app), base_url="http://agent.local"
        ) as aclient,
    ):
        # Overview detects exactly 1 LLM tx that lacked evidence and now has a receipt
        ov = (await aclient.get("/api/v1/overview", headers=auth_hdr)).json()
        assert ov["classified_without_evidence_now_has_receipt"] == 1

        # Default overwrite_agent=False matches 0 (all 3 are already classified)
        r_default = (
            await aclient.post("/api/v1/static-match/run", headers=auth_hdr, json={"dry_run": True})
        ).json()
        assert r_default["matched_transactions"] == 0
        assert r_default["overwritten_agent_count"] == 0

        # overwrite_agent=True dry-run upgrades ONLY tx_amz (protects tx_pinned & tx_manual)
        r_ow_dry = (
            await aclient.post(
                "/api/v1/static-match/run",
                headers=auth_hdr,
                json={"dry_run": True, "overwrite_agent": True},
            )
        ).json()
        assert r_ow_dry["matched_transactions"] == 1
        assert r_ow_dry["overwritten_agent_count"] == 1
        assert r_ow_dry["stage_counts"]["amazon_evidence"] == 1
        assert r_ow_dry["samples_by_stage"]["amazon_evidence"][0]["reason"].startswith(
            "[Replaces LLM:"
        )

        # Apply overwrite_agent=True -> upgrades tx_amz, preserves trip_id, attaches evidence
        r_ow_apply = (
            await aclient.post(
                "/api/v1/static-match/run",
                headers=auth_hdr,
                json={"dry_run": False, "overwrite_agent": True},
            )
        ).json()
        batch_id = UUID(r_ow_apply["batch_id"])
        assert r_ow_apply["overwritten_agent_count"] == 1

        tx_amz_after = (
            await aclient.get(f"/api/v1/transactions/{tx_amz}", headers=auth_hdr)
        ).json()
        assert tx_amz_after["allocations"][0]["category_id"] == str(cats["groceries_household"])
        assert tx_amz_after["allocations"][0]["trip_id"] == str(trip_id)
        assert tx_amz_after["allocations"][0]["evidence_keys"] == [ev_key]

        # Pinned and manual UI rows stayed untouched in 'shopping'
        tx_pin_after = (
            await aclient.get(f"/api/v1/transactions/{tx_pinned}", headers=auth_hdr)
        ).json()
        tx_man_after = (
            await aclient.get(f"/api/v1/transactions/{tx_manual}", headers=auth_hdr)
        ).json()
        assert tx_pin_after["allocations"][0]["category_id"] == str(cats["shopping"])
        assert tx_man_after["allocations"][0]["category_id"] == str(cats["shopping"])

        # Re-review counter drops to 0 now that tx_amz is static-matched with evidence
        ov_after = (await aclient.get("/api/v1/overview", headers=auth_hdr)).json()
        assert ov_after["classified_without_evidence_now_has_receipt"] == 0

        # 1-click rollback restores tx_amz back to its prior LLM 'shopping' allocation!
        await ingestor.rollback_batch(batch_id)
        tx_amz_rb = (await aclient.get(f"/api/v1/transactions/{tx_amz}", headers=auth_hdr)).json()
        assert tx_amz_rb["allocations"][0]["category_id"] == str(cats["shopping"])
        assert tx_amz_rb["allocations"][0]["trip_id"] == str(trip_id)

    # Ingress UI /rules shows new-receipt alert & overwrite preview cleanly
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=ingress_app), base_url="http://127.0.0.1:8099"
    ) as iclient:
        r_ui = await iclient.get("/rules?preview=1&overwrite_agent=1")
        assert r_ui.status_code == 200
        assert "newly linked receipts" in r_ui.text
        assert "Replaces 1 LLM" in r_ui.text
        assert "[Replaces LLM:" in r_ui.text


@pytest.mark.asyncio
async def test_multi_source_account_linking_cross_dedup_and_card_merge(
    live_pg_settings: Settings,
    clean_pools: DualRolePools,
    tmp_path: Path,
) -> None:
    """Verifies IBAN auto-linking, agent role isolation, cross-source dedup, and card merge UI."""
    from psycopg import errors as pg_errors

    ingestor = IngestorRepository(clean_pools)
    agent = AgentRepository(clean_pools)
    dev_settings = live_pg_settings.model_copy(update={"dev_mode": True, "data_dir": tmp_path})
    vault = SecretVault(dev_settings.vault_dir)
    token_mgr = AgentTokenManager(vault.scoped(AgentTokenManager.NAMESPACE))
    kv = EvidenceKVStore(dev_settings.evidence_kv_path)
    gmail = GmailReadOnlyConnector(vault.scoped(*GmailReadOnlyConnector.VAULT_NAMESPACES))
    ev_svc = EvidenceService(gmail, kv)
    orch = SyncOrchestrator(
        settings=dev_settings,
        ingestor_repo=ingestor,
        connectors=[],
        gmail_connector=gmail,
        evidence_service=ev_svc,
        ha_client=HASupervisorClient(dev_settings),
    )
    ingress_app = create_ingress_app(
        settings=dev_settings,
        ingestor_repo=ingestor,
        kv_store=kv,
        orchestrator=orch,
        token_manager=token_mgr,
        reauth_plugins=[],
    )

    # 1. Auto-link Enable Banking + FinTS sharing the exact same IBAN
    eb_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="enable_banking",
            institution_name="DKB",
            external_id="eb:dkb-uid-1",
            alias="DKB Girokonto (3000)",
            account_type=AccountType.CHECKING,
            currency="EUR",
            iban="DE89 3704 0044 0532 0130 00",
        )
    )
    fints_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="fints",
            institution_name="Deutsche Kreditbank",
            external_id="DE89370400440532013000",
            alias="DKB Giro (3000)",
            account_type=AccountType.CHECKING,
            currency="EUR",
            iban="DE89370400440532013000",
            metadata={"iban": "DE89370400440532013000"},
        )
    )
    assert fints_id == eb_id

    # Security: ha_finance_agent_api MUST NOT see finance.account_sources OR raw iban in metadata!
    async with clean_pools.agent_conn() as aconn:
        with pytest.raises(pg_errors.InsufficientPrivilege):
            await aconn.execute("SELECT * FROM finance.account_sources")
    accts_for_agent = await agent.list_accounts()
    assert all("iban" not in (a.get("metadata") or {}) for a in accts_for_agent)

    # 2. Cross-source transaction dedup (Enable Banking + FinTS into same canonical account)
    eb_ins = await ingestor.insert_transactions(
        eb_id,
        [
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="eb:dkb-uid-1",
                booked_at=datetime(2026, 6, 10, tzinfo=UTC),
                value_date=date(2026, 6, 9),
                amount=Decimal("-42.50"),
                currency="EUR",
                counterparty_name="Supermarket",
                description="Card payment",
                dedup_key="eb:tx1",
                raw_external_id="eb_tx1",
                raw_payload={"id": "eb_tx1"},
            ),
            # Two genuine identical same-day coffees from the SAME provider -> both kept!
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="eb:dkb-uid-1",
                booked_at=datetime(2026, 6, 11, tzinfo=UTC),
                value_date=date(2026, 6, 11),
                amount=Decimal("-4.50"),
                currency="EUR",
                counterparty_name="Cafe",
                description="Morning",
                dedup_key="eb:coffee1",
                raw_external_id="eb_c1",
                raw_payload={"id": "eb_c1"},
            ),
            CanonicalTransaction(
                provider="enable_banking",
                account_external_id="eb:dkb-uid-1",
                booked_at=datetime(2026, 6, 11, tzinfo=UTC),
                value_date=date(2026, 6, 11),
                amount=Decimal("-4.50"),
                currency="EUR",
                counterparty_name="Cafe",
                description="Afternoon",
                dedup_key="eb:coffee2",
                raw_external_id="eb_c2",
                raw_payload={"id": "eb_c2"},
            ),
        ],
    )
    assert len(eb_ins) == 3

    # FinTS sync brings the overlapping -42.50 (1d shifted) + 1 genuinely older tx -> only +1 added!
    fints_ins = await ingestor.insert_transactions(
        fints_id,
        [
            CanonicalTransaction(
                provider="fints",
                account_external_id="DE89370400440532013000",
                booked_at=datetime(2026, 6, 9, tzinfo=UTC),
                value_date=date(2026, 6, 9),
                amount=Decimal("-42.50"),
                currency="EUR",
                counterparty_name="Supermarket",
                description="MT940",
                dedup_key="fints:tx1",
                raw_external_id="fints_tx1",
                raw_payload={"id": "fints_tx1"},
            ),
            CanonicalTransaction(
                provider="fints",
                account_external_id="DE89370400440532013000",
                booked_at=datetime(2026, 5, 1, tzinfo=UTC),
                value_date=date(2026, 5, 1),
                amount=Decimal("-99.00"),
                currency="EUR",
                counterparty_name="Older Merchant",
                description="Historical pull",
                dedup_key="fints:old1",
                raw_external_id="fints_old1",
                raw_payload={"id": "fints_old1"},
            ),
        ],
    )
    assert len(fints_ins) == 1
    assert Decimal(str(fints_ins[0]["amount"])) == Decimal("-99.00")

    # 3. Manual merge of replaced credit card numbers via Ingress UI (/reauth/accounts/merge)
    card1_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="comdirect",
            institution_name="comdirect",
            external_id="comdirect:visa:1111",
            alias="comdirect Visa 1111",
            account_type=AccountType.CREDIT_CARD,
            currency="EUR",
            card_last4="1111",
        )
    )
    card2_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="comdirect",
            institution_name="comdirect",
            external_id="comdirect:visa:2222",
            alias="comdirect Visa 2222",
            account_type=AccountType.CREDIT_CARD,
            currency="EUR",
            card_last4="2222",
        )
    )
    assert card1_id != card2_id

    c1_rows = await ingestor.insert_transactions(
        card1_id,
        [
            CanonicalTransaction(
                provider="comdirect",
                account_external_id="comdirect:visa:1111",
                booked_at=datetime(2026, 7, 1, tzinfo=UTC),
                amount=Decimal("-50.00"),
                currency="EUR",
                counterparty_name="Shop A",
                description="Old card",
                dedup_key="cd:c1_1",
                raw_external_id="cd_c1_1",
                raw_payload={},
            ),
        ],
    )
    c2_rows = await ingestor.insert_transactions(
        card2_id,
        [
            CanonicalTransaction(
                provider="comdirect",
                account_external_id="comdirect:visa:2222",
                booked_at=datetime(2026, 7, 1, tzinfo=UTC),
                amount=Decimal("-50.00"),
                currency="EUR",
                counterparty_name="Shop A",
                description="Overlapping duplicate",
                dedup_key="cd:c2_dup",
                raw_external_id="cd_c2_dup",
                raw_payload={},
            ),
            CanonicalTransaction(
                provider="comdirect",
                account_external_id="comdirect:visa:2222",
                booked_at=datetime(2026, 7, 10, tzinfo=UTC),
                amount=Decimal("-75.00"),
                currency="EUR",
                counterparty_name="Shop B",
                description="New replacement card",
                dedup_key="cd:c2_new",
                raw_external_id="cd_c2_new",
                raw_payload={},
            ),
        ],
    )
    await ingestor.link_evidence(
        transaction_id=UUID(str(c2_rows[0]["id"])),
        evidence_key="gmail:primary:dup_ev",
        source_account="primary",
    )

    hdrs = {"Origin": "http://127.0.0.1:8099"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=ingress_app), base_url="http://127.0.0.1:8099"
    ) as iclient:
        r_pg = await iclient.get("/reauth")
        assert r_pg.status_code == 200
        assert "Multi-Source Account Linking" in r_pg.text
        assert "Suggested Account Merges" in r_pg.text

        r_merge = await iclient.post(
            "/reauth/accounts/merge",
            headers=hdrs,
            data={"source_account_id": str(card2_id), "target_account_id": str(card1_id)},
        )
        assert r_merge.status_code == 303
        assert "%2B1+unique+tx" in r_merge.headers["location"]
        assert "1+overlapping+duplicate" in r_merge.headers["location"]

    # After merge: evidence link from duplicate was preserved on kept c1 row,
    # and future upserts of card 2222 route straight into card1_id!
    kept_tx = await agent.get_transaction(UUID(str(c1_rows[0]["id"])))
    assert [e["evidence_key"] for e in kept_tx["evidence_links"]] == ["gmail:primary:dup_ev"]

    routed_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="comdirect",
            institution_name="comdirect",
            external_id="comdirect:visa:2222",
            alias="comdirect Visa 2222",
            account_type=AccountType.CREDIT_CARD,
            currency="EUR",
            card_last4="2222",
        )
    )
    assert routed_id == card1_id
