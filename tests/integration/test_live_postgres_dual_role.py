"""Live PostgreSQL integration & regression tests using embedded pgserver (zero Docker/sudo).

Covers SIMP-1, SEC-5, SEC-8, REL-2, REL-3, REL-4, REL-7, REL-10, REL-15, REL-17.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, date, datetime
from decimal import Decimal
from uuid import UUID, uuid4

import httpx
import pytest
import respx
from psycopg import errors as pg_errors

from app.config import Settings
from app.db.migrate import run_migrations
from app.db.pool import DualRolePools
from app.db.repositories import AgentRepository, IngestorRepository
from app.domain.models import (
    AccountType,
    AllocationInput,
    AuthState,
    AuthStatus,
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalTransaction,
    CategoryMoveRequest,
    CategoryUpsertRequest,
    ClassifyBatchRequest,
    ClassifyItemInput,
    FlowType,
    LinkTransferRequest,
    UntrackedAccountUpsertRequest,
)
from app.ha.supervisor import HASupervisorClient


@pytest.mark.asyncio
async def test_pure_sql_migrations_are_idempotent(live_pg_settings: Settings) -> None:
    """Regression test (SIMP-1): re-running pure-psycopg migrations is a safe no-op."""
    applied_again = run_migrations(live_pg_settings)
    assert applied_again == []


@pytest.mark.asyncio
async def test_dual_role_security_views_concurrency_and_rollback_regressions(
    clean_pools: DualRolePools,
) -> None:
    ingestor = IngestorRepository(clean_pools)
    agent = AgentRepository(clean_pools)

    dkb_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="fints",
            institution_name="DKB",
            institution_country="DE",
            external_id="DE89370400440532013000",
            alias="DKB Girokonto",
            account_type=AccountType.CHECKING,
            currency="EUR",
        )
    )
    comdirect_id = await ingestor.upsert_account(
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
    usd_id = await ingestor.upsert_account(
        CanonicalAccount(
            provider="schwab",
            institution_name="Schwab",
            institution_country="US",
            external_id="SCHWAB-USD-1",
            alias="Schwab USD",
            account_type=AccountType.CHECKING,
            currency="USD",
        )
    )

    await ingestor.insert_balance_snapshot(
        dkb_id,
        BalanceSnapshot(
            captured_at=datetime(2026, 12, 20, 10, 0, tzinfo=UTC),
            account_external_id="DE89370400440532013000",
            balance=Decimal("5000.00"),
            currency="EUR",
            source="fints",
        ),
    )
    await ingestor.insert_balance_snapshot(
        usd_id,
        BalanceSnapshot(
            captured_at=datetime(2026, 12, 21, 10, 0, tzinfo=UTC),
            account_external_id="SCHWAB-USD-1",
            balance=Decimal("1000.00"),
            currency="USD",
            source="schwab",
        ),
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
                dedup_key="eb:dkb:tx1",
                raw_external_id="tx1",
                raw_payload={"id": "tx1"},
            ),
            CanonicalTransaction(
                provider="fints",
                account_external_id="DE89370400440532013000",
                booked_at=datetime(2026, 12, 21, tzinfo=UTC),
                amount=Decimal("-1000.00"),
                currency="EUR",
                description="Transfer to comdirect",
                dedup_key="eb:dkb:tx2",
                raw_external_id="tx2",
                raw_payload={"id": "tx2"},
            ),
            CanonicalTransaction(
                provider="fints",
                account_external_id="DE89370400440532013000",
                booked_at=datetime(2026, 12, 21, tzinfo=UTC),
                amount=Decimal("-5.00"),
                currency="EUR",
                description="Wire fee",
                dedup_key="eb:dkb:fee",
                raw_external_id="fee",
                raw_payload={"id": "fee"},
            ),
            CanonicalTransaction(
                provider="fints",
                account_external_id="DE89370400440532013000",
                booked_at=datetime(2026, 12, 22, tzinfo=UTC),
                amount=Decimal("-100000.00"),
                currency="EUR",
                counterparty_name="Trade Republic",
                description="Brokerage deposit",
                dedup_key="eb:dkb:tx3",
                raw_external_id="tx3",
                raw_payload={"id": "tx3"},
            ),
        ],
    )
    com_txs = await ingestor.insert_transactions(
        comdirect_id,
        [
            CanonicalTransaction(
                provider="fints",
                account_external_id="DE12200411330123456789",
                booked_at=datetime(2026, 12, 21, tzinfo=UTC),
                amount=Decimal("1000.00"),
                currency="EUR",
                description="Transfer from DKB",
                dedup_key="eb:com:tx4",
                raw_external_id="tx4",
                raw_payload={"id": "tx4"},
            )
        ],
    )
    usd_txs = await ingestor.insert_transactions(
        usd_id,
        [
            CanonicalTransaction(
                provider="schwab",
                account_external_id="SCHWAB-USD-1",
                booked_at=datetime(2026, 12, 21, tzinfo=UTC),
                amount=Decimal("-110.00"),
                currency="USD",
                description="US Software Subscription",
                dedup_key="schwab:tx5",
                raw_external_id="tx5",
                raw_payload={"id": "tx5"},
            )
        ],
    )

    tx_amzn = UUID(str(dkb_txs[0]["id"]))
    tx_xfer_out = UUID(str(dkb_txs[1]["id"]))
    tx_fee = UUID(str(dkb_txs[2]["id"]))
    tx_tr_invest = UUID(str(dkb_txs[3]["id"]))
    tx_xfer_in = UUID(str(com_txs[0]["id"]))
    tx_usd = UUID(str(usd_txs[0]["id"]))

    # 1. Database-enforced security checks (SEC-8 / REL-19 / SEC-CORE-5)
    async with clean_pools.agent_conn() as conn:
        for forbidden_sql in (
            "UPDATE finance.transactions SET amount = 0",
            "DELETE FROM finance.transactions",
            "SELECT * FROM finance.raw_payloads",
            "SELECT * FROM finance.sync_runs",
            "DELETE FROM finance.balance_snapshots",
            "DELETE FROM finance.position_snapshots",
            "DELETE FROM finance.brokerage_events",
            "SELECT counterparty_iban FROM finance.transactions",
            "SELECT raw_payload_id FROM finance.transactions",
            "SELECT source_doc_key FROM finance.brokerage_events",
        ):
            with pytest.raises(pg_errors.InsufficientPrivilege):
                await conn.execute(forbidden_sql)
            await conn.rollback()

        with pytest.raises(pg_errors.RaiseException, match="untracked_own"):
            await conn.execute(
                "UPDATE finance.accounts SET alias = 'Hacked' WHERE id = %s", (dkb_id,)
            )
        await conn.rollback()

        # Agent CANNOT inject an untracked_own row under a real bank provider (SEC-8)
        with pytest.raises(pg_errors.RaiseException, match="untracked_own"):
            await conn.execute(
                """
                INSERT INTO finance.accounts (
                    provider, institution_name, external_id, alias,
                    account_type, currency, is_tracked
                ) VALUES ('fints', 'DKB', 'DE00', 'Fake', 'untracked_own', 'EUR', false)
                """
            )
        await conn.rollback()

    # 2. Category cycle detection on BOTH upsert_category and move_category (SEC-5 / REL-10)
    living = await agent.upsert_category(
        CategoryUpsertRequest(slug="living", name="Living", default_flow_type=FlowType.EXPENSE)
    )
    food = await agent.upsert_category(
        CategoryUpsertRequest(
            slug="food",
            name="Food",
            parent_id=UUID(living["id"]),
            default_flow_type=FlowType.EXPENSE,
        )
    )
    groceries = await agent.upsert_category(
        CategoryUpsertRequest(
            slug="groceries",
            name="Groceries",
            parent_id=UUID(food["id"]),
            default_flow_type=FlowType.EXPENSE,
        )
    )
    electronics = await agent.upsert_category(
        CategoryUpsertRequest(
            slug="electronics", name="Electronics", default_flow_type=FlowType.EXPENSE
        )
    )

    with pytest.raises(ValueError, match="own descendants"):
        await agent.upsert_category(
            CategoryUpsertRequest(slug="living", name="Living", parent_id=UUID(groceries["id"]))
        )
    with pytest.raises(ValueError, match="own parent"):
        await agent.upsert_category(
            CategoryUpsertRequest(slug="living", name="Living", parent_id=UUID(living["id"]))
        )
    with pytest.raises(ValueError, match="does not exist"):
        await agent.move_category(UUID(food["id"]), CategoryMoveRequest(new_parent_id=uuid4()))

    # 3. REL-4: Transfer linking with real negative fee debit + same-account rejection
    with pytest.raises(ValueError, match="different accounts"):
        await agent.link_transfer(LinkTransferRequest(tx_id_a=tx_amzn, tx_id_b=tx_xfer_out))

    xfer_res = await agent.link_transfer(
        LinkTransferRequest(
            tx_id_a=tx_xfer_out, tx_id_b=tx_xfer_in, fee_tx_id=tx_fee, note="DKB -> comdirect"
        )
    )
    assert xfer_res["updated_count"] == 3

    # 4. REL-2: Missing FX rate must return NULL (never 1.0!), and inverse ECB EUR->USD works
    tr_untracked = await agent.upsert_untracked_account(
        UntrackedAccountUpsertRequest(
            slug="trade_republic_pre_sync", name="Trade Republic (Pre-Sync)"
        )
    )
    await agent.classify_transactions(
        ClassifyBatchRequest(
            batch_reason="Classify USD + investment + Amazon",
            items=[
                ClassifyItemInput(
                    tx_id=tx_amzn,
                    allocations=[
                        AllocationInput(
                            amount=Decimal("-50.00"),
                            flow_type=FlowType.EXPENSE,
                            category_id=UUID(groceries["id"]),
                        ),
                        AllocationInput(
                            amount=Decimal("-35.00"),
                            flow_type=FlowType.EXPENSE,
                            category_id=UUID(electronics["id"]),
                        ),
                    ],
                ),
                ClassifyItemInput(
                    tx_id=tx_usd,
                    allocations=[
                        AllocationInput(
                            amount=Decimal("-110.00"),
                            flow_type=FlowType.EXPENSE,
                            category_id=UUID(electronics["id"]),
                        )
                    ],
                ),
                ClassifyItemInput(
                    tx_id=tx_tr_invest,
                    allocations=[
                        AllocationInput(
                            amount=Decimal("-100000.00"),
                            flow_type=FlowType.INVESTMENT_FLOW,
                            counterparty_account_id=UUID(tr_untracked["id"]),
                        )
                    ],
                ),
            ],
        )
    )

    async with clean_pools.agent_conn() as conn:
        usd_spend = await (
            await conn.execute(
                "SELECT amount_eur FROM finance.v_spending_clean WHERE transaction_id = %s",
                (tx_usd,),
            )
        ).fetchone()
        assert usd_spend is not None and usd_spend["amount_eur"] is None  # NULL, NOT -110.00!

        nw_before_fx = await (
            await conn.execute(
                "SELECT day, total_cash_eur, missing_fx_accounts FROM finance.v_net_worth_daily"
            )
        ).fetchall()
        assert Decimal(str(nw_before_fx[0]["total_cash_eur"])) == Decimal("5000.0000")
        assert nw_before_fx[1]["total_cash_eur"] is None
        assert nw_before_fx[1]["missing_fx_accounts"] == 1

    # Insert ECB-style EUR -> USD rate (1 EUR = 1.10 USD); views compute inverse 1/1.10 cleanly!
    async with clean_pools.ingestor_conn() as conn, conn.transaction():
        await conn.execute(
            """
            INSERT INTO finance.fx_rates (rate_date, base_currency, quote_currency, rate)
            VALUES ('2026-12-21', 'EUR', 'USD', 1.10000000)
            """
        )

    async with clean_pools.agent_conn() as conn:
        usd_spend_fx = await (
            await conn.execute(
                "SELECT amount_eur FROM finance.v_spending_clean WHERE transaction_id = %s",
                (tx_usd,),
            )
        ).fetchone()
        assert usd_spend_fx is not None
        assert Decimal(str(usd_spend_fx["amount_eur"])) == Decimal("-100.0000")

        nw_after_fx = await (
            await conn.execute(
                "SELECT day, total_cash_eur FROM finance.v_net_worth_daily ORDER BY day"
            )
        ).fetchall()
        # 5000 EUR + 1000 USD / 1.10 = 5909.0909 EUR
        assert Decimal(str(nw_after_fx[1]["total_cash_eur"])) == Decimal("5909.0909")

    # 5. REL-3: Concurrent classify_transactions on same tx_id must NOT double-insert allocations
    async def _reclassify(label: str) -> dict[str, object]:
        return await agent.classify_transactions(
            ClassifyBatchRequest(
                batch_reason=label,
                items=[
                    ClassifyItemInput(
                        tx_id=tx_amzn,
                        allocations=[
                            AllocationInput(
                                amount=Decimal("-85.00"),
                                flow_type=FlowType.EXPENSE,
                                category_id=UUID(electronics["id"]),
                                note=label,
                            )
                        ],
                    )
                ],
            )
        )

    res_a, res_b = await asyncio.gather(_reclassify("race-A"), _reclassify("race-B"))
    tx_now = await agent.get_transaction(tx_amzn)
    assert tx_now is not None
    assert len(tx_now["allocations"]) == 1
    assert Decimal(tx_now["allocations"][0]["amount"]) == Decimal("-85.0000")

    # 6. REL-15: Rolling back superseded batch is rejected unless forced; latest rolls back cleanly
    batches = await ingestor.get_audit_batches()
    superseded_ids = [UUID(str(b["batch_id"])) for b in batches if b["superseded"]]
    assert superseded_ids
    with pytest.raises(ValueError, match="superseded"):
        await ingestor.rollback_batch(superseded_ids[0])

    latest_id = UUID(str(batches[0]["batch_id"]))
    rb = await ingestor.rollback_batch(latest_id)
    assert rb["restored_transactions"] == 1
    assert res_a["batch_id"] != res_b["batch_id"]


@pytest.mark.asyncio
async def test_ha_supervisor_client_dismisses_reauth_and_gates_last_sync() -> None:
    """Regression test (REL-17): dismiss cleared re-auth alert; skip last_sync on failed sync."""
    settings = Settings(supervisor_token="test-sup-token")
    ha = HASupervisorClient(settings)

    with respx.mock(base_url="http://supervisor/core/api", assert_all_called=False) as mock_api:
        unclass = mock_api.post("/states/sensor.ha_finance_unclassified_count").mock(
            return_value=httpx.Response(200)
        )
        last_sync = mock_api.post("/states/sensor.ha_finance_last_sync").mock(
            return_value=httpx.Response(200)
        )
        auth_s = mock_api.post("/states/sensor.ha_finance_auth_status").mock(
            return_value=httpx.Response(200)
        )
        dismiss = mock_api.post("/services/persistent_notification/dismiss").mock(
            return_value=httpx.Response(200)
        )

        await ha.sync_health_to_ha(
            unclassified_count=5,
            auth_statuses=[AuthStatus(provider="fints", account_label="DKB", state=AuthState.OK)],
            sync_succeeded=False,
        )
        assert unclass.called and auth_s.called
        assert not last_sync.called  # did NOT advance last_sync when sync failed!
        assert dismiss.called  # dismissed stale re-auth notification!
