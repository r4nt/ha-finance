"""Dual-role PostgreSQL repositories with advisory locking and transactional dry_run."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from typing import Any
from uuid import UUID, uuid4

from psycopg import AsyncConnection
from psycopg import errors as pg_errors
from psycopg.abc import Params, QueryNoTemplate
from psycopg.rows import DictRow
from psycopg.types.json import Jsonb

from app.db.pool import DualRolePools
from app.domain.models import (
    AccountType,
    AllocationInput,
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalBrokerageEvent,
    CanonicalTransaction,
    CategoryMoveRequest,
    CategoryUpsertRequest,
    ClassifyBatchRequest,
    ClassifyItemInput,
    FlowType,
    LinkTransferRequest,
    ListBrokerageEventsQuery,
    ListTransactionsQuery,
    PositionSnapshot,
    TransferCandidatesQuery,
    UntrackedAccountUpsertRequest,
    quantize_money,
    validate_allocation_sum,
    validate_transfer_pair,
)


def _serialize_value(val: Any) -> Any:
    if isinstance(val, (UUID, Decimal)):
        return str(val)
    if isinstance(val, (datetime, date)):
        return val.isoformat()
    if isinstance(val, list):
        return [_serialize_value(v) for v in val]
    if isinstance(val, dict):
        return {k: _serialize_value(v) for k, v in val.items()}
    return val


def _serialize_row(row: dict[str, Any]) -> dict[str, Any]:
    return {k: _serialize_value(v) for k, v in row.items()}


async def _fetchone(
    conn: AsyncConnection[DictRow], query: QueryNoTemplate, params: Params | None = None
) -> DictRow | None:
    return await (await conn.execute(query, params)).fetchone()


async def _fetchall(
    conn: AsyncConnection[DictRow], query: QueryNoTemplate, params: Params | None = None
) -> list[DictRow]:
    return await (await conn.execute(query, params)).fetchall()


async def _lock_transactions(conn: AsyncConnection[DictRow], tx_ids: list[UUID]) -> None:
    for tid in sorted(set(tx_ids), key=str):
        await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (str(tid),))


async def _insert_evidence_link(
    conn: AsyncConnection[DictRow],
    *,
    transaction_id: UUID,
    evidence_key: str,
    source_account: str,
    match_method: str,
) -> None:
    await conn.execute(
        """
        INSERT INTO finance.evidence_links (
            transaction_id, evidence_key, source_account, match_method
        )
        VALUES (%s, %s, %s, %s)
        ON CONFLICT (transaction_id, evidence_key) DO NOTHING
        """,
        (transaction_id, evidence_key, source_account, match_method),
    )


async def _replace_allocations_with_audit(
    conn: AsyncConnection[DictRow],
    *,
    tx_id: UUID,
    allocations: list[dict[str, Any]],
    batch_id: UUID,
    actor: str,
    batch_reason: str,
) -> dict[str, Any]:
    prev_rows = await _fetchall(
        conn,
        """
        SELECT id, amount, flow_type, category_id, transfer_group_id,
               counterparty_account_id, tags, note, evidence_keys, metadata
        FROM finance.transaction_allocations
        WHERE transaction_id = %s ORDER BY id ASC
        """,
        (tx_id,),
    )
    prev_serialized = [_serialize_row(dict(r)) for r in prev_rows]

    await conn.execute(
        "DELETE FROM finance.transaction_allocations WHERE transaction_id = %s", (tx_id,)
    )
    for a in allocations:
        await conn.execute(
            """
            INSERT INTO finance.transaction_allocations (
                transaction_id, amount, flow_type, category_id, transfer_group_id,
                counterparty_account_id, tags, note, evidence_keys, metadata, classified_by
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                tx_id,
                quantize_money(Decimal(str(a["amount"]))),
                str(a["flow_type"]),
                a.get("category_id"),
                a.get("transfer_group_id"),
                a.get("counterparty_account_id"),
                list(a.get("tags") or []),
                a.get("note"),
                list(a.get("evidence_keys") or []),
                Jsonb(a.get("metadata") or {}),
                actor,
            ),
        )

    await conn.execute(
        """
        INSERT INTO finance.classification_audit (
            batch_id, transaction_id, previous_allocations, new_allocations, actor, batch_reason
        ) VALUES (%s, %s, %s, %s, %s, %s)
        """,
        (batch_id, tx_id, Jsonb(prev_serialized), Jsonb(allocations), actor, batch_reason),
    )
    return {
        "tx_id": str(tx_id),
        "previous_count": len(prev_serialized),
        "new_count": len(allocations),
    }


class IngestorRepository:
    """Writes immutable financial facts using the ha_finance_ingestor Postgres role."""

    def __init__(self, pools: DualRolePools) -> None:
        self._pools = pools

    async def upsert_account(self, account: CanonicalAccount) -> UUID:
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            row = await _fetchone(
                conn,
                """
                INSERT INTO finance.accounts (
                    provider, institution_name, institution_country, external_id,
                    alias, account_type, currency, is_tracked, metadata
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, true, %s)
                ON CONFLICT (provider, institution_name, external_id) DO UPDATE SET
                    institution_country = COALESCE(
                        EXCLUDED.institution_country, finance.accounts.institution_country
                    ),
                    alias = EXCLUDED.alias, account_type = EXCLUDED.account_type,
                    currency = EXCLUDED.currency, is_tracked = true,
                    metadata = finance.accounts.metadata || EXCLUDED.metadata, updated_at = now()
                RETURNING id
                """,
                (
                    account.provider,
                    account.institution_name,
                    account.institution_country,
                    account.external_id,
                    account.alias,
                    account.account_type.value,
                    account.currency,
                    Jsonb(account.metadata),
                ),
            )
            assert row is not None
            return UUID(str(row["id"]))

    async def mark_account_synced(self, account_id: UUID) -> None:
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            await conn.execute(
                """
                UPDATE finance.accounts
                SET metadata = metadata || jsonb_build_object('last_synced_at', %s::text),
                    updated_at = now()
                WHERE id = %s
                """,
                (datetime.now(UTC).isoformat(), account_id),
            )

    async def get_account_last_synced_at(self, account_id: UUID) -> datetime | None:
        async with self._pools.ingestor_conn() as conn:
            row = await _fetchone(
                conn,
                "SELECT metadata->>'last_synced_at' AS ts FROM finance.accounts WHERE id = %s",
                (account_id,),
            )
            if not row or not row.get("ts"):
                return None
            dt = datetime.fromisoformat(str(row["ts"]))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)

    @staticmethod
    async def _upsert_raw_payload(
        conn: AsyncConnection[DictRow],
        *,
        provider: str,
        entity_type: str,
        external_id: str,
        payload: dict[str, Any],
    ) -> Any:
        raw_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode(
            "utf-8"
        )
        raw_row = await _fetchone(
            conn,
            """
            INSERT INTO finance.raw_payloads (
                provider, entity_type, external_id, payload_sha256, payload
            ) VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (provider, entity_type, external_id, payload_sha256)
            DO UPDATE SET provider = EXCLUDED.provider
            RETURNING id
            """,
            (
                provider,
                entity_type,
                external_id,
                hashlib.sha256(raw_bytes).hexdigest(),
                Jsonb(payload),
            ),
        )
        return raw_row["id"] if raw_row else None

    async def insert_transactions(
        self, account_id: UUID, transactions: list[CanonicalTransaction]
    ) -> list[dict[str, Any]]:
        """Idempotently ingest transactions and return rows that were newly inserted."""
        inserted: list[dict[str, Any]] = []
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            for tx in transactions:
                raw_id = await self._upsert_raw_payload(
                    conn,
                    provider=tx.provider,
                    entity_type="transaction",
                    external_id=tx.raw_external_id,
                    payload=tx.raw_payload,
                )
                row = await _fetchone(
                    conn,
                    """
                    INSERT INTO finance.transactions (
                        account_id, booked_at, value_date, amount, currency, status,
                        counterparty_name, counterparty_iban, description, merchant_raw,
                        dedup_key, raw_payload_id
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (account_id, dedup_key) DO NOTHING
                    RETURNING id, booked_at, amount, currency, counterparty_name,
                              merchant_raw, description
                    """,
                    (
                        account_id,
                        tx.booked_at,
                        tx.value_date,
                        tx.amount,
                        tx.currency,
                        tx.status.value,
                        tx.counterparty_name,
                        tx.counterparty_iban,
                        tx.description,
                        tx.merchant_raw,
                        tx.dedup_key,
                        raw_id,
                    ),
                )
                if row is not None:
                    inserted.append(dict(row))
        return inserted

    async def insert_balance_snapshot(self, account_id: UUID, snap: BalanceSnapshot) -> None:
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            await conn.execute(
                """
                INSERT INTO finance.balance_snapshots (
                    captured_at, account_id, balance, available_balance, currency, source
                ) VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (captured_at, account_id, source) DO NOTHING
                """,
                (
                    snap.captured_at,
                    account_id,
                    snap.balance,
                    snap.available_balance,
                    snap.currency,
                    snap.source,
                ),
            )

    async def insert_position_snapshots(
        self, account_id: UUID, snapshots: list[PositionSnapshot]
    ) -> int:
        if not snapshots:
            return 0
        inserted = 0
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            for snap in snapshots:
                cur = await conn.execute(
                    """
                    INSERT INTO finance.position_snapshots (
                        captured_at, account_id, security_key, isin, wkn, ticker, name,
                        quantity, unit_price, market_value, cost_basis, currency, source
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (captured_at, account_id, security_key, source) DO NOTHING
                    """,
                    (
                        snap.captured_at,
                        account_id,
                        snap.security_key,
                        snap.isin,
                        snap.wkn,
                        snap.ticker,
                        snap.name,
                        snap.quantity,
                        snap.unit_price,
                        snap.market_value,
                        snap.cost_basis,
                        snap.currency,
                        snap.source,
                    ),
                )
                inserted += cur.rowcount or 0
        return inserted

    async def insert_brokerage_events(
        self,
        account_id: UUID,
        events: list[CanonicalBrokerageEvent],
        *,
        replace_on_conflict: bool = False,
    ) -> int:
        if not events:
            return 0
        inserted = 0
        insert_base = """
            INSERT INTO finance.brokerage_events (
                account_id, event_type, isin, wkn, ticker, name,
                quantity, unit_price, gross_amount, net_amount, fees,
                trade_currency, settlement_currency, fx_rate,
                trade_date, settlement_date, tax_year, realized_gain_loss,
                dedup_key, raw_payload_id, source_doc_key
            ) VALUES (
                %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
            )
        """
        sql_upsert = (
            insert_base
            + """
            ON CONFLICT (account_id, dedup_key) DO UPDATE SET
                event_type = EXCLUDED.event_type,
                isin = COALESCE(EXCLUDED.isin, finance.brokerage_events.isin),
                wkn = COALESCE(EXCLUDED.wkn, finance.brokerage_events.wkn),
                ticker = COALESCE(EXCLUDED.ticker, finance.brokerage_events.ticker),
                name = COALESCE(EXCLUDED.name, finance.brokerage_events.name),
                quantity = COALESCE(EXCLUDED.quantity, finance.brokerage_events.quantity),
                unit_price = COALESCE(EXCLUDED.unit_price, finance.brokerage_events.unit_price),
                gross_amount = COALESCE(
                    EXCLUDED.gross_amount, finance.brokerage_events.gross_amount
                ),
                net_amount = COALESCE(EXCLUDED.net_amount, finance.brokerage_events.net_amount),
                fees = COALESCE(EXCLUDED.fees, finance.brokerage_events.fees),
                trade_currency = COALESCE(
                    EXCLUDED.trade_currency, finance.brokerage_events.trade_currency
                ),
                settlement_currency = EXCLUDED.settlement_currency,
                fx_rate = COALESCE(EXCLUDED.fx_rate, finance.brokerage_events.fx_rate),
                trade_date = EXCLUDED.trade_date,
                settlement_date = COALESCE(
                    EXCLUDED.settlement_date, finance.brokerage_events.settlement_date
                ),
                tax_year = EXCLUDED.tax_year,
                realized_gain_loss = COALESCE(
                    EXCLUDED.realized_gain_loss, finance.brokerage_events.realized_gain_loss
                ),
                raw_payload_id = COALESCE(
                    EXCLUDED.raw_payload_id, finance.brokerage_events.raw_payload_id
                ),
                source_doc_key = COALESCE(
                    EXCLUDED.source_doc_key, finance.brokerage_events.source_doc_key
                )
            RETURNING id
            """
        )
        sql_insert_only = (
            insert_base + " ON CONFLICT (account_id, dedup_key) DO NOTHING RETURNING id"
        )
        query = sql_upsert if replace_on_conflict else sql_insert_only
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            for ev in events:
                raw_id = await self._upsert_raw_payload(
                    conn,
                    provider=ev.provider,
                    entity_type="brokerage_event",
                    external_id=ev.raw_external_id,
                    payload=ev.raw_payload,
                )
                ev_row = await _fetchone(
                    conn,
                    query,
                    (
                        account_id,
                        ev.event_type.value,
                        ev.isin,
                        ev.wkn,
                        ev.ticker,
                        ev.name,
                        ev.quantity,
                        ev.unit_price,
                        ev.gross_amount,
                        ev.net_amount,
                        ev.fees,
                        ev.trade_currency,
                        ev.settlement_currency,
                        ev.fx_rate,
                        ev.trade_date,
                        ev.settlement_date,
                        ev.tax_year,
                        ev.realized_gain_loss,
                        ev.dedup_key,
                        raw_id,
                        ev.source_doc_key,
                    ),
                )
                if ev_row is None:
                    continue
                inserted += 1
                merged_sha = ev.raw_payload.get("merged_tax_notice_sha256")
                if isinstance(merged_sha, str) and len(merged_sha) >= 24:
                    superseded_key = f"{ev.provider}:pdf:{merged_sha[:24]}"
                    if superseded_key != ev.dedup_key:
                        await conn.execute(
                            """
                            DELETE FROM finance.brokerage_events
                            WHERE account_id = %s AND dedup_key = %s
                            """,
                            (account_id, superseded_key),
                        )
                if replace_on_conflict:
                    await conn.execute(
                        "DELETE FROM finance.brokerage_tax_lines WHERE brokerage_event_id = %s",
                        (ev_row["id"],),
                    )
                for tl in ev.tax_lines:
                    await conn.execute(
                        """
                        INSERT INTO finance.brokerage_tax_lines (
                            brokerage_event_id, tax_type, jurisdiction, amount, currency,
                            taxable_base, rate, teilfreistellung_rate
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            ev_row["id"],
                            tl.tax_type.value,
                            tl.jurisdiction,
                            tl.amount,
                            tl.currency,
                            tl.taxable_base,
                            tl.rate,
                            tl.teilfreistellung_rate,
                        ),
                    )
        return inserted

    async def link_evidence(
        self,
        *,
        transaction_id: UUID,
        evidence_key: str,
        source_account: str,
        match_method: str = "deterministic",
        evidence_date: date | None = None,
    ) -> bool:
        """Link evidence to a tx; deterministic matches keep only closest-date tx per account."""
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            if match_method == "deterministic" and evidence_date is not None:
                await conn.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                    (f"ev:{evidence_key}",),
                )
                tx_row = await _fetchone(
                    conn,
                    """
                    SELECT account_id,
                           ABS((booked_at AT TIME ZONE 'UTC')::date - %s::date) AS dist
                    FROM finance.transactions
                    WHERE id = %s
                    """,
                    (evidence_date, transaction_id),
                )
                if tx_row is None:
                    return False
                new_dist = int(tx_row["dist"])
                existing = await _fetchall(
                    conn,
                    """
                    SELECT el.id,
                           ABS((t.booked_at AT TIME ZONE 'UTC')::date - %s::date) AS dist
                    FROM finance.evidence_links el
                    JOIN finance.transactions t ON t.id = el.transaction_id
                    WHERE el.evidence_key = %s
                      AND el.match_method = 'deterministic'
                      AND t.account_id = %s
                    """,
                    (evidence_date, evidence_key, tx_row["account_id"]),
                )
                if existing:
                    min_dist = min(int(r["dist"]) for r in existing)
                    if new_dist > min_dist:
                        return False
                    if new_dist < min_dist:
                        farther_ids = [r["id"] for r in existing if int(r["dist"]) > new_dist]
                        await conn.execute(
                            "DELETE FROM finance.evidence_links WHERE id = ANY(%s)",
                            (farther_ids,),
                        )
            await _insert_evidence_link(
                conn,
                transaction_id=transaction_id,
                evidence_key=evidence_key,
                source_account=source_account,
                match_method=match_method,
            )
            return True

    async def start_sync_run(self, provider: str, account_id: UUID | None = None) -> UUID:
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            row = await _fetchone(
                conn,
                "INSERT INTO finance.sync_runs (provider, account_id, status) "
                "VALUES (%s, %s, 'running') RETURNING id",
                (provider, account_id),
            )
            assert row is not None
            return UUID(str(row["id"]))

    async def finish_sync_run(
        self,
        run_id: UUID,
        *,
        status: str,
        fetched_count: int = 0,
        inserted_count: int = 0,
        error_summary: str | None = None,
    ) -> None:
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            await conn.execute(
                """
                UPDATE finance.sync_runs
                SET finished_at = now(), status = %s, fetched_count = %s,
                    inserted_count = %s, error_summary = %s
                WHERE id = %s
                """,
                (status, fetched_count, inserted_count, error_summary, run_id),
            )

    async def get_last_successful_sync_at(self, provider: str) -> datetime | None:
        async with self._pools.ingestor_conn() as conn:
            row = await _fetchone(
                conn,
                "SELECT finished_at FROM finance.sync_runs "
                "WHERE provider = %s AND status = 'ok' AND finished_at IS NOT NULL "
                "ORDER BY finished_at DESC LIMIT 1",
                (provider,),
            )
            return row["finished_at"] if row else None

    async def get_unclassified_count(self) -> int:
        async with self._pools.ingestor_conn() as conn:
            row = await _fetchone(
                conn, "SELECT COUNT(*) AS cnt FROM finance.v_unclassified_transactions"
            )
            return int(row["cnt"]) if row else 0

    async def list_accounts_by_provider(
        self, provider: str | None = None
    ) -> dict[str, list[dict[str, Any]]]:
        async with self._pools.ingestor_conn() as conn:
            if provider is not None:
                rows = await _fetchall(
                    conn,
                    "SELECT id, provider, alias, external_id, account_type, currency "
                    "FROM finance.accounts WHERE provider = %s ORDER BY alias ASC",
                    (provider,),
                )
            else:
                rows = await _fetchall(
                    conn,
                    "SELECT id, provider, alias, external_id, account_type, currency "
                    "FROM finance.accounts ORDER BY provider ASC, alias ASC",
                )
        grouped: dict[str, list[dict[str, Any]]] = {}
        for r in rows:
            grouped.setdefault(str(r["provider"]), []).append(dict(r))
        return grouped

    async def list_accounts_with_tx_bounds(self) -> list[dict[str, Any]]:
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT a.id, a.provider, a.institution_name, a.external_id, a.alias,
                       a.account_type, a.currency, a.is_tracked,
                       COUNT(t.id) AS tx_count,
                       MIN(t.booked_at)::date AS min_date,
                       MAX(t.booked_at)::date AS max_date
                FROM finance.accounts a
                LEFT JOIN finance.transactions t ON t.account_id = a.id
                GROUP BY a.id
                ORDER BY a.is_tracked DESC, a.provider ASC, a.alias ASC
                """,
            )
        return [dict(r) for r in rows]

    async def list_account_transactions_for_overlap(self, account_id: UUID) -> list[dict[str, Any]]:
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT booked_at::date AS booked_date,
                       value_date,
                       amount,
                       currency,
                       counterparty_name,
                       description,
                       dedup_key
                FROM finance.transactions
                WHERE account_id = %s
                ORDER BY booked_at ASC, id ASC
                """,
                (account_id,),
            )
        return [dict(r) for r in rows]

    async def get_dashboard_summary(self) -> dict[str, Any]:
        async with self._pools.ingestor_conn() as conn:
            accounts = await _fetchall(
                conn,
                """
                SELECT a.id, a.alias, a.account_type, a.currency, a.is_tracked,
                       a.provider, a.institution_name,
                       bs.balance AS latest_balance,
                       COALESCE(bs.currency, a.currency) AS balance_currency,
                       bs.captured_at AS balance_at,
                       pos.portfolio_value,
                       pos.portfolio_cost_basis,
                       pos.portfolio_currency,
                       pos.position_count,
                       pos.has_market_value
                FROM finance.accounts a
                LEFT JOIN LATERAL (
                    SELECT s.balance, s.currency, s.captured_at FROM finance.balance_snapshots s
                    WHERE s.account_id = a.id ORDER BY s.captured_at DESC LIMIT 1
                ) bs ON true
                LEFT JOIN LATERAL (
                    SELECT
                        SUM(COALESCE(p.market_value, p.cost_basis)) AS portfolio_value,
                        SUM(p.cost_basis) AS portfolio_cost_basis,
                        MIN(p.currency) AS portfolio_currency,
                        COUNT(*) AS position_count,
                        BOOL_AND(p.market_value IS NOT NULL) AS has_market_value
                    FROM finance.v_latest_positions p
                    WHERE p.account_id = a.id
                ) pos ON true
                ORDER BY a.is_tracked DESC, a.alias ASC
                """,
            )
            sync_runs = await _fetchall(
                conn,
                "SELECT id, provider, started_at, finished_at, status, "
                "fetched_count, inserted_count, error_summary "
                "FROM finance.sync_runs ORDER BY started_at DESC LIMIT 20",
            )
            unclassified = await _fetchone(
                conn, "SELECT COUNT(*) AS cnt FROM finance.v_unclassified_transactions"
            )
            br_counts = await _fetchone(
                conn,
                """
                SELECT
                    (SELECT COUNT(*) FROM finance.v_latest_positions) AS positions_count,
                    (SELECT COUNT(*) FROM finance.brokerage_events) AS brokerage_events_count
                """,
            )

        acct_dicts = [dict(r) for r in accounts]
        totals: dict[str, dict[str, Any]] = {}
        for a in acct_dicts:
            if not a["is_tracked"]:
                continue
            if a.get("latest_balance") is not None:
                ccy = str(a.get("balance_currency") or a["currency"]).strip()
                bucket = totals.setdefault(
                    ccy,
                    {
                        "currency": ccy,
                        "cash_total": Decimal("0"),
                        "brokerage_total": Decimal("0"),
                        "brokerage_cost_basis": Decimal("0"),
                        "brokerage_has_market": True,
                        "brokerage_positions": 0,
                    },
                )
                bucket["cash_total"] += Decimal(str(a["latest_balance"]))
            if a.get("portfolio_value") is not None and int(a.get("position_count") or 0) > 0:
                ccy = str(a.get("portfolio_currency") or a["currency"]).strip()
                bucket = totals.setdefault(
                    ccy,
                    {
                        "currency": ccy,
                        "cash_total": Decimal("0"),
                        "brokerage_total": Decimal("0"),
                        "brokerage_cost_basis": Decimal("0"),
                        "brokerage_has_market": True,
                        "brokerage_positions": 0,
                    },
                )
                bucket["brokerage_total"] += Decimal(str(a["portfolio_value"]))
                if a.get("portfolio_cost_basis") is not None:
                    bucket["brokerage_cost_basis"] += Decimal(str(a["portfolio_cost_basis"]))
                bucket["brokerage_has_market"] = bucket["brokerage_has_market"] and bool(
                    a.get("has_market_value")
                )
                bucket["brokerage_positions"] += int(a.get("position_count") or 0)

        totals_list = []
        for ccy in sorted(totals):
            b = totals[ccy]
            b["combined_total"] = b["cash_total"] + b["brokerage_total"]
            totals_list.append(b)

        return {
            "accounts": acct_dicts,
            "totals_by_currency": totals_list,
            "sync_runs": [dict(r) for r in sync_runs],
            "unclassified_count": int(unclassified["cnt"]) if unclassified else 0,
            "positions_count": int(br_counts["positions_count"]) if br_counts else 0,
            "brokerage_events_count": int(br_counts["brokerage_events_count"]) if br_counts else 0,
        }

    async def get_brokerage_inspector_data(self, *, limit: int = 100) -> dict[str, Any]:
        async with self._pools.ingestor_conn() as conn:
            positions = await _fetchall(
                conn,
                """
                SELECT captured_at, account_alias, institution_name, security_key, isin, ticker,
                       name, quantity, unit_price, market_value, cost_basis, currency, source
                FROM finance.v_latest_positions
                ORDER BY account_alias ASC,
                         COALESCE(market_value, cost_basis) DESC NULLS LAST,
                         security_key ASC
                """,
            )
            events = await _fetchall(
                conn,
                """
                SELECT be.id, be.trade_date, be.settlement_date, be.tax_year, be.event_type,
                       be.isin, be.ticker, be.name, be.quantity, be.unit_price,
                       be.gross_amount, be.net_amount, be.fees,
                       be.trade_currency, be.settlement_currency, be.realized_gain_loss,
                       be.source_doc_key,
                       a.alias AS account_alias,
                       rp.payload->>'source' AS payload_source,
                       COALESCE(
                           (SELECT jsonb_agg(jsonb_build_object(
                               'tax_type', tl.tax_type,
                               'jurisdiction', tl.jurisdiction,
                               'amount', tl.amount,
                               'currency', tl.currency
                           ) ORDER BY tl.tax_type)
                           FROM finance.brokerage_tax_lines tl
                           WHERE tl.brokerage_event_id = be.id),
                           '[]'::jsonb
                       ) AS tax_lines
                FROM finance.brokerage_events be
                JOIN finance.accounts a ON a.id = be.account_id
                LEFT JOIN finance.raw_payloads rp ON rp.id = be.raw_payload_id
                ORDER BY be.trade_date DESC, be.ingested_at DESC
                LIMIT %s
                """,
                (limit,),
            )
            tax_summary = await _fetchall(
                conn,
                """
                SELECT tax_year, jurisdiction, tax_type, currency, account_alias,
                       total_tax_amount, total_taxable_base, line_count
                FROM finance.v_tax_summary_annual
                ORDER BY tax_year DESC, jurisdiction ASC, tax_type ASC
                """,
            )
        return {
            "positions": [dict(r) for r in positions],
            "brokerage_events": [dict(r) for r in events],
            "tax_summary": [dict(r) for r in tax_summary],
        }

    async def get_fifo_brokerage_events(self) -> list[dict[str, Any]]:
        """Fetch all stock/share-moving brokerage events chronologically for FIFO tax ledger."""
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT be.id, be.account_id, a.alias AS account_alias, a.provider,
                       a.institution_country,
                       be.trade_date, be.settlement_date, be.tax_year, be.event_type,
                       be.isin, be.ticker, be.name, be.quantity, be.unit_price,
                       be.gross_amount, be.net_amount, be.fees,
                       be.trade_currency, be.settlement_currency, be.source_doc_key,
                       rp.payload AS raw_payload
                FROM finance.brokerage_events be
                JOIN finance.accounts a ON a.id = be.account_id
                LEFT JOIN finance.raw_payloads rp ON rp.id = be.raw_payload_id
                WHERE be.event_type IN ('buy', 'sell', 'transfer_in', 'transfer_out', 'split')
                ORDER BY be.trade_date ASC, be.ingested_at ASC, be.id ASC
                """,
            )
        return [dict(r) for r in rows]

    async def get_income_tax_events_for_fifo(self) -> list[dict[str, Any]]:
        """Fetch dividends, distributions, interest, Vorabpauschale & tax lines for Anlage KAP."""
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT be.id, be.account_id, a.alias AS account_alias, a.provider,
                       a.institution_country,
                       be.trade_date, be.tax_year, be.event_type,
                       be.isin, be.ticker, be.name,
                       be.gross_amount, be.net_amount, be.fees,
                       be.trade_currency, be.settlement_currency, be.source_doc_key,
                       COALESCE(
                           (SELECT jsonb_agg(jsonb_build_object(
                               'tax_type', tl.tax_type,
                               'jurisdiction', tl.jurisdiction,
                               'amount', tl.amount,
                               'currency', tl.currency
                           ) ORDER BY tl.tax_type)
                           FROM finance.brokerage_tax_lines tl
                           WHERE tl.brokerage_event_id = be.id),
                           '[]'::jsonb
                       ) AS tax_lines
                FROM finance.brokerage_events be
                JOIN finance.accounts a ON a.id = be.account_id
                WHERE be.event_type IN (
                    'dividend', 'distribution', 'interest', 'vorabpauschale', 'tax_adjustment'
                )
                ORDER BY be.trade_date ASC, be.ingested_at ASC, be.id ASC
                """,
            )
        return [dict(r) for r in rows]

    async def get_latest_positions_for_fifo(self) -> list[dict[str, Any]]:
        """Fetch latest broker-reported position snapshots for FIFO share cross-checking."""
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT p.account_id, p.account_alias, a.provider, p.security_key,
                       p.isin, p.ticker, p.name, p.quantity, p.market_value,
                       p.cost_basis, p.currency, p.captured_at
                FROM finance.v_latest_positions p
                JOIN finance.accounts a ON a.id = p.account_id
                ORDER BY p.account_alias ASC, p.security_key ASC
                """,
            )
        return [dict(r) for r in rows]

    async def get_latest_positions_with_accounts(self) -> list[dict[str, Any]]:
        """Return latest open positions with account external_id for live price refresh."""
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT p.account_id, a.external_id AS account_external_id,
                       p.security_key, p.isin, p.wkn, p.ticker, p.name,
                       p.quantity, p.unit_price, p.market_value, p.cost_basis,
                       p.currency, p.source, p.captured_at
                FROM finance.v_latest_positions p
                JOIN finance.accounts a ON a.id = p.account_id
                ORDER BY p.account_id, p.security_key
                """,
            )
        return [dict(r) for r in rows]

    async def get_recent_transactions(self, *, limit: int = 50) -> list[dict[str, Any]]:
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT t.id, t.booked_at, t.amount, t.currency, t.status,
                       t.counterparty_name, t.description, a.alias AS account_alias,
                       (SELECT COUNT(*) FROM finance.transaction_allocations al
                        WHERE al.transaction_id = t.id) AS allocation_count,
                       (SELECT COUNT(*) FROM finance.evidence_links el
                        WHERE el.transaction_id = t.id) AS evidence_count
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                ORDER BY t.booked_at DESC, t.ingested_at DESC
                LIMIT %s
                """,
                (limit,),
            )
        return [dict(r) for r in rows]

    async def get_transaction_evidence_keys(self, tx_id: UUID) -> dict[str, Any] | None:
        async with self._pools.ingestor_conn() as conn:
            tx = await _fetchone(
                conn,
                """
                SELECT t.id, t.booked_at, t.amount, t.currency,
                       t.counterparty_name, t.description, a.alias AS account_alias
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE t.id = %s
                """,
                (tx_id,),
            )
            if not tx:
                return None
            links = await _fetchall(
                conn,
                "SELECT evidence_key FROM finance.evidence_links "
                "WHERE transaction_id = %s ORDER BY matched_at DESC",
                (tx_id,),
            )
        result = dict(tx)
        result["evidence_keys"] = [str(r["evidence_key"]) for r in links]
        return result

    async def get_audit_batches(self, *, limit: int = 20) -> list[dict[str, Any]]:
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT ca.batch_id, ca.actor, ca.batch_reason,
                       COUNT(*) AS tx_count, MAX(ca.changed_at) AS changed_at,
                       EXISTS (
                           SELECT 1 FROM finance.classification_audit newer
                           WHERE newer.transaction_id = ANY(array_agg(ca.transaction_id))
                             AND newer.changed_at > MAX(ca.changed_at)
                       ) AS superseded
                FROM finance.classification_audit ca
                GROUP BY ca.batch_id, ca.actor, ca.batch_reason
                ORDER BY changed_at DESC LIMIT %s
                """,
                (limit,),
            )
        return [dict(r) for r in rows]

    async def rollback_batch(
        self, batch_id: UUID, *, actor: str = "admin_rollback", force: bool = False
    ) -> dict[str, Any]:
        """Atomically restore prior allocations for batch_id with stale-batch protection."""
        rollback_batch_id = uuid4()
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            audit_rows = await _fetchall(
                conn,
                """
                SELECT DISTINCT ON (transaction_id) transaction_id, previous_allocations, changed_at
                FROM finance.classification_audit
                WHERE batch_id = %s ORDER BY transaction_id, changed_at DESC
                """,
                (batch_id,),
            )
            if not audit_rows:
                raise LookupError(f"Audit batch {batch_id} not found")

            tx_ids = [UUID(str(ar["transaction_id"])) for ar in audit_rows]
            await _lock_transactions(conn, tx_ids)

            if not force:
                newer = await _fetchone(
                    conn,
                    """
                    SELECT ca.batch_id
                    FROM finance.classification_audit ca
                    JOIN unnest(%s::uuid[], %s::timestamptz[]) AS b(tx_id, changed_at)
                      ON ca.transaction_id = b.tx_id AND ca.changed_at > b.changed_at
                    LIMIT 1
                    """,
                    (tx_ids, [ar["changed_at"] for ar in audit_rows]),
                )
                if newer is not None:
                    raise ValueError(
                        f"Batch {batch_id} was superseded by newer batch {newer['batch_id']}; "
                        "roll back the latest batch first or pass force=true"
                    )

            for ar in audit_rows:
                await _replace_allocations_with_audit(
                    conn,
                    tx_id=UUID(str(ar["transaction_id"])),
                    allocations=list(ar["previous_allocations"] or []),
                    batch_id=rollback_batch_id,
                    actor=actor,
                    batch_reason=f"Rollback of batch {batch_id}",
                )

        return {
            "rolled_back_batch_id": str(batch_id),
            "rollback_batch_id": str(rollback_batch_id),
            "restored_transactions": len(audit_rows),
        }


class AgentRepository:
    """Scoped data access for the Agent REST/MCP API (ha_finance_agent_api role)."""

    def __init__(self, pools: DualRolePools) -> None:
        self._pools = pools

    async def list_accounts(self, *, include_untracked: bool = True) -> list[dict[str, Any]]:
        where = "" if include_untracked else "WHERE a.is_tracked = true"
        async with self._pools.agent_conn() as conn:
            # Never select a.metadata or a.external_id (contains IBANs / vault metadata)
            rows = await _fetchall(
                conn,
                f"""
                SELECT a.id, a.alias, a.account_type, a.currency, a.is_tracked,
                       a.is_active, a.provider, a.institution_name
                FROM finance.accounts a {where}
                ORDER BY a.is_tracked DESC, a.alias ASC
                LIMIT 500
                """,  # noqa: S608
            )
        return [_serialize_row(dict(r)) for r in rows]

    async def list_transactions(self, query: ListTransactionsQuery) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []

        if query.classified == "unclassified":
            clauses.append(
                "NOT EXISTS (SELECT 1 FROM finance.transaction_allocations al "
                "WHERE al.transaction_id = t.id)"
            )
        elif query.classified == "classified":
            clauses.append(
                "EXISTS (SELECT 1 FROM finance.transaction_allocations al "
                "WHERE al.transaction_id = t.id)"
            )
        if query.since is not None:
            clauses.append("t.booked_at >= %s")
            params.append(query.since)
        if query.until is not None:
            clauses.append("t.booked_at <= %s")
            params.append(query.until)
        if query.account_id is not None:
            clauses.append("t.account_id = %s")
            params.append(query.account_id)
        if query.flow_type is not None:
            clauses.append(
                "EXISTS (SELECT 1 FROM finance.transaction_allocations al "
                "WHERE al.transaction_id = t.id AND al.flow_type = %s)"
            )
            params.append(query.flow_type.value)
        if query.category_id is not None:
            if query.include_descendants:
                clauses.append(
                    "EXISTS (SELECT 1 FROM finance.transaction_allocations al "
                    "JOIN finance.v_category_paths cp ON cp.id = al.category_id "
                    "WHERE al.transaction_id = t.id AND %s = ANY(cp.id_path))"
                )
            else:
                clauses.append(
                    "EXISTS (SELECT 1 FROM finance.transaction_allocations al "
                    "WHERE al.transaction_id = t.id AND al.category_id = %s)"
                )
            params.append(query.category_id)
        if query.tag:
            clauses.append(
                "EXISTS (SELECT 1 FROM finance.transaction_allocations al "
                "WHERE al.transaction_id = t.id AND %s = ANY(al.tags))"
            )
            params.append(query.tag.strip().lower())
        if query.search:
            like = f"%{query.search.strip()}%"
            clauses.append(
                "(t.description ILIKE %s OR COALESCE(t.counterparty_name, '') ILIKE %s "
                "OR COALESCE(t.merchant_raw, '') ILIKE %s)"
            )
            params.extend([like, like, like])

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.extend([query.limit, query.offset])

        async with self._pools.agent_conn() as conn:
            rows = await _fetchall(
                conn,
                f"""
                SELECT t.id, t.account_id, a.alias AS account_alias,
                       t.booked_at, t.value_date, t.amount, t.currency, t.status,
                       t.counterparty_name, t.description, t.merchant_raw,
                       COALESCE((
                           SELECT json_agg(json_build_object(
                               'id', al.id::text, 'amount', al.amount::text,
                               'flow_type', al.flow_type, 'category_id', al.category_id::text,
                               'transfer_group_id', al.transfer_group_id::text,
                               'counterparty_account_id', al.counterparty_account_id::text,
                               'tags', al.tags, 'note', al.note, 'evidence_keys', al.evidence_keys
                           ) ORDER BY al.id ASC)
                           FROM finance.transaction_allocations al WHERE al.transaction_id = t.id
                       ), '[]'::json) AS allocations,
                       COALESCE((
                           SELECT array_agg(el.evidence_key)
                           FROM finance.evidence_links el WHERE el.transaction_id = t.id
                       ), ARRAY[]::text[]) AS linked_evidence_keys
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                {where_sql}
                ORDER BY t.booked_at DESC, t.id ASC
                LIMIT %s OFFSET %s
                """,  # noqa: S608
                params,
            )
        return [_serialize_row(dict(r)) for r in rows]

    async def get_transaction(self, tx_id: UUID) -> dict[str, Any]:
        async with self._pools.agent_conn() as conn:
            tx = await _fetchone(
                conn,
                """
                SELECT t.id, t.account_id, a.alias AS account_alias,
                       t.booked_at, t.value_date, t.amount, t.currency, t.status,
                       t.counterparty_name, t.description, t.merchant_raw
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE t.id = %s
                """,
                (tx_id,),
            )
            if not tx:
                raise LookupError(f"Transaction {tx_id} not found")

            allocs = await _fetchall(
                conn,
                "SELECT id, amount, flow_type, category_id, transfer_group_id, "
                "counterparty_account_id, tags, note, evidence_keys, metadata "
                "FROM finance.transaction_allocations WHERE transaction_id = %s ORDER BY id ASC",
                (tx_id,),
            )
            ev_rows = await _fetchall(
                conn,
                "SELECT evidence_key, source_account, match_method, matched_at "
                "FROM finance.evidence_links WHERE transaction_id = %s ORDER BY matched_at DESC",
                (tx_id,),
            )

        result = _serialize_row(dict(tx))
        result["allocations"] = [_serialize_row(dict(a)) for a in allocs]
        result["evidence_links"] = [_serialize_row(dict(e)) for e in ev_rows]
        return result

    async def list_categories(self, *, include_archived: bool = False) -> list[dict[str, Any]]:
        where = "" if include_archived else "WHERE cp.is_archived = false"
        async with self._pools.agent_conn() as conn:
            rows = await _fetchall(
                conn,
                f"""
                SELECT cp.id, cp.slug, cp.name, cp.parent_id, cp.default_flow_type,
                       cp.is_archived, cp.depth, cp.full_path, cp.slug_path, c.metadata
                FROM finance.v_category_paths cp
                JOIN finance.categories c ON c.id = cp.id
                {where} ORDER BY cp.full_path ASC
                LIMIT 1000
                """,  # noqa: S608
            )
        return [_serialize_row(dict(r)) for r in rows]

    @staticmethod
    async def _lock_category_tree(conn: AsyncConnection[DictRow]) -> None:
        await conn.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended('finance:categories:tree', 0))"
        )

    @staticmethod
    async def _validate_category_parent(
        conn: AsyncConnection[DictRow], *, category_id: UUID | None, new_parent_id: UUID | None
    ) -> None:
        if new_parent_id is None:
            return
        if category_id is not None and new_parent_id == category_id:
            raise ValueError("A category cannot be its own parent")
        if (
            await _fetchone(
                conn, "SELECT id FROM finance.categories WHERE id = %s", (new_parent_id,)
            )
            is None
        ):
            raise ValueError(f"Parent category {new_parent_id} does not exist")
        if category_id is not None and await _fetchone(
            conn,
            "SELECT id FROM finance.v_category_paths WHERE id = %s AND %s = ANY(id_path)",
            (new_parent_id, category_id),
        ):
            raise ValueError("Cannot move category under one of its own descendants")

    async def upsert_category(self, req: CategoryUpsertRequest) -> dict[str, Any]:
        async with (
            self._pools.agent_conn() as conn,
            conn.transaction(force_rollback=req.dry_run),
        ):
            await self._lock_category_tree(conn)
            existing = await _fetchone(
                conn, "SELECT id FROM finance.categories WHERE slug = %s", (req.slug,)
            )
            await self._validate_category_parent(
                conn,
                category_id=UUID(str(existing["id"])) if existing else None,
                new_parent_id=req.parent_id,
            )
            row = await _fetchone(
                conn,
                """
                INSERT INTO finance.categories (slug, name, parent_id, default_flow_type, metadata)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (slug) DO UPDATE SET
                    name = EXCLUDED.name, parent_id = EXCLUDED.parent_id,
                    default_flow_type = EXCLUDED.default_flow_type, metadata = EXCLUDED.metadata,
                    is_archived = false, updated_at = now()
                RETURNING id, slug, name, parent_id, default_flow_type, is_archived, metadata
                """,
                (
                    req.slug,
                    req.name,
                    req.parent_id,
                    req.default_flow_type.value if req.default_flow_type else None,
                    Jsonb(req.metadata),
                ),
            )
            assert row is not None
            return {**_serialize_row(dict(row)), "dry_run": req.dry_run}

    async def move_category(self, category_id: UUID, req: CategoryMoveRequest) -> dict[str, Any]:
        async with (
            self._pools.agent_conn() as conn,
            conn.transaction(force_rollback=req.dry_run),
        ):
            await self._lock_category_tree(conn)
            if not await _fetchone(
                conn, "SELECT id FROM finance.categories WHERE id = %s", (category_id,)
            ):
                raise LookupError(f"Category {category_id} not found")
            await self._validate_category_parent(
                conn, category_id=category_id, new_parent_id=req.new_parent_id
            )
            await conn.execute(
                "UPDATE finance.categories SET parent_id = %s, updated_at = now() WHERE id = %s",
                (req.new_parent_id, category_id),
            )
            return {
                "dry_run": req.dry_run,
                "category_id": str(category_id),
                "new_parent_id": str(req.new_parent_id) if req.new_parent_id else None,
            }

    async def archive_category(self, category_id: UUID, *, dry_run: bool = False) -> dict[str, Any]:
        async with self._pools.agent_conn() as conn, conn.transaction(force_rollback=dry_run):
            updated = await _fetchone(
                conn,
                "UPDATE finance.categories SET is_archived = true, updated_at = now() "
                "WHERE id = %s RETURNING id",
                (category_id,),
            )
            if not updated:
                raise LookupError(f"Category {category_id} not found")
            return {"dry_run": dry_run, "category_id": str(category_id), "archived": True}

    async def upsert_untracked_account(self, req: UntrackedAccountUpsertRequest) -> dict[str, Any]:
        async with (
            self._pools.agent_conn() as conn,
            conn.transaction(force_rollback=req.dry_run),
        ):
            row = await _fetchone(
                conn,
                """
                INSERT INTO finance.accounts (
                    provider, institution_name, external_id, alias,
                    account_type, currency, is_tracked, metadata
                ) VALUES ('untracked', 'Untracked Own Accounts', %s, %s, %s, %s, false, %s)
                ON CONFLICT (provider, institution_name, external_id) DO UPDATE SET
                    alias = EXCLUDED.alias, currency = EXCLUDED.currency,
                    metadata = finance.accounts.metadata || EXCLUDED.metadata, updated_at = now()
                RETURNING id, external_id AS slug, alias AS name,
                          account_type, currency, is_tracked
                """,
                (
                    req.slug,
                    req.name,
                    AccountType.UNTRACKED_OWN.value,
                    req.currency,
                    Jsonb(req.metadata),
                ),
            )
            assert row is not None
            return {**_serialize_row(dict(row)), "dry_run": req.dry_run}

    async def find_transfer_candidates(
        self, tx_id: UUID, query: TransferCandidatesQuery
    ) -> list[dict[str, Any]]:
        async with self._pools.agent_conn() as conn:
            tx = await _fetchone(
                conn,
                "SELECT id, account_id, booked_at, amount, currency "
                "FROM finance.transactions WHERE id = %s",
                (tx_id,),
            )
            if not tx:
                raise LookupError(f"Transaction {tx_id} not found")

            target_amount = -Decimal(str(tx["amount"]))
            rows = await _fetchall(
                conn,
                """
                SELECT t.id, t.account_id, a.alias AS account_alias,
                       t.booked_at, t.amount, t.currency, t.counterparty_name, t.description
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE t.id <> %s AND t.account_id <> %s AND t.booked_at BETWEEN %s AND %s
                  AND ((t.currency = %s AND ABS(t.amount - %s) <= %s)
                       OR (t.currency <> %s AND SIGN(t.amount) = SIGN(%s)))
                ORDER BY ABS(EXTRACT(EPOCH FROM (t.booked_at - %s))) ASC
                LIMIT 20
                """,
                (
                    tx_id,
                    tx["account_id"],
                    tx["booked_at"] - timedelta(days=query.days_window),
                    tx["booked_at"] + timedelta(days=query.days_window),
                    tx["currency"],
                    target_amount,
                    query.amount_tolerance,
                    tx["currency"],
                    target_amount,
                    tx["booked_at"],
                ),
            )
        return [_serialize_row(dict(r)) for r in rows]

    async def _apply_classify_in_conn(
        self,
        conn: AsyncConnection[DictRow],
        *,
        req: ClassifyBatchRequest,
        actor: str,
        preloaded_tx_map: dict[UUID, DictRow] | None = None,
    ) -> dict[str, Any]:
        tx_ids = [item.tx_id for item in req.items]
        if len(set(tx_ids)) != len(tx_ids):
            raise ValueError("Duplicate tx_id found in classify batch")

        if preloaded_tx_map is not None:
            tx_map = preloaded_tx_map
        else:
            await _lock_transactions(conn, tx_ids)
            tx_rows = await _fetchall(
                conn,
                "SELECT id, amount, currency FROM finance.transactions WHERE id = ANY(%s)",
                (tx_ids,),
            )
            tx_map = {UUID(str(r["id"])): r for r in tx_rows}

        missing = [str(tid) for tid in tx_ids if tid not in tx_map]
        if missing:
            raise LookupError(f"Unknown transaction IDs: {', '.join(missing)}")

        for item in req.items:
            validate_allocation_sum(Decimal(str(tx_map[item.tx_id]["amount"])), item.allocations)

        batch_id = uuid4()
        diff_preview: list[dict[str, Any]] = []
        try:
            for item in req.items:
                diff_preview.append(
                    await _replace_allocations_with_audit(
                        conn,
                        tx_id=item.tx_id,
                        allocations=[a.model_dump(mode="json") for a in item.allocations],
                        batch_id=batch_id,
                        actor=actor,
                        batch_reason=req.batch_reason,
                    )
                )
        except pg_errors.ForeignKeyViolation as exc:
            raise ValueError(
                f"Referenced category or account does not exist: {exc.diag.message_detail}"
            ) from exc

        return {
            "dry_run": req.dry_run,
            "batch_id": None if req.dry_run else str(batch_id),
            "updated_count": len(req.items),
            "items": diff_preview,
        }

    async def classify_transactions(
        self, req: ClassifyBatchRequest, *, actor: str = "agent_api"
    ) -> dict[str, Any]:
        async with (
            self._pools.agent_conn() as conn,
            conn.transaction(force_rollback=req.dry_run),
        ):
            return await self._apply_classify_in_conn(conn, req=req, actor=actor)

    async def link_transfer(
        self, req: LinkTransferRequest, *, actor: str = "agent_api"
    ) -> dict[str, Any]:
        if req.tx_id_a == req.tx_id_b:
            raise ValueError("tx_id_a and tx_id_b must be distinct transactions")
        if req.fee_tx_id in {req.tx_id_a, req.tx_id_b}:
            raise ValueError("fee_tx_id must be distinct from transfer legs")

        async with (
            self._pools.agent_conn() as conn,
            conn.transaction(force_rollback=req.dry_run),
        ):
            ids = [req.tx_id_a, req.tx_id_b] + ([req.fee_tx_id] if req.fee_tx_id else [])
            await _lock_transactions(conn, ids)
            rows = await _fetchall(
                conn,
                "SELECT id, account_id, amount, currency "
                "FROM finance.transactions WHERE id = ANY(%s)",
                (ids,),
            )
            by_id = {UUID(str(r["id"])): r for r in rows}
            if req.tx_id_a not in by_id or req.tx_id_b not in by_id:
                raise LookupError("One or both transfer transactions do not exist")
            if req.fee_tx_id and req.fee_tx_id not in by_id:
                raise LookupError(f"Fee transaction {req.fee_tx_id} does not exist")

            tx_a, tx_b = by_id[req.tx_id_a], by_id[req.tx_id_b]
            if tx_a["account_id"] == tx_b["account_id"]:
                raise ValueError("Internal transfer legs must belong to different accounts")

            validate_transfer_pair(
                Decimal(str(tx_a["amount"])),
                str(tx_a["currency"]),
                Decimal(str(tx_b["amount"])),
                str(tx_b["currency"]),
                fee_amount=Decimal(str(by_id[req.fee_tx_id]["amount"])) if req.fee_tx_id else None,
            )

            group_id = uuid4()
            items = [
                ClassifyItemInput(
                    tx_id=req.tx_id_a,
                    allocations=[
                        AllocationInput(
                            amount=Decimal(str(tx_a["amount"])),
                            flow_type=FlowType.TRANSFER_INTERNAL,
                            transfer_group_id=group_id,
                            counterparty_account_id=UUID(str(tx_b["account_id"])),
                            note=req.note,
                        )
                    ],
                ),
                ClassifyItemInput(
                    tx_id=req.tx_id_b,
                    allocations=[
                        AllocationInput(
                            amount=Decimal(str(tx_b["amount"])),
                            flow_type=FlowType.TRANSFER_INTERNAL,
                            transfer_group_id=group_id,
                            counterparty_account_id=UUID(str(tx_a["account_id"])),
                            note=req.note,
                        )
                    ],
                ),
            ]
            if req.fee_tx_id:
                items.append(
                    ClassifyItemInput(
                        tx_id=req.fee_tx_id,
                        allocations=[
                            AllocationInput(
                                amount=Decimal(str(by_id[req.fee_tx_id]["amount"])),
                                flow_type=FlowType.FEE_TAX,
                                transfer_group_id=group_id,
                                note=req.note or "Transfer fee",
                            )
                        ],
                    )
                )

            res = await self._apply_classify_in_conn(
                conn,
                req=ClassifyBatchRequest(
                    batch_reason=req.note or f"Link internal transfer {group_id}",
                    dry_run=req.dry_run,
                    items=items,
                ),
                actor=actor,
                preloaded_tx_map=by_id,
            )
            res["transfer_group_id"] = str(group_id)
            return res

    async def get_classification_history(
        self, *, tx_id: UUID | None = None, batch_id: UUID | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tx_id is not None:
            clauses.append("transaction_id = %s")
            params.append(tx_id)
        if batch_id is not None:
            clauses.append("batch_id = %s")
            params.append(batch_id)
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(limit, 200)))

        async with self._pools.agent_conn() as conn:
            rows = await _fetchall(
                conn,
                f"""
                SELECT id, batch_id, transaction_id, previous_allocations,
                       new_allocations, actor, batch_reason, changed_at
                FROM finance.classification_audit {where_sql}
                ORDER BY changed_at DESC LIMIT %s
                """,  # noqa: S608
                params,
            )
        return [_serialize_row(dict(r)) for r in rows]

    async def list_positions(self, *, account_id: UUID | None = None) -> list[dict[str, Any]]:
        where = "WHERE account_id = %s" if account_id is not None else ""
        params = (account_id,) if account_id is not None else None
        async with self._pools.agent_conn() as conn:
            rows = await _fetchall(
                conn,
                f"""
                SELECT captured_at, account_id, account_alias, institution_name,
                       security_key, isin, wkn, ticker, name,
                       quantity, unit_price, market_value, cost_basis, currency, source
                FROM finance.v_latest_positions {where}
                LIMIT 1000
                """,  # noqa: S608
                params,
            )
        return [_serialize_row(dict(r)) for r in rows]

    async def list_brokerage_events(self, query: ListBrokerageEventsQuery) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if query.account_id is not None:
            clauses.append("be.account_id = %s")
            params.append(query.account_id)
        if query.event_type is not None:
            clauses.append("be.event_type = %s")
            params.append(query.event_type.value)
        if query.tax_year is not None:
            clauses.append("be.tax_year = %s")
            params.append(query.tax_year)
        if query.isin:
            clauses.append("be.isin = %s")
            params.append(query.isin.strip().upper())
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.extend([query.limit, query.offset])
        async with self._pools.agent_conn() as conn:
            rows = await _fetchall(
                conn,
                f"""
                SELECT be.id, be.account_id, a.alias AS account_alias, be.event_type,
                       be.isin, be.wkn, be.ticker, be.name, be.quantity, be.unit_price,
                       be.gross_amount, be.net_amount, be.fees, be.trade_currency,
                       be.settlement_currency, be.fx_rate, be.trade_date, be.settlement_date,
                       be.tax_year, be.realized_gain_loss,
                       COALESCE((
                           SELECT json_agg(json_build_object(
                               'id', tl.id::text, 'tax_type', tl.tax_type,
                               'jurisdiction', tl.jurisdiction, 'amount', tl.amount::text,
                               'currency', tl.currency,
                               'taxable_base', tl.taxable_base::text,
                               'rate', tl.rate::text,
                               'teilfreistellung_rate', tl.teilfreistellung_rate::text
                           ) ORDER BY tl.id ASC)
                           FROM finance.brokerage_tax_lines tl
                           WHERE tl.brokerage_event_id = be.id
                       ), '[]'::json) AS tax_lines
                FROM finance.brokerage_events be
                JOIN finance.accounts a ON a.id = be.account_id
                {where_sql}
                ORDER BY be.trade_date DESC, be.id ASC
                LIMIT %s OFFSET %s
                """,  # noqa: S608
                params,
            )
        return [_serialize_row(dict(r)) for r in rows]

    async def link_agent_evidence(
        self, *, transaction_id: UUID, evidence_key: str, source_account: str
    ) -> None:
        async with self._pools.agent_conn() as conn, conn.transaction():
            await _insert_evidence_link(
                conn,
                transaction_id=transaction_id,
                evidence_key=evidence_key,
                source_account=source_account,
                match_method="agent_search",
            )
