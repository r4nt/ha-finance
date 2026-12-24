"""Slim, dual-role PostgreSQL repositories with advisory locking and transactional dry_run."""

from __future__ import annotations

import hashlib
import json
from datetime import date, datetime, timedelta
from decimal import Decimal
from typing import Any
from uuid import UUID, uuid4

from psycopg import AsyncConnection
from psycopg import errors as pg_errors
from psycopg.rows import DictRow
from psycopg.types.json import Jsonb

from app.db.pool import DualRolePools
from app.domain.models import (
    AccountType,
    AllocationInput,
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalTransaction,
    CategoryMoveRequest,
    CategoryUpsertRequest,
    ClassifyBatchRequest,
    FlowType,
    LinkTransferRequest,
    ListTransactionsQuery,
    TransferCandidatesQuery,
    UntrackedAccountUpsertRequest,
    quantize_money,
    validate_allocation_sum,
    validate_transfer_pair,
)

_VALID_CLASSIFIED = frozenset({"unclassified", "classified", "all"})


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


async def _lock_transactions(conn: AsyncConnection[DictRow], tx_ids: list[UUID]) -> None:
    """Acquire sorted transaction-scoped advisory locks to serialize allocation updates."""
    for tid in sorted(set(tx_ids), key=str):
        await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (str(tid),))


async def _replace_allocations_with_audit(
    conn: AsyncConnection[DictRow],
    *,
    tx_id: UUID,
    allocations: list[dict[str, Any]],
    batch_id: UUID,
    actor: str,
    batch_reason: str,
) -> dict[str, Any]:
    """Snapshot existing allocations, replace them atomically, and append an audit record."""
    prev_rows = await (
        await conn.execute(
            """
            SELECT id, amount, flow_type, category_id, transfer_group_id,
                   counterparty_account_id, tags, note, evidence_keys, metadata
            FROM finance.transaction_allocations
            WHERE transaction_id = %s
            ORDER BY id ASC
            """,
            (tx_id,),
        )
    ).fetchall()
    prev_serialized = [_serialize_row(dict(r)) for r in prev_rows]

    await conn.execute(
        "DELETE FROM finance.transaction_allocations WHERE transaction_id = %s", (tx_id,)
    )
    for a in allocations:
        await conn.execute(
            """
            INSERT INTO finance.transaction_allocations (
                transaction_id, amount, flow_type, category_id,
                transfer_group_id, counterparty_account_id,
                tags, note, evidence_keys, metadata, classified_by
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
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
            batch_id, transaction_id, previous_allocations,
            new_allocations, actor, batch_reason
        )
        VALUES (%s, %s, %s, %s, %s, %s)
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
            row = await (
                await conn.execute(
                    """
                    INSERT INTO finance.accounts (
                        provider, institution_name, institution_country, external_id,
                        alias, account_type, currency, is_tracked, metadata
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, true, %s)
                    ON CONFLICT (provider, institution_name, external_id) DO UPDATE SET
                        institution_country = COALESCE(
                            EXCLUDED.institution_country, finance.accounts.institution_country
                        ),
                        alias = EXCLUDED.alias,
                        account_type = EXCLUDED.account_type,
                        currency = EXCLUDED.currency,
                        is_tracked = true,
                        metadata = finance.accounts.metadata || EXCLUDED.metadata,
                        updated_at = now()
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
            ).fetchone()
            assert row is not None
            return UUID(str(row["id"]))

    async def insert_transactions(
        self, account_id: UUID, transactions: list[CanonicalTransaction]
    ) -> list[dict[str, Any]]:
        """Idempotently ingest transactions and return rows that were newly inserted."""
        inserted: list[dict[str, Any]] = []
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            for tx in transactions:
                raw_bytes = json.dumps(
                    tx.raw_payload, sort_keys=True, separators=(",", ":"), default=str
                ).encode("utf-8")
                sha = hashlib.sha256(raw_bytes).hexdigest()

                raw_row = await (
                    await conn.execute(
                        """
                        INSERT INTO finance.raw_payloads (
                            provider, entity_type, external_id, payload_sha256, payload
                        )
                        VALUES (%s, 'transaction', %s, %s, %s)
                        ON CONFLICT (provider, entity_type, external_id, payload_sha256)
                        DO UPDATE SET provider = EXCLUDED.provider
                        RETURNING id
                        """,
                        (tx.provider, tx.raw_external_id, sha, Jsonb(tx.raw_payload)),
                    )
                ).fetchone()
                raw_id = raw_row["id"] if raw_row else None

                row = await (
                    await conn.execute(
                        """
                        INSERT INTO finance.transactions (
                            account_id, booked_at, value_date, amount, currency, status,
                            counterparty_name, counterparty_iban, description, merchant_raw,
                            dedup_key, raw_payload_id
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (account_id, dedup_key) DO NOTHING
                        RETURNING id, booked_at, amount, currency, merchant_raw, description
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
                ).fetchone()
                if row is not None:
                    inserted.append(dict(row))
        return inserted

    async def insert_balance_snapshot(self, account_id: UUID, snap: BalanceSnapshot) -> None:
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            await conn.execute(
                """
                INSERT INTO finance.balance_snapshots (
                    captured_at, account_id, balance, available_balance, currency, source
                )
                VALUES (%s, %s, %s, %s, %s, %s)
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

    async def link_evidence(
        self,
        *,
        transaction_id: UUID,
        evidence_key: str,
        source_account: str,
        match_method: str = "deterministic",
    ) -> None:
        async with self._pools.ingestor_conn() as conn, conn.transaction():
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

    async def start_sync_run(self, provider: str, account_id: UUID | None = None) -> UUID:
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            row = await (
                await conn.execute(
                    """
                    INSERT INTO finance.sync_runs (provider, account_id, status)
                    VALUES (%s, %s, 'running')
                    RETURNING id
                    """,
                    (provider, account_id),
                )
            ).fetchone()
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
                SET finished_at = now(),
                    status = %s,
                    fetched_count = %s,
                    inserted_count = %s,
                    error_summary = %s
                WHERE id = %s
                """,
                (status, fetched_count, inserted_count, error_summary, run_id),
            )

    async def get_last_successful_sync_at(self, provider: str) -> datetime | None:
        async with self._pools.ingestor_conn() as conn:
            row = await (
                await conn.execute(
                    """
                    SELECT finished_at FROM finance.sync_runs
                    WHERE provider = %s AND status = 'ok' AND finished_at IS NOT NULL
                    ORDER BY finished_at DESC
                    LIMIT 1
                    """,
                    (provider,),
                )
            ).fetchone()
            return row["finished_at"] if row else None

    async def get_unclassified_count(self) -> int:
        async with self._pools.ingestor_conn() as conn:
            row = await (
                await conn.execute(
                    "SELECT COUNT(*) AS cnt FROM finance.v_unclassified_transactions"
                )
            ).fetchone()
            return int(row["cnt"]) if row else 0

    async def get_dashboard_summary(self) -> dict[str, Any]:
        """Fetch only the data rendered on the Dashboard page (accounts, runs, count)."""
        async with self._pools.ingestor_conn() as conn:
            accounts = await (
                await conn.execute(
                    """
                    SELECT a.id, a.alias, a.account_type, a.currency, a.is_tracked,
                           a.provider, a.institution_name,
                           bs.balance AS latest_balance,
                           bs.captured_at AS balance_at
                    FROM finance.accounts a
                    LEFT JOIN LATERAL (
                        SELECT s.balance, s.captured_at
                        FROM finance.balance_snapshots s
                        WHERE s.account_id = a.id
                        ORDER BY s.captured_at DESC
                        LIMIT 1
                    ) bs ON true
                    ORDER BY a.is_tracked DESC, a.alias ASC
                    """
                )
            ).fetchall()
            sync_runs = await (
                await conn.execute(
                    """
                    SELECT id, provider, started_at, finished_at, status,
                           fetched_count, inserted_count, error_summary
                    FROM finance.sync_runs
                    ORDER BY started_at DESC
                    LIMIT 20
                    """
                )
            ).fetchall()
            unclassified_row = await (
                await conn.execute(
                    "SELECT COUNT(*) AS cnt FROM finance.v_unclassified_transactions"
                )
            ).fetchone()
        return {
            "accounts": [dict(r) for r in accounts],
            "sync_runs": [dict(r) for r in sync_runs],
            "unclassified_count": int(unclassified_row["cnt"]) if unclassified_row else 0,
        }

    async def get_recent_transactions(self, *, limit: int = 50) -> list[dict[str, Any]]:
        async with self._pools.ingestor_conn() as conn:
            rows = await (
                await conn.execute(
                    """
                    SELECT t.id, t.booked_at, t.amount, t.currency, t.status,
                           t.counterparty_name, t.description, a.alias AS account_alias,
                           (
                               SELECT COUNT(*) FROM finance.transaction_allocations al
                               WHERE al.transaction_id = t.id
                           ) AS allocation_count,
                           (
                               SELECT COUNT(*) FROM finance.evidence_links el
                               WHERE el.transaction_id = t.id
                           ) AS evidence_count
                    FROM finance.transactions t
                    JOIN finance.accounts a ON a.id = t.account_id
                    ORDER BY t.booked_at DESC, t.ingested_at DESC
                    LIMIT %s
                    """,
                    (limit,),
                )
            ).fetchall()
        return [dict(r) for r in rows]

    async def get_audit_batches(self, *, limit: int = 20) -> list[dict[str, Any]]:
        async with self._pools.ingestor_conn() as conn:
            rows = await (
                await conn.execute(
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
                    ORDER BY changed_at DESC
                    LIMIT %s
                    """,
                    (limit,),
                )
            ).fetchall()
        return [dict(r) for r in rows]

    async def rollback_batch(
        self,
        batch_id: UUID,
        *,
        actor: str = "admin_rollback",
        force: bool = False,
    ) -> dict[str, Any]:
        """Atomically restore prior allocations for batch_id with stale-batch protection."""
        rollback_batch_id = uuid4()
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            audit_rows = await (
                await conn.execute(
                    """
                    SELECT DISTINCT ON (transaction_id)
                           transaction_id, previous_allocations, changed_at
                    FROM finance.classification_audit
                    WHERE batch_id = %s
                    ORDER BY transaction_id, changed_at DESC
                    """,
                    (batch_id,),
                )
            ).fetchall()
            if not audit_rows:
                raise LookupError(f"Audit batch {batch_id} not found")

            tx_ids = [UUID(str(ar["transaction_id"])) for ar in audit_rows]
            await _lock_transactions(conn, tx_ids)

            if not force:
                for ar in audit_rows:
                    newer = await (
                        await conn.execute(
                            """
                            SELECT batch_id FROM finance.classification_audit
                            WHERE transaction_id = %s AND changed_at > %s
                            LIMIT 1
                            """,
                            (ar["transaction_id"], ar["changed_at"]),
                        )
                    ).fetchone()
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
            # Never select a.metadata or a.external_id (contains IBANs / live session UIDs)
            rows = await (
                await conn.execute(
                    f"""
                    SELECT a.id, a.alias, a.account_type, a.currency, a.is_tracked,
                           a.is_active, a.provider, a.institution_name
                    FROM finance.accounts a
                    {where}
                    ORDER BY a.is_tracked DESC, a.alias ASC
                    """  # noqa: S608
                )
            ).fetchall()
        return [_serialize_row(dict(r)) for r in rows]

    async def list_transactions(self, query: ListTransactionsQuery) -> list[dict[str, Any]]:
        if query.classified not in _VALID_CLASSIFIED:
            raise ValueError(
                f"Invalid classified filter {query.classified!r}; "
                "must be 'unclassified', 'classified', or 'all'"
            )

        clauses: list[str] = []
        params: list[Any] = []

        if query.classified == "unclassified":
            clauses.append(
                "NOT EXISTS ("
                "SELECT 1 FROM finance.transaction_allocations al "
                "WHERE al.transaction_id = t.id)"
            )
        elif query.classified == "classified":
            clauses.append(
                "EXISTS ("
                "SELECT 1 FROM finance.transaction_allocations al "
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
                    "EXISTS ("
                    "SELECT 1 FROM finance.transaction_allocations al "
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
            rows = await (
                await conn.execute(
                    f"""
                    SELECT t.id, t.account_id, a.alias AS account_alias,
                           t.booked_at, t.value_date, t.amount, t.currency, t.status,
                           t.counterparty_name, t.description, t.merchant_raw,
                           COALESCE(
                               (
                                   SELECT json_agg(json_build_object(
                                       'id', al.id::text,
                                       'amount', al.amount::text,
                                       'flow_type', al.flow_type,
                                       'category_id', al.category_id::text,
                                       'transfer_group_id', al.transfer_group_id::text,
                                       'counterparty_account_id', al.counterparty_account_id::text,
                                       'tags', al.tags,
                                       'note', al.note,
                                       'evidence_keys', al.evidence_keys
                                   ) ORDER BY al.id ASC)
                                   FROM finance.transaction_allocations al
                                   WHERE al.transaction_id = t.id
                               ),
                               '[]'::json
                           ) AS allocations,
                           COALESCE(
                               (
                                   SELECT array_agg(el.evidence_key)
                                   FROM finance.evidence_links el
                                   WHERE el.transaction_id = t.id
                               ),
                               ARRAY[]::text[]
                           ) AS linked_evidence_keys
                    FROM finance.transactions t
                    JOIN finance.accounts a ON a.id = t.account_id
                    {where_sql}
                    ORDER BY t.booked_at DESC, t.id ASC
                    LIMIT %s OFFSET %s
                    """,  # noqa: S608
                    params,
                )
            ).fetchall()

        return [_serialize_row(dict(r)) for r in rows]

    async def get_transaction(self, tx_id: UUID) -> dict[str, Any] | None:
        async with self._pools.agent_conn() as conn:
            tx = await (
                await conn.execute(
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
            ).fetchone()
            if not tx:
                return None

            allocs = await (
                await conn.execute(
                    """
                    SELECT id, amount, flow_type, category_id, transfer_group_id,
                           counterparty_account_id, tags, note, evidence_keys, metadata
                    FROM finance.transaction_allocations
                    WHERE transaction_id = %s
                    ORDER BY id ASC
                    """,
                    (tx_id,),
                )
            ).fetchall()

            ev_rows = await (
                await conn.execute(
                    """
                    SELECT evidence_key, source_account, match_method, matched_at
                    FROM finance.evidence_links
                    WHERE transaction_id = %s
                    ORDER BY matched_at DESC
                    """,
                    (tx_id,),
                )
            ).fetchall()

        result = _serialize_row(dict(tx))
        result["allocations"] = [_serialize_row(dict(a)) for a in allocs]
        result["evidence_links"] = [_serialize_row(dict(e)) for e in ev_rows]
        return result

    async def list_categories(self, *, include_archived: bool = False) -> list[dict[str, Any]]:
        where = "" if include_archived else "WHERE cp.is_archived = false"
        async with self._pools.agent_conn() as conn:
            rows = await (
                await conn.execute(
                    f"""
                    SELECT cp.id, cp.slug, cp.name, cp.parent_id, cp.default_flow_type,
                           cp.is_archived, cp.depth, cp.full_path, cp.slug_path, c.metadata
                    FROM finance.v_category_paths cp
                    JOIN finance.categories c ON c.id = cp.id
                    {where}
                    ORDER BY cp.full_path ASC
                    """  # noqa: S608
                )
            ).fetchall()
        return [_serialize_row(dict(r)) for r in rows]

    @staticmethod
    async def _validate_category_parent(
        conn: AsyncConnection[DictRow],
        *,
        category_id: UUID | None,
        new_parent_id: UUID | None,
    ) -> None:
        if new_parent_id is None:
            return
        if category_id is not None and new_parent_id == category_id:
            raise ValueError("A category cannot be its own parent")

        parent = await (
            await conn.execute("SELECT id FROM finance.categories WHERE id = %s", (new_parent_id,))
        ).fetchone()
        if parent is None:
            raise ValueError(f"Parent category {new_parent_id} does not exist")

        if category_id is not None:
            desc = await (
                await conn.execute(
                    """
                    SELECT id FROM finance.v_category_paths
                    WHERE id = %s AND %s = ANY(id_path)
                    """,
                    (new_parent_id, category_id),
                )
            ).fetchone()
            if desc is not None:
                raise ValueError("Cannot move category under one of its own descendants")

    async def upsert_category(self, req: CategoryUpsertRequest) -> dict[str, Any]:
        async with (
            self._pools.agent_conn() as conn,
            conn.transaction(force_rollback=req.dry_run),
        ):
            existing = await (
                await conn.execute("SELECT id FROM finance.categories WHERE slug = %s", (req.slug,))
            ).fetchone()
            existing_id = UUID(str(existing["id"])) if existing else None
            await self._validate_category_parent(
                conn, category_id=existing_id, new_parent_id=req.parent_id
            )

            row = await (
                await conn.execute(
                    """
                    INSERT INTO finance.categories (
                        slug, name, parent_id, default_flow_type, metadata
                    )
                    VALUES (%s, %s, %s, %s, %s)
                    ON CONFLICT (slug) DO UPDATE SET
                        name = EXCLUDED.name,
                        parent_id = EXCLUDED.parent_id,
                        default_flow_type = EXCLUDED.default_flow_type,
                        metadata = EXCLUDED.metadata,
                        is_archived = false,
                        updated_at = now()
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
            ).fetchone()
            assert row is not None
            out = _serialize_row(dict(row))
            out["dry_run"] = req.dry_run
            return out

    async def move_category(self, category_id: UUID, req: CategoryMoveRequest) -> dict[str, Any]:
        async with (
            self._pools.agent_conn() as conn,
            conn.transaction(force_rollback=req.dry_run),
        ):
            cat = await (
                await conn.execute(
                    "SELECT id FROM finance.categories WHERE id = %s", (category_id,)
                )
            ).fetchone()
            if not cat:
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
            cat = await (
                await conn.execute(
                    "SELECT id FROM finance.categories WHERE id = %s", (category_id,)
                )
            ).fetchone()
            if not cat:
                raise LookupError(f"Category {category_id} not found")
            await conn.execute(
                "UPDATE finance.categories SET is_archived = true, updated_at = now() "
                "WHERE id = %s",
                (category_id,),
            )
            return {"dry_run": dry_run, "category_id": str(category_id), "archived": True}

    async def upsert_untracked_account(self, req: UntrackedAccountUpsertRequest) -> dict[str, Any]:
        """Register/update an untracked_own pseudo-account (e.g. pre-sync Trade Republic)."""
        async with (
            self._pools.agent_conn() as conn,
            conn.transaction(force_rollback=req.dry_run),
        ):
            row = await (
                await conn.execute(
                    """
                    INSERT INTO finance.accounts (
                        provider, institution_name, external_id, alias,
                        account_type, currency, is_tracked, metadata
                    )
                    VALUES (
                        'untracked', 'Untracked Own Accounts', %s, %s,
                        %s, %s, false, %s
                    )
                    ON CONFLICT (provider, institution_name, external_id) DO UPDATE SET
                        alias = EXCLUDED.alias,
                        currency = EXCLUDED.currency,
                        metadata = finance.accounts.metadata || EXCLUDED.metadata,
                        updated_at = now()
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
            ).fetchone()
            assert row is not None
            out = _serialize_row(dict(row))
            out["dry_run"] = req.dry_run
            return out

    async def find_transfer_candidates(
        self, tx_id: UUID, query: TransferCandidatesQuery
    ) -> list[dict[str, Any]]:
        async with self._pools.agent_conn() as conn:
            tx = await (
                await conn.execute(
                    "SELECT id, account_id, booked_at, amount, currency "
                    "FROM finance.transactions WHERE id = %s",
                    (tx_id,),
                )
            ).fetchone()
            if not tx:
                raise LookupError(f"Transaction {tx_id} not found")

            target_amount = -Decimal(str(tx["amount"]))
            start = tx["booked_at"] - timedelta(days=query.days_window)
            end = tx["booked_at"] + timedelta(days=query.days_window)

            rows = await (
                await conn.execute(
                    """
                    SELECT t.id, t.account_id, a.alias AS account_alias,
                           t.booked_at, t.amount, t.currency, t.counterparty_name, t.description
                    FROM finance.transactions t
                    JOIN finance.accounts a ON a.id = t.account_id
                    WHERE t.id <> %s
                      AND t.account_id <> %s
                      AND t.booked_at BETWEEN %s AND %s
                      AND (
                          (t.currency = %s AND ABS(t.amount - %s) <= %s)
                          OR (t.currency <> %s AND SIGN(t.amount) = SIGN(%s))
                      )
                    ORDER BY ABS(EXTRACT(EPOCH FROM (t.booked_at - %s))) ASC
                    LIMIT 20
                    """,
                    (
                        tx_id,
                        tx["account_id"],
                        start,
                        end,
                        tx["currency"],
                        target_amount,
                        query.amount_tolerance,
                        tx["currency"],
                        target_amount,
                        tx["booked_at"],
                    ),
                )
            ).fetchall()
        return [_serialize_row(dict(r)) for r in rows]

    async def _apply_classify_in_conn(
        self,
        conn: AsyncConnection[DictRow],
        *,
        req: ClassifyBatchRequest,
        actor: str,
    ) -> dict[str, Any]:
        tx_ids = [item.tx_id for item in req.items]
        if len(set(tx_ids)) != len(tx_ids):
            raise ValueError("Duplicate tx_id found in classify batch")

        await _lock_transactions(conn, tx_ids)

        tx_rows = await (
            await conn.execute(
                "SELECT id, amount, currency FROM finance.transactions WHERE id = ANY(%s)",
                (tx_ids,),
            )
        ).fetchall()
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
                serialized_allocs = [a.model_dump(mode="json") for a in item.allocations]
                diff_preview.append(
                    await _replace_allocations_with_audit(
                        conn,
                        tx_id=item.tx_id,
                        allocations=serialized_allocs,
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
        self, req: ClassifyBatchRequest, *, actor: str = "agent"
    ) -> dict[str, Any]:
        """Atomically validate and replace allocations (transactional rollback on dry_run)."""
        async with (
            self._pools.agent_conn() as conn,
            conn.transaction(force_rollback=req.dry_run),
        ):
            return await self._apply_classify_in_conn(conn, req=req, actor=actor)

    async def link_transfer(
        self, req: LinkTransferRequest, *, actor: str = "agent"
    ) -> dict[str, Any]:
        """Atomically validate and link paired opposite-sign transfer legs in one connection."""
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

            rows = await (
                await conn.execute(
                    "SELECT id, account_id, amount, currency "
                    "FROM finance.transactions WHERE id = ANY(%s)",
                    (ids,),
                )
            ).fetchall()
            by_id = {UUID(str(r["id"])): r for r in rows}
            if req.tx_id_a not in by_id or req.tx_id_b not in by_id:
                raise LookupError("One or both transfer transactions do not exist")
            if req.fee_tx_id and req.fee_tx_id not in by_id:
                raise LookupError(f"Fee transaction {req.fee_tx_id} does not exist")

            tx_a = by_id[req.tx_id_a]
            tx_b = by_id[req.tx_id_b]
            if tx_a["account_id"] == tx_b["account_id"]:
                raise ValueError("Internal transfer legs must belong to different accounts")

            fee_amt = Decimal(str(by_id[req.fee_tx_id]["amount"])) if req.fee_tx_id else None
            validate_transfer_pair(
                Decimal(str(tx_a["amount"])),
                str(tx_a["currency"]),
                Decimal(str(tx_b["amount"])),
                str(tx_b["currency"]),
                fee_amount=fee_amt,
            )

            group_id = uuid4()
            from app.domain.models import ClassifyItemInput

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
                fee_row = by_id[req.fee_tx_id]
                items.append(
                    ClassifyItemInput(
                        tx_id=req.fee_tx_id,
                        allocations=[
                            AllocationInput(
                                amount=Decimal(str(fee_row["amount"])),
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
            )
            res["transfer_group_id"] = str(group_id)
            return res

    async def get_classification_history(
        self,
        *,
        tx_id: UUID | None = None,
        batch_id: UUID | None = None,
        limit: int = 50,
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
            rows = await (
                await conn.execute(
                    f"""
                    SELECT id, batch_id, transaction_id, previous_allocations,
                           new_allocations, actor, batch_reason, changed_at
                    FROM finance.classification_audit
                    {where_sql}
                    ORDER BY changed_at DESC
                    LIMIT %s
                    """,  # noqa: S608
                    params,
                )
            ).fetchall()
        return [_serialize_row(dict(r)) for r in rows]

    async def link_agent_evidence(
        self, *, transaction_id: UUID, evidence_key: str, source_account: str
    ) -> None:
        async with self._pools.agent_conn() as conn, conn.transaction():
            await conn.execute(
                """
                INSERT INTO finance.evidence_links (
                    transaction_id, evidence_key, source_account, match_method
                )
                VALUES (%s, %s, %s, 'agent_search')
                ON CONFLICT (transaction_id, evidence_key) DO NOTHING
                """,
                (transaction_id, evidence_key, source_account),
            )
