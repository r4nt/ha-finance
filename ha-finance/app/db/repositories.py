"""Dual-role PostgreSQL repositories with advisory locking and transactional dry_run."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from psycopg import AsyncConnection, sql
from psycopg import errors as pg_errors
from psycopg.abc import Params, QueryNoTemplate
from psycopg.rows import DictRow
from psycopg.types.json import Jsonb

from app.backup.service import (
    export_full_state_archive,
    import_full_state_archive,
)
from app.connectors.banking4.importer import resolve_bank_name_from_iban
from app.db.pool import DualRolePools
from app.domain.models import (
    AccountType,
    AllocationInput,
    BalanceSnapshot,
    BrokerageEventType,
    CanonicalAccount,
    CanonicalBrokerageEvent,
    CanonicalTransaction,
    CategoryMoveRequest,
    CategoryUpsertRequest,
    ClassificationRuleUpsertRequest,
    ClassifyBatchRequest,
    ClassifyItemInput,
    FlowType,
    LinkTransferRequest,
    ListBrokerageEventsQuery,
    ListTransactionsQuery,
    PositionSnapshot,
    StaticMatchRunRequest,
    TransferCandidatesQuery,
    TripUpsertRequest,
    UntrackedAccountUpsertRequest,
    quantize_money,
    validate_allocation_sum,
    validate_transfer_pair,
)
from app.fx.bundesbank import SUPPORTED_FX_CURRENCIES
from app.ledger.account_linking import (
    extract_card_last4,
    find_cross_source_duplicate,
    normalize_iban,
    normalize_institution_family,
    suggest_account_merges,
)
from app.ledger.channel import TX_CHANNEL_SQL
from app.ledger.discovery import (
    aggregate_unclassified_counterparties,
    discover_vacation_candidates,
)
from app.ledger.static_matcher import (
    STARTER_CATEGORIES,
    STARTER_RULES,
    FxLookup,
    build_static_match_plan,
    suggest_untracked_own_ibans,
)

EvidenceLookup = Callable[[list[str]], list[dict[str, Any]]]


def _resolve_evidence_by_tx_id(
    ev_links: list[dict[str, Any]],
    evidence_lookup: EvidenceLookup | None,
) -> dict[str, list[dict[str, Any]]]:
    if not ev_links or evidence_lookup is None:
        return {}
    all_keys = list(
        dict.fromkeys(str(r["evidence_key"]) for r in ev_links if r.get("evidence_key"))
    )
    if not all_keys:
        return {}
    items = evidence_lookup(all_keys)
    by_key = {str(it["evidence_key"]): it for it in items if it.get("evidence_key")}
    by_tx: dict[str, list[dict[str, Any]]] = {}
    for link in ev_links:
        item = by_key.get(str(link["evidence_key"]))
        if item is not None:
            by_tx.setdefault(str(link["transaction_id"]), []).append(item)
    return by_tx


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
    preserve_classified_by: bool = False,
) -> dict[str, Any]:
    prev_rows = await _fetchall(
        conn,
        """
        SELECT id, amount, flow_type, category_id, trip_id, transfer_group_id,
               counterparty_account_id, tags, note, evidence_keys, metadata,
               classified_by, classified_at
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
        row_actor = (
            str(a["classified_by"]) if preserve_classified_by and a.get("classified_by") else actor
        )
        restored_at = (
            datetime.fromisoformat(str(a["classified_at"]))
            if preserve_classified_by and a.get("classified_at")
            else None
        )
        if restored_at is not None:
            await conn.execute(
                """
                INSERT INTO finance.transaction_allocations (
                    transaction_id, amount, flow_type, category_id, trip_id, transfer_group_id,
                    counterparty_account_id, tags, note, evidence_keys, metadata,
                    classified_by, classified_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    tx_id,
                    quantize_money(Decimal(str(a["amount"]))),
                    str(a["flow_type"]),
                    a.get("category_id"),
                    a.get("trip_id"),
                    a.get("transfer_group_id"),
                    a.get("counterparty_account_id"),
                    list(a.get("tags") or []),
                    a.get("note"),
                    list(a.get("evidence_keys") or []),
                    Jsonb(a.get("metadata") or {}),
                    row_actor,
                    restored_at,
                ),
            )
        else:
            await conn.execute(
                """
                INSERT INTO finance.transaction_allocations (
                    transaction_id, amount, flow_type, category_id, trip_id, transfer_group_id,
                    counterparty_account_id, tags, note, evidence_keys, metadata, classified_by
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    tx_id,
                    quantize_money(Decimal(str(a["amount"]))),
                    str(a["flow_type"]),
                    a.get("category_id"),
                    a.get("trip_id"),
                    a.get("transfer_group_id"),
                    a.get("counterparty_account_id"),
                    list(a.get("tags") or []),
                    a.get("note"),
                    list(a.get("evidence_keys") or []),
                    Jsonb(a.get("metadata") or {}),
                    row_actor,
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


_NEW_RECEIPT_REVIEW_COUNT_SQL = """
SELECT COUNT(*) AS cnt
FROM finance.transactions t
JOIN finance.accounts a ON a.id = t.account_id
WHERE a.is_tracked = true
  AND EXISTS (
      SELECT 1 FROM finance.transaction_allocations al
      WHERE al.transaction_id = t.id
        AND al.classified_by = 'agent_api'
  )
  AND NOT EXISTS (
      SELECT 1 FROM finance.transaction_allocations al
      WHERE al.transaction_id = t.id
        AND (
            al.classified_by <> 'agent_api'
            OR (al.tags && ARRAY['manual', 'pinned'])
        )
  )
  AND EXISTS (
      SELECT 1 FROM finance.evidence_links el
      WHERE el.transaction_id = t.id
        AND el.matched_at > (
            SELECT MAX(al3.classified_at)
            FROM finance.transaction_allocations al3
            WHERE al3.transaction_id = t.id
        )
        AND NOT EXISTS (
            SELECT 1 FROM finance.transaction_allocations al4
            WHERE al4.transaction_id = t.id
              AND el.evidence_key = ANY(al4.evidence_keys)
        )
  )
"""


async def _fetch_existing_agent_map(
    conn: AsyncConnection[Any],
) -> dict[str, dict[str, Any]]:
    """Fetch current allocations for overwritable agent_api-classified transactions.

    Excludes transactions tagged 'manual' or 'pinned', or classified by non-agent actors
    (e.g., manual UI edits or previous static-matcher runs).
    """
    rows = await _fetchall(
        conn,
        """
        SELECT
            t.id,
            al.flow_type,
            al.category_id,
            c.slug AS category_slug,
            c.name AS category_name,
            al.trip_id,
            al.evidence_keys
        FROM finance.transactions t
        JOIN finance.accounts a ON a.id = t.account_id
        JOIN finance.transaction_allocations al ON al.transaction_id = t.id
        LEFT JOIN finance.categories c ON c.id = al.category_id
        WHERE a.is_tracked = true
          AND al.classified_by = 'agent_api'
          AND NOT EXISTS (
              SELECT 1 FROM finance.transaction_allocations al2
              WHERE al2.transaction_id = t.id
                AND (
                    al2.classified_by <> 'agent_api'
                    OR (al2.tags && ARRAY['manual', 'pinned'])
                )
          )
        ORDER BY t.id ASC, al.id ASC
        """,
    )
    out: dict[str, dict[str, Any]] = {}
    for row in rows:
        tid = str(row["id"])
        cat_label = str(row["category_name"] or row["flow_type"] or "LLM")
        ev_keys = row.get("evidence_keys") or []
        entry = out.get(tid)
        if entry is None:
            out[tid] = {
                "flow_type": str(row["flow_type"]),
                "category_id": row["category_id"],
                "category_slug": str(row["category_slug"] or ""),
                "category_label": cat_label,
                "trip_id": row["trip_id"],
                "alloc_count": 1,
                "has_evidence_keys": bool(ev_keys),
            }
        else:
            entry["alloc_count"] = int(entry["alloc_count"]) + 1
            if not entry["trip_id"] and row["trip_id"]:
                entry["trip_id"] = row["trip_id"]
            if ev_keys:
                entry["has_evidence_keys"] = True
            if cat_label not in str(entry["category_label"]):
                entry["category_label"] = f"{entry['category_label']} + {cat_label}"
    return out


_TX_SORT_ORDER_SQL: dict[tuple[str, str], str] = {
    ("date", "desc"): "t.booked_at DESC, t.ingested_at DESC, t.id ASC",
    ("date", "asc"): "t.booked_at ASC, t.ingested_at ASC, t.id ASC",
    ("counterparty", "asc"): (
        "LOWER(COALESCE(NULLIF(t.counterparty_name, ''), NULLIF(t.merchant_raw, ''), "
        "t.description, '')) ASC, t.booked_at DESC, t.id ASC"
    ),
    ("counterparty", "desc"): (
        "LOWER(COALESCE(NULLIF(t.counterparty_name, ''), NULLIF(t.merchant_raw, ''), "
        "t.description, '')) DESC, t.booked_at DESC, t.id ASC"
    ),
    ("account", "asc"): "LOWER(a.alias) ASC, t.booked_at DESC, t.id ASC",
    ("account", "desc"): "LOWER(a.alias) DESC, t.booked_at DESC, t.id ASC",
    ("category", "asc"): (
        "COALESCE((SELECT MIN(COALESCE(c.name, al.flow_type)) "
        "FROM finance.transaction_allocations al "
        "LEFT JOIN finance.categories c ON c.id = al.category_id "
        "WHERE al.transaction_id = t.id), '') ASC, t.booked_at DESC, t.id ASC"
    ),
    ("category", "desc"): (
        "COALESCE((SELECT MIN(COALESCE(c.name, al.flow_type)) "
        "FROM finance.transaction_allocations al "
        "LEFT JOIN finance.categories c ON c.id = al.category_id "
        "WHERE al.transaction_id = t.id), '') DESC, t.booked_at DESC, t.id ASC"
    ),
    ("receipts", "desc"): (
        "(SELECT COUNT(*) FROM finance.evidence_links el WHERE el.transaction_id = t.id) DESC, "
        "t.booked_at DESC, t.id ASC"
    ),
    ("receipts", "asc"): (
        "(SELECT COUNT(*) FROM finance.evidence_links el WHERE el.transaction_id = t.id) ASC, "
        "t.booked_at DESC, t.id ASC"
    ),
    ("channel", "asc"): f"({TX_CHANNEL_SQL}) ASC, t.booked_at DESC, t.id ASC",
    ("channel", "desc"): f"({TX_CHANNEL_SQL}) DESC, t.booked_at DESC, t.id ASC",
    ("amount", "desc"): "t.amount DESC, t.booked_at DESC, t.id ASC",
    ("amount", "asc"): "t.amount ASC, t.booked_at DESC, t.id ASC",
    ("abs_amount", "desc"): "ABS(t.amount) DESC, t.booked_at DESC, t.id ASC",
    ("abs_amount", "asc"): "ABS(t.amount) ASC, t.booked_at DESC, t.id ASC",
}


class IngestorRepository:
    """Writes immutable financial facts using the ha_finance_ingestor Postgres role."""

    def __init__(self, pools: DualRolePools) -> None:
        self._pools = pools

    async def upsert_account(self, account: CanonicalAccount) -> UUID:
        """Upsert a canonical account with automatic IBAN / card_last4 multi-source linking.

        Raw IBANs are stored strictly in ingestor-only ``finance.account_sources`` and stripped
        from ``finance.accounts.metadata`` so ``ha_finance_agent_api`` never sees raw IBANs.
        """
        iban = normalize_iban(
            account.iban
            or (str(account.metadata.get("iban") or "") if account.metadata else "")
            or account.external_id
        )
        card_last4 = extract_card_last4(
            explicit_last4=account.card_last4
            or (str(account.metadata.get("card_last4") or "") if account.metadata else None),
            external_id=account.external_id,
            alias=account.alias,
            account_type=account.account_type.value,
        )
        safe_meta = {
            k: v
            for k, v in (account.metadata or {}).items()
            if k not in {"iban", "card_number", "pan"}
        }

        async with self._pools.ingestor_conn() as conn, conn.transaction():
            # 1. Exact existing source mapping in finance.account_sources
            src_row = await _fetchone(
                conn,
                """
                SELECT s.account_id, a.provider AS primary_provider,
                       a.institution_name AS primary_inst, a.external_id AS primary_ext
                FROM finance.account_sources s
                JOIN finance.accounts a ON a.id = s.account_id
                WHERE s.provider = %s AND s.institution_name = %s AND s.external_id = %s
                """,
                (account.provider, account.institution_name, account.external_id),
            )
            if src_row is not None:
                acct_id = UUID(str(src_row["account_id"]))
                await conn.execute(
                    """
                    UPDATE finance.account_sources
                    SET iban = COALESCE(%s, iban),
                        card_last4 = COALESCE(%s, card_last4),
                        source_alias = %s,
                        updated_at = now()
                    WHERE provider = %s AND institution_name = %s AND external_id = %s
                    """,
                    (
                        iban,
                        card_last4,
                        account.alias,
                        account.provider,
                        account.institution_name,
                        account.external_id,
                    ),
                )
                is_primary = (
                    str(src_row["primary_provider"]) == account.provider
                    and str(src_row["primary_inst"]) == account.institution_name
                    and str(src_row["primary_ext"]) == account.external_id
                )
                if is_primary:
                    await conn.execute(
                        """
                        UPDATE finance.accounts
                        SET institution_country = COALESCE(%s, institution_country),
                            alias = %s,
                            account_type = %s,
                            currency = %s,
                            is_tracked = true,
                            metadata = (metadata - 'iban') || %s,
                            updated_at = now()
                        WHERE id = %s
                        """,
                        (
                            account.institution_country,
                            account.alias,
                            account.account_type.value,
                            account.currency,
                            Jsonb(safe_meta),
                            acct_id,
                        ),
                    )
                elif safe_meta:
                    await conn.execute(
                        """
                        UPDATE finance.accounts
                        SET metadata = (metadata - 'iban') || %s,
                            updated_at = now()
                        WHERE id = %s
                        """,
                        (Jsonb(safe_meta), acct_id),
                    )
                return acct_id

            # 2. Auto-link by globally-unique normalized IBAN (same currency)
            matched_id: UUID | None = None
            if iban is not None:
                iban_row = await _fetchone(
                    conn,
                    """
                    SELECT a.id
                    FROM finance.account_sources s
                    JOIN finance.accounts a ON a.id = s.account_id
                    WHERE s.iban = %s AND a.is_tracked = true AND a.currency = %s
                    ORDER BY a.created_at ASC
                    LIMIT 1
                    """,
                    (iban, account.currency),
                )
                if iban_row is not None:
                    matched_id = UUID(str(iban_row["id"]))

            # 3. Auto-link credit card by normalized institution family + card_last4
            if (
                matched_id is None
                and account.account_type == AccountType.CREDIT_CARD
                and card_last4 is not None
            ):
                inst_fam = normalize_institution_family(account.institution_name)
                card_rows = await _fetchall(
                    conn,
                    """
                    SELECT a.id, a.institution_name, a.metadata,
                           ARRAY_REMOVE(ARRAY_AGG(s.card_last4), NULL) AS src_last4s
                    FROM finance.accounts a
                    LEFT JOIN finance.account_sources s ON s.account_id = a.id
                    WHERE a.is_tracked = true
                      AND a.account_type = 'credit_card'
                      AND a.currency = %s
                    GROUP BY a.id
                    ORDER BY a.created_at ASC
                    """,
                    (account.currency,),
                )
                for cr in card_rows:
                    if normalize_institution_family(cr["institution_name"]) != inst_fam:
                        continue
                    known_last4s = set(cr.get("src_last4s") or [])
                    meta_merged = (cr.get("metadata") or {}).get("merged_card_last4s") or []
                    known_last4s.update(str(x) for x in meta_merged)
                    if card_last4 in known_last4s:
                        matched_id = UUID(str(cr["id"]))
                        break

            if matched_id is not None:
                await conn.execute(
                    """
                    INSERT INTO finance.account_sources (
                        account_id, provider, institution_name, external_id,
                        iban, card_last4, source_alias
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (provider, institution_name, external_id) DO UPDATE SET
                        account_id = EXCLUDED.account_id,
                        iban = COALESCE(EXCLUDED.iban, finance.account_sources.iban),
                        card_last4 = COALESCE(
                            EXCLUDED.card_last4, finance.account_sources.card_last4
                        ),
                        source_alias = EXCLUDED.source_alias,
                        updated_at = now()
                    """,
                    (
                        matched_id,
                        account.provider,
                        account.institution_name,
                        account.external_id,
                        iban,
                        card_last4,
                        account.alias,
                    ),
                )
                return matched_id

            # 4. Create new canonical account + register its primary source row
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
                    metadata = (finance.accounts.metadata - 'iban') || EXCLUDED.metadata,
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
                    Jsonb(safe_meta),
                ),
            )
            assert row is not None
            new_id = UUID(str(row["id"]))
            await conn.execute(
                """
                INSERT INTO finance.account_sources (
                    account_id, provider, institution_name, external_id,
                    iban, card_last4, source_alias
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (provider, institution_name, external_id) DO UPDATE SET
                    account_id = EXCLUDED.account_id,
                    iban = COALESCE(EXCLUDED.iban, finance.account_sources.iban),
                    card_last4 = COALESCE(EXCLUDED.card_last4, finance.account_sources.card_last4),
                    source_alias = EXCLUDED.source_alias,
                    updated_at = now()
                """,
                (
                    new_id,
                    account.provider,
                    account.institution_name,
                    account.external_id,
                    iban,
                    card_last4,
                    account.alias,
                ),
            )
            return new_id

    async def list_accounts_with_sources(self) -> dict[str, Any]:
        """List tracked accounts with linked upstream sources and merge suggestions (UI only)."""
        async with self._pools.ingestor_conn() as conn:
            acct_rows = await _fetchall(
                conn,
                """
                SELECT a.id, a.provider, a.institution_name, a.alias, a.account_type,
                       a.currency, a.is_tracked, a.metadata,
                       COUNT(t.id) AS tx_count
                FROM finance.accounts a
                LEFT JOIN finance.transactions t ON t.account_id = a.id
                WHERE a.is_tracked = true
                GROUP BY a.id
                ORDER BY a.institution_name ASC, a.alias ASC
                """,
            )
            src_rows = await _fetchall(
                conn,
                """
                SELECT id, account_id, provider, institution_name, external_id,
                       iban, card_last4, source_alias
                FROM finance.account_sources
                ORDER BY created_at ASC
                """,
            )

        sources_by_acct: dict[str, list[dict[str, Any]]] = {}
        for sr in src_rows:
            aid = str(sr["account_id"])
            raw_iban = str(sr["iban"]) if sr.get("iban") else None
            sources_by_acct.setdefault(aid, []).append(
                {
                    "id": str(sr["id"]),
                    "provider": str(sr["provider"]),
                    "institution_name": str(sr["institution_name"]),
                    "source_alias": str(sr.get("source_alias") or ""),
                    "iban": raw_iban,
                    "iban_masked": (
                        f"{raw_iban[:4]}…{raw_iban[-4:]}"
                        if raw_iban and len(raw_iban) >= 8
                        else None
                    ),
                    "card_last4": str(sr["card_last4"]) if sr.get("card_last4") else None,
                }
            )

        accounts_out: list[dict[str, Any]] = []
        for a in acct_rows:
            aid = str(a["id"])
            meta = dict(a.get("metadata") or {})
            merged_cards = [str(c) for c in (meta.get("merged_card_last4s") or []) if c]
            accounts_out.append(
                {
                    "id": aid,
                    "provider": str(a["provider"]),
                    "institution_name": str(a["institution_name"]),
                    "alias": str(a["alias"]),
                    "account_type": str(a["account_type"]),
                    "currency": str(a["currency"]).strip(),
                    "is_tracked": bool(a["is_tracked"]),
                    "tx_count": int(a["tx_count"] or 0),
                    "merged_card_last4s": merged_cards,
                    "sources": sources_by_acct.get(aid, []),
                }
            )

        suggestions = suggest_account_merges(accounts_out)
        # Strip raw IBANs before returning to templates (masked suffix only)
        for a in accounts_out:
            for s in a["sources"]:
                s.pop("iban", None)
        return {"accounts": accounts_out, "suggestions": suggestions}

    async def merge_accounts(
        self, source_account_id: UUID, target_account_id: UUID
    ) -> dict[str, Any]:
        """Atomically merge source_account_id into target_account_id (same currency).

        Routes all future syncs from source's provider/IBAN/card into target, moves unique
        transactions (deduplicating cross-source overlaps while preserving evidence links and
        classifications), migrates snapshots/brokerage events/rules, and removes source.
        """
        if source_account_id == target_account_id:
            raise ValueError("Source and target accounts must be different")

        async with self._pools.ingestor_conn() as conn, conn.transaction():
            rows = await _fetchall(
                conn,
                """
                SELECT id, provider, institution_name, external_id, alias,
                       account_type, currency, is_tracked, metadata
                FROM finance.accounts
                WHERE id = ANY(%s)
                FOR UPDATE
                """,
                ([source_account_id, target_account_id],),
            )
            by_id = {UUID(str(r["id"])): dict(r) for r in rows}
            if source_account_id not in by_id or target_account_id not in by_id:
                raise LookupError("One or both accounts were not found")

            src = by_id[source_account_id]
            tgt = by_id[target_account_id]
            if not src["is_tracked"] or not tgt["is_tracked"]:
                raise ValueError("Only tracked accounts can be merged")
            if str(src["currency"]).strip().upper() != str(tgt["currency"]).strip().upper():
                raise ValueError(
                    f"Cannot merge accounts with different currencies "
                    f"({src['currency']} vs {tgt['currency']})"
                )

            # Ensure source's own primary handle is present in account_sources before moving
            src_iban = normalize_iban(
                str((src.get("metadata") or {}).get("iban") or "") or str(src["external_id"])
            )
            src_card = extract_card_last4(
                external_id=str(src["external_id"]),
                alias=str(src["alias"]),
                account_type=str(src["account_type"]),
            )
            await conn.execute(
                """
                INSERT INTO finance.account_sources (
                    account_id, provider, institution_name, external_id,
                    iban, card_last4, source_alias
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (provider, institution_name, external_id) DO NOTHING
                """,
                (
                    source_account_id,
                    src["provider"],
                    src["institution_name"],
                    src["external_id"],
                    src_iban,
                    src_card,
                    src["alias"],
                ),
            )

            # Collect card_last4 suffixes from source for merged_card_last4s metadata
            src_card_rows = await _fetchall(
                conn,
                "SELECT card_last4 FROM finance.account_sources "
                "WHERE account_id = %s AND card_last4 IS NOT NULL",
                (source_account_id,),
            )
            card_suffixes = set(
                str(x) for x in ((tgt.get("metadata") or {}).get("merged_card_last4s") or []) if x
            )
            card_suffixes.update(
                str(x) for x in ((src.get("metadata") or {}).get("merged_card_last4s") or []) if x
            )
            card_suffixes.update(str(r["card_last4"]) for r in src_card_rows if r.get("card_last4"))
            if src_card:
                card_suffixes.add(src_card)

            # Move transactions with cross-source dedup
            tgt_txs = [
                dict(r)
                for r in await _fetchall(
                    conn,
                    """
                    SELECT t.id, t.booked_at, t.value_date, t.amount, t.currency,
                           t.counterparty_name, t.merchant_raw, t.description, t.dedup_key,
                           rp.provider AS source_provider,
                           EXISTS (
                               SELECT 1 FROM finance.transaction_allocations al
                               WHERE al.transaction_id = t.id
                           ) AS has_alloc
                    FROM finance.transactions t
                    LEFT JOIN finance.raw_payloads rp ON rp.id = t.raw_payload_id
                    WHERE t.account_id = %s
                    """,
                    (target_account_id,),
                )
            ]
            src_txs = [
                dict(r)
                for r in await _fetchall(
                    conn,
                    """
                    SELECT t.id, t.booked_at, t.value_date, t.amount, t.currency,
                           t.counterparty_name, t.merchant_raw, t.description, t.dedup_key,
                           rp.provider AS source_provider,
                           EXISTS (
                               SELECT 1 FROM finance.transaction_allocations al
                               WHERE al.transaction_id = t.id
                           ) AS has_alloc
                    FROM finance.transactions t
                    LEFT JOIN finance.raw_payloads rp ON rp.id = t.raw_payload_id
                    WHERE t.account_id = %s
                    ORDER BY t.booked_at ASC, t.id ASC
                    """,
                    (source_account_id,),
                )
            ]

            tgt_by_dedup = {str(r["dedup_key"]): idx for idx, r in enumerate(tgt_txs)}
            consumed: set[int] = set()
            moved_txs = 0
            deduped_txs = 0

            for stx in src_txs:
                sid = UUID(str(stx["id"]))
                match_idx: int | None = tgt_by_dedup.get(str(stx["dedup_key"]))
                if match_idx is None:
                    # Force cross-source comparison by treating merged accounts as distinct sources
                    probe = {
                        **stx,
                        "source_provider": f"merge_src:{stx.get('source_provider') or ''}",
                    }
                    match_idx = find_cross_source_duplicate(
                        probe, tgt_txs, consumed_indices=consumed, max_days=2
                    )

                if match_idx is not None:
                    consumed.add(match_idx)
                    keep_row = tgt_txs[match_idx]
                    keep_id = UUID(str(keep_row["id"]))
                    # Preserve any evidence_links from the duplicate onto the kept row
                    await conn.execute(
                        """
                        INSERT INTO finance.evidence_links (
                            transaction_id, evidence_key, source_account,
                            match_method, matched_at
                        )
                        SELECT %s, evidence_key, source_account,
                               match_method, matched_at
                        FROM finance.evidence_links
                        WHERE transaction_id = %s
                        ON CONFLICT (transaction_id, evidence_key) DO NOTHING
                        """,
                        (keep_id, sid),
                    )
                    # If target had no allocations yet but source did, preserve source's work!
                    if not keep_row["has_alloc"] and stx["has_alloc"]:
                        await conn.execute(
                            "UPDATE finance.transaction_allocations "
                            "SET transaction_id = %s WHERE transaction_id = %s",
                            (keep_id, sid),
                        )
                        await conn.execute(
                            "UPDATE finance.classification_audit "
                            "SET transaction_id = %s WHERE transaction_id = %s",
                            (keep_id, sid),
                        )
                        keep_row["has_alloc"] = True
                    else:
                        await conn.execute(
                            "DELETE FROM finance.transaction_allocations WHERE transaction_id = %s",
                            (sid,),
                        )
                        await conn.execute(
                            "DELETE FROM finance.classification_audit WHERE transaction_id = %s",
                            (sid,),
                        )
                    await conn.execute(
                        "DELETE FROM finance.evidence_links WHERE transaction_id = %s",
                        (sid,),
                    )
                    await conn.execute(
                        "UPDATE finance.brokerage_events "
                        "SET cash_transaction_id = %s WHERE cash_transaction_id = %s",
                        (keep_id, sid),
                    )
                    await conn.execute("DELETE FROM finance.transactions WHERE id = %s", (sid,))
                    deduped_txs += 1
                else:
                    await conn.execute(
                        "UPDATE finance.transactions SET account_id = %s WHERE id = %s",
                        (target_account_id, sid),
                    )
                    moved_txs += 1

            # Migrate snapshots, brokerage events, rules, counterparty refs, sync runs, & sources
            await conn.execute(
                """
                INSERT INTO finance.balance_snapshots (
                    captured_at, account_id, balance, available_balance, currency, source
                )
                SELECT captured_at, %s, balance, available_balance, currency, source
                FROM finance.balance_snapshots
                WHERE account_id = %s
                ON CONFLICT (captured_at, account_id, source) DO NOTHING
                """,
                (target_account_id, source_account_id),
            )
            await conn.execute(
                "DELETE FROM finance.balance_snapshots WHERE account_id = %s",
                (source_account_id,),
            )

            await conn.execute(
                """
                INSERT INTO finance.position_snapshots (
                    captured_at, account_id, security_key, isin, wkn, ticker, name,
                    quantity, unit_price, market_value, cost_basis, currency, source
                )
                SELECT captured_at, %s, security_key, isin, wkn, ticker, name,
                       quantity, unit_price, market_value, cost_basis, currency, source
                FROM finance.position_snapshots
                WHERE account_id = %s
                ON CONFLICT (captured_at, account_id, security_key, source) DO NOTHING
                """,
                (target_account_id, source_account_id),
            )
            await conn.execute(
                "DELETE FROM finance.position_snapshots WHERE account_id = %s",
                (source_account_id,),
            )

            # Move non-conflicting brokerage events (delete exact dedup_key duplicates)
            await conn.execute(
                """
                DELETE FROM finance.brokerage_events src_be
                WHERE src_be.account_id = %s
                  AND EXISTS (
                      SELECT 1 FROM finance.brokerage_events tgt_be
                      WHERE tgt_be.account_id = %s AND tgt_be.dedup_key = src_be.dedup_key
                  )
                """,
                (source_account_id, target_account_id),
            )
            await conn.execute(
                "UPDATE finance.brokerage_events SET account_id = %s WHERE account_id = %s",
                (target_account_id, source_account_id),
            )

            await conn.execute(
                "UPDATE finance.transaction_allocations "
                "SET counterparty_account_id = %s WHERE counterparty_account_id = %s",
                (target_account_id, source_account_id),
            )
            await conn.execute(
                "UPDATE finance.classification_rules SET account_id = %s WHERE account_id = %s",
                (target_account_id, source_account_id),
            )
            await conn.execute(
                "UPDATE finance.sync_runs SET account_id = %s WHERE account_id = %s",
                (target_account_id, source_account_id),
            )
            await conn.execute(
                """
                UPDATE finance.account_sources
                SET account_id = %s, updated_at = now()
                WHERE account_id = %s
                """,
                (target_account_id, source_account_id),
            )

            if card_suffixes:
                await conn.execute(
                    """
                    UPDATE finance.accounts
                    SET metadata = metadata || jsonb_build_object(
                        'merged_card_last4s', %s::jsonb
                    ),
                        updated_at = now()
                    WHERE id = %s
                    """,
                    (json.dumps(sorted(card_suffixes)), target_account_id),
                )

            await conn.execute(
                "DELETE FROM finance.accounts WHERE id = %s",
                (source_account_id,),
            )

        return {
            "source_alias": str(src["alias"]),
            "target_alias": str(tgt["alias"]),
            "moved_transactions": moved_txs,
            "deduplicated_transactions": deduped_txs,
        }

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
        """Idempotently ingest transactions (with cross-source dedup) and return inserted rows."""
        if not transactions:
            return []
        inserted: list[dict[str, Any]] = []
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            # Load existing transactions in [min_date - 3d, max_date + 3d] to detect cross-provider
            # duplicates when multiple connectors (e.g. Enable Banking + FinTS) feed one account.
            min_dt = min(tx.booked_at for tx in transactions) - timedelta(days=3)
            max_dt = max(tx.booked_at for tx in transactions) + timedelta(days=3)
            existing_pool = [
                dict(r)
                for r in await _fetchall(
                    conn,
                    """
                    SELECT t.id, t.booked_at, t.value_date, t.amount, t.currency,
                           t.counterparty_name, t.merchant_raw, t.description, t.dedup_key,
                           rp.provider AS source_provider
                    FROM finance.transactions t
                    LEFT JOIN finance.raw_payloads rp ON rp.id = t.raw_payload_id
                    WHERE t.account_id = %s
                      AND t.booked_at >= %s
                      AND t.booked_at <= %s
                    """,
                    (account_id, min_dt, max_dt),
                )
            ]
            existing_dedup_keys = {str(r["dedup_key"]) for r in existing_pool}
            consumed_indices: set[int] = set()

            for tx in transactions:
                if tx.dedup_key in existing_dedup_keys:
                    continue
                if existing_pool:
                    dup_idx = find_cross_source_duplicate(
                        {
                            "booked_at": tx.booked_at,
                            "value_date": tx.value_date,
                            "amount": tx.amount,
                            "currency": tx.currency,
                            "counterparty_name": tx.counterparty_name,
                            "merchant_raw": tx.merchant_raw,
                            "description": tx.description,
                            "source_provider": tx.provider,
                        },
                        existing_pool,
                        consumed_indices=consumed_indices,
                        max_days=2,
                    )
                    if dup_idx is not None:
                        consumed_indices.add(dup_idx)
                        continue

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
                    existing_dedup_keys.add(tx.dedup_key)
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
                unit_price = snap.unit_price
                market_value = snap.market_value
                if unit_price is None or market_value is None:
                    # Preserve last known live market price when a broker sync (e.g. Trade Republic
                    # WebSocket compactPortfolio) omits prices, so v_latest_positions never reverts
                    # open positions to cost-basis valuation.
                    prev = await _fetchone(
                        conn,
                        """
                        SELECT unit_price, market_value, quantity
                        FROM finance.position_snapshots
                        WHERE account_id = %s
                          AND security_key = %s
                          AND currency = %s
                          AND unit_price IS NOT NULL
                          AND unit_price > 0
                        ORDER BY captured_at DESC
                        LIMIT 1
                        """,
                        (account_id, snap.security_key, snap.currency),
                    )
                    if prev is not None and prev["unit_price"] is not None:
                        prev_px = Decimal(str(prev["unit_price"]))
                        if unit_price is None:
                            unit_price = prev_px
                        if market_value is None:
                            market_value = (snap.quantity * unit_price).quantize(
                                Decimal("0.0001"), rounding=ROUND_HALF_UP
                            )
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
                        unit_price,
                        market_value,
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
        allow_multi_tx: bool = False,
    ) -> bool:
        """Link evidence to a tx; deterministic matches keep only closest-date tx per account.

        Set ``allow_multi_tx=True`` for proven split-charge bundles (e.g. an Expedia package
        email whose exact-cent total equals the hotel charge + individual airline tickets).
        """
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            if match_method == "deterministic" and evidence_date is not None and not allow_multi_tx:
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

    async def get_unlinked_txs_for_gmail_backfill(
        self, *, limit: int = 25000
    ) -> list[dict[str, Any]]:
        """Return tracked non-transfer transactions lacking a Gmail link (newest -> oldest)."""
        capped = max(1, min(limit, 50000))
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT t.id, t.account_id, t.booked_at, t.value_date, t.amount, t.currency,
                       t.counterparty_name, t.merchant_raw, t.description
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE a.is_tracked = true
                  AND a.account_type <> 'brokerage'
                  AND t.amount <> 0
                  AND NOT EXISTS (
                      SELECT 1 FROM finance.evidence_links el
                      WHERE el.transaction_id = t.id AND el.evidence_key LIKE 'gmail:%%'
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM finance.transaction_allocations al
                      WHERE al.transaction_id = t.id
                        AND al.flow_type IN (
                            'transfer_internal',
                            'transfer_own_untracked',
                            'investment_flow',
                            'fee_tax'
                        )
                  )
                ORDER BY COALESCE(t.value_date, (t.booked_at AT TIME ZONE 'UTC')::date) DESC,
                         t.booked_at DESC,
                         t.id ASC
                LIMIT %s
                """,
                (capped,),
            )
        return [dict(r) for r in rows]

    async def get_travel_anchor_txs_for_gmail_backfill(
        self, *, limit: int = 5000
    ) -> list[dict[str, Any]]:
        """Return linked OTA/travel transactions to anchor exact-cent split airline bundles."""
        capped = max(1, min(limit, 10000))
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT t.id, t.account_id, t.booked_at, t.value_date, t.amount, t.currency,
                       t.counterparty_name, t.merchant_raw, t.description
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE a.is_tracked = true
                  AND a.account_type <> 'brokerage'
                  AND t.amount <> 0
                  AND EXISTS (
                      SELECT 1 FROM finance.evidence_links el
                      WHERE el.transaction_id = t.id AND el.evidence_key LIKE 'gmail:%%'
                  )
                  AND (
                      COALESCE(t.counterparty_name, '') || ' ' || COALESCE(t.description, '')
                      ~* (
                          '(expedia|booking\\.com|bkg\\s+booking|tui|opodo|edreams|'
                          || 'lastminute|check24|hotels\\.com|trip\\.com|lufthansa|'
                          || 'air\\s+france|eurowings|swiss|austrian|klm)'
                      )
                  )
                ORDER BY COALESCE(t.value_date, (t.booked_at AT TIME ZONE 'UTC')::date) DESC
                LIMIT %s
                """,
                (capped,),
            )
        return [dict(r) for r in rows]

    async def get_transaction_for_gmail_search(self, tx_id: UUID) -> dict[str, Any] | None:
        """Fetch a single transaction for on-demand Gmail receipt search from the UI."""
        async with self._pools.ingestor_conn() as conn:
            row = await _fetchone(
                conn,
                """
                SELECT t.id, t.account_id, t.booked_at, t.value_date, t.amount, t.currency,
                       t.counterparty_name, t.merchant_raw, t.description
                FROM finance.transactions t
                WHERE t.id = %s
                """,
                (tx_id,),
            )
        return dict(row) if row else None

    async def get_unlinked_amazon_order_txs(self, *, limit: int = 1200) -> list[dict[str, Any]]:
        """Return unclassified Amazon transactions carrying an Order ID without Gmail evidence."""
        capped = max(1, min(limit, 5000))
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT t.id, t.booked_at, t.value_date, t.amount, t.currency,
                       t.counterparty_name, t.description
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE a.is_tracked = true
                  AND NOT EXISTS (
                      SELECT 1 FROM finance.transaction_allocations al
                      WHERE al.transaction_id = t.id
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM finance.evidence_links el
                      WHERE el.transaction_id = t.id
                  )
                  AND (t.description ~* '(?:\\d{3}|D\\d{2})-\\d{7}-\\d{7}'
                       OR t.counterparty_name ~* '(?:\\d{3}|D\\d{2})-\\d{7}-\\d{7}')
                ORDER BY t.booked_at DESC, t.id ASC
                LIMIT %s
                """,
                (capped,),
            )
        return [dict(r) for r in rows]

    async def get_unlinked_amazon_card_txs(self, *, limit: int = 600) -> list[dict[str, Any]]:
        """Return unclassified Amazon outflows without Order ID and without linked evidence."""
        capped = max(1, min(limit, 3000))
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT t.id, t.booked_at, t.value_date, t.amount, t.currency,
                       t.counterparty_name, t.description
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE a.is_tracked = true
                  AND t.amount < 0
                  AND NOT EXISTS (
                      SELECT 1 FROM finance.transaction_allocations al
                      WHERE al.transaction_id = t.id
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM finance.evidence_links el
                      WHERE el.transaction_id = t.id
                  )
                  AND (t.counterparty_name ~* '(amazon|amzn)'
                       OR t.description ~* '(amazon|amzn)')
                  AND NOT (t.description ~* '(?:\\d{3}|D\\d{2})-\\d{7}-\\d{7}'
                           OR t.counterparty_name ~* '(?:\\d{3}|D\\d{2})-\\d{7}-\\d{7}')
                ORDER BY t.booked_at DESC, t.id ASC
                LIMIT %s
                """,
                (capped,),
            )
        return [dict(r) for r in rows]

    async def get_all_amazon_transactions(self, *, limit: int = 5000) -> list[dict[str, Any]]:
        """Return tracked Amazon transactions for Amazon GDPR CSV/ZIP evidence matching."""
        capped = max(1, min(limit, 10000))
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT t.id, t.booked_at, t.value_date, t.amount, t.currency,
                       t.counterparty_name, t.merchant_raw, t.description
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE a.is_tracked = true
                  AND (t.counterparty_name ~* '(amazon|amzn)'
                       OR t.description ~* '(amazon|amzn)')
                ORDER BY t.booked_at DESC, t.id ASC
                LIMIT %s
                """,
                (capped,),
            )
        return [dict(r) for r in rows]

    async def get_spending_analytics_inputs(self) -> dict[str, Any]:
        """Fetch tracked transactions, allocations, and categories for /spending analytics."""
        async with self._pools.ingestor_conn() as conn:
            categories = await _fetchall(
                conn,
                """
                WITH RECURSIVE cat_paths AS (
                    SELECT id, slug, name, parent_id, id AS root_id, name AS root_name,
                           slug AS root_slug, 0 AS depth
                    FROM finance.categories
                    WHERE parent_id IS NULL
                    UNION ALL
                    SELECT c.id, c.slug, c.name, c.parent_id, cp.root_id, cp.root_name,
                           cp.root_slug, cp.depth + 1
                    FROM finance.categories c
                    JOIN cat_paths cp ON c.parent_id = cp.id
                )
                SELECT id, slug, name, parent_id, root_id, root_name, root_slug, depth
                FROM cat_paths
                """,
            )
            allocations = await _fetchall(
                conn,
                """
                SELECT al.transaction_id, al.amount, al.flow_type, al.category_id,
                       t.booked_at, t.value_date, t.currency
                FROM finance.transaction_allocations al
                JOIN finance.transactions t ON t.id = al.transaction_id
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE a.is_tracked = true
                """,
            )
            unclassified = await _fetchall(
                conn,
                """
                SELECT t.id, t.booked_at, t.value_date, t.amount, t.currency,
                       t.counterparty_name, t.merchant_raw, t.description,
                       a.alias AS account_alias,
                       (SELECT COUNT(*) FROM finance.evidence_links el
                        WHERE el.transaction_id = t.id) AS evidence_count
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE a.is_tracked = true
                  AND NOT EXISTS (
                      SELECT 1 FROM finance.transaction_allocations al
                      WHERE al.transaction_id = t.id
                  )
                """,
            )
        return {
            "categories": [dict(r) for r in categories],
            "allocations": [dict(r) for r in allocations],
            "unclassified": [dict(r) for r in unclassified],
        }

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
                       COALESCE(tx.tx_count, 0) AS tx_count,
                       tx.min_date,
                       tx.max_date,
                       COALESCE(src.ibans, ARRAY[]::text[]) AS source_ibans,
                       COALESCE(src.card_last4s, ARRAY[]::text[])
                           || ARRAY(
                               SELECT jsonb_array_elements_text(
                                   COALESCE(a.metadata->'merged_card_last4s', '[]'::jsonb)
                               )
                           ) AS source_card_last4s
                FROM finance.accounts a
                LEFT JOIN (
                    SELECT account_id, COUNT(*) AS tx_count,
                           MIN(booked_at)::date AS min_date,
                           MAX(booked_at)::date AS max_date
                    FROM finance.transactions
                    GROUP BY account_id
                ) tx ON tx.account_id = a.id
                LEFT JOIN (
                    SELECT account_id,
                           ARRAY_AGG(DISTINCT iban) FILTER (WHERE iban IS NOT NULL) AS ibans,
                           ARRAY_AGG(DISTINCT card_last4)
                               FILTER (WHERE card_last4 IS NOT NULL) AS card_last4s
                    FROM finance.account_sources
                    GROUP BY account_id
                ) src ON src.account_id = a.id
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
                       rp.payload AS raw_payload,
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
                WHERE be.event_type IN (
                    'dividend', 'distribution', 'interest', 'vorabpauschale', 'tax_adjustment'
                )
                ORDER BY be.trade_date ASC, be.ingested_at ASC, be.id ASC
                """,
            )
        return [dict(r) for r in rows]

    async def list_brokerage_accounts(self) -> list[dict[str, Any]]:
        """List all tracked brokerage accounts for depot-transfer UI selectors."""
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT id, provider, institution_name, external_id, alias, currency
                FROM finance.accounts
                WHERE account_type = 'brokerage' AND is_tracked = TRUE
                ORDER BY alias ASC, provider ASC
                """,
            )
        return [dict(r) for r in rows]

    async def record_depot_transfer(
        self,
        *,
        source_account_id: UUID,
        target_account_id: UUID,
        transfer_date: date,
    ) -> dict[str, Any]:
        """Record a tax-neutral blanket Depotübertrag moving all open lots from source -> target.

        Computes open share quantities on ``source_account_id`` as of ``transfer_date`` (excluding
        any previously generated events for the same ``(source, target, transfer_date)`` so
        re-running is idempotent), writes ``transfer_out`` events on source, and pairs with either
        an existing broker ``transfer_in`` PDF on target (within [-2, +25] days) or creates a
        matching ``transfer_in`` on target.
        """
        from app.ledger.fifo import canonical_security_key, compute_fifo_ledger

        if source_account_id == target_account_id:
            raise ValueError("Source and target depots must be different accounts.")

        async with self._pools.ingestor_conn() as conn:
            src_row = await _fetchone(
                conn,
                "SELECT id, provider, external_id, alias, currency, account_type "
                "FROM finance.accounts WHERE id = %s",
                (source_account_id,),
            )
            tgt_row = await _fetchone(
                conn,
                "SELECT id, provider, external_id, alias, currency, account_type "
                "FROM finance.accounts WHERE id = %s",
                (target_account_id,),
            )
        if src_row is None or tgt_row is None:
            raise ValueError("Source or target depot account was not found.")

        dedup_prefix = (
            f"depot_transfer:{source_account_id}:{target_account_id}:{transfer_date.isoformat()}:"
        )

        # Fetch all brokerage events up to transfer_date + target transfer_ins within +25 days
        all_events = await self.get_fifo_brokerage_events()
        # Exclude events generated by a previous run of this exact depot transfer
        async with self._pools.ingestor_conn() as conn:
            existing_own = await _fetchall(
                conn,
                "SELECT id FROM finance.brokerage_events WHERE dedup_key LIKE %s",
                (dedup_prefix + "%",),
            )
        own_ids = {str(r["id"]) for r in existing_own}

        as_of_events = [
            ev
            for ev in all_events
            if str(ev["id"]) not in own_ids and ev["trade_date"] <= transfer_date
        ]

        # Pure share-count FIFO run (FX = 1.0 suffices to compute exact open share quantities)
        report = compute_fifo_ledger(
            as_of_events,
            fx_lookup=lambda _ccy, dt: (Decimal("1"), dt),
        )
        src_open = [
            op
            for op in report.open_positions
            if op.account_id == str(source_account_id) and op.open_qty > Decimal("0.0001")
        ]
        if not src_open:
            return {
                "transferred_securities": 0,
                "paired_existing_ins": 0,
                "created_events": 0,
                "source_alias": str(src_row["alias"]),
                "target_alias": str(tgt_row["alias"]),
            }

        # Index independent broker transfer_in events already present on target_account_id
        # (e.g. a real comdirect DEPOTUEBERTRAG PDF dated a few days later).
        target_existing_ins: list[tuple[str, Decimal, date]] = []
        for ev in all_events:
            if str(ev["id"]) in own_ids:
                continue
            if str(ev["account_id"]) != str(target_account_id):
                continue
            if str(ev.get("event_type") or "") != "transfer_in":
                continue
            ev_dt: date = ev["trade_date"]
            diff = (ev_dt - transfer_date).days
            if -2 <= diff <= 25 and ev.get("quantity") is not None:
                sec_k = canonical_security_key(
                    str(ev.get("isin") or ev.get("ticker") or ev.get("name") or "")
                )
                target_existing_ins.append((sec_k, Decimal(str(ev["quantity"])), ev_dt))

        out_events: list[CanonicalBrokerageEvent] = []
        in_events: list[CanonicalBrokerageEvent] = []
        paired_existing = 0

        for op in src_open:
            sec_k = op.security_key
            is_isin = len(sec_k) == 12 and sec_k[:2].isalpha() and sec_k.isalnum()
            qty = op.open_qty
            ccy = op.currency or str(src_row["currency"] or "EUR")
            base_payload = {
                "transfer_kind": "depot_transfer",
                "source": "depot_transfer_ui",
                "source_account_id": str(source_account_id),
                "target_account_id": str(target_account_id),
                "transfer_date": transfer_date.isoformat(),
            }
            out_events.append(
                CanonicalBrokerageEvent(
                    provider=str(src_row["provider"]),
                    account_external_id=str(src_row["external_id"]),
                    event_type=BrokerageEventType.TRANSFER_OUT,
                    isin=sec_k if is_isin else None,
                    ticker=None if is_isin else sec_k,
                    name=op.security_name,
                    quantity=qty,
                    trade_currency=ccy,
                    settlement_currency=ccy,
                    trade_date=transfer_date,
                    settlement_date=transfer_date,
                    tax_year=transfer_date.year,
                    dedup_key=f"{dedup_prefix}{sec_k}:out",
                    raw_external_id=f"{dedup_prefix}{sec_k}:out",
                    raw_payload={**base_payload, "direction": "out"},
                )
            )

            # Check whether target already has a matching broker transfer_in PDF for this security
            matched_idx: int | None = None
            for idx, (t_sec, t_qty, _t_dt) in enumerate(target_existing_ins):
                if t_sec == sec_k and abs(t_qty - qty) <= Decimal("0.0001"):
                    matched_idx = idx
                    break
            if matched_idx is not None:
                target_existing_ins.pop(matched_idx)
                paired_existing += 1
                continue

            in_events.append(
                CanonicalBrokerageEvent(
                    provider=str(tgt_row["provider"]),
                    account_external_id=str(tgt_row["external_id"]),
                    event_type=BrokerageEventType.TRANSFER_IN,
                    isin=sec_k if is_isin else None,
                    ticker=None if is_isin else sec_k,
                    name=op.security_name,
                    quantity=qty,
                    trade_currency=ccy,
                    settlement_currency=ccy,
                    trade_date=transfer_date,
                    settlement_date=transfer_date,
                    tax_year=transfer_date.year,
                    dedup_key=f"{dedup_prefix}{sec_k}:in",
                    raw_external_id=f"{dedup_prefix}{sec_k}:in",
                    raw_payload={**base_payload, "direction": "in"},
                )
            )

        created = 0
        if out_events:
            created += await self.insert_brokerage_events(
                source_account_id, out_events, replace_on_conflict=True
            )
        if in_events:
            created += await self.insert_brokerage_events(
                target_account_id, in_events, replace_on_conflict=True
            )
        return {
            "transferred_securities": len(src_open),
            "paired_existing_ins": paired_existing,
            "created_events": created,
            "source_alias": str(src_row["alias"]),
            "target_alias": str(tgt_row["alias"]),
        }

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

    async def search_transactions(
        self,
        *,
        query: str | None = None,
        account_id: UUID | None = None,
        trip_id: UUID | None = None,
        category_id: UUID | None = None,
        category_direct: bool = False,
        uncategorized: bool = False,
        flow_type: str | None = None,
        direction: str | None = None,
        classified: str | None = None,
        channel: str | None = None,
        date_from: date | None = None,
        date_to: date | None = None,
        sort_by: str = "date",
        sort_dir: str = "desc",
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Server-side filtered, sorted & paginated transaction explorer for the Ingress UI."""
        order_sql = _TX_SORT_ORDER_SQL.get(
            (sort_by, sort_dir), _TX_SORT_ORDER_SQL[("date", "desc")]
        )
        pattern = f"%{query}%" if query else None
        async with self._pools.ingestor_conn() as conn:
            cat_filter_ids: list[UUID] | None = None
            if category_id is not None:
                if category_direct:
                    cat_filter_ids = [category_id]
                else:
                    desc_rows = await _fetchall(
                        conn,
                        """
                        WITH RECURSIVE subcats AS (
                            SELECT id FROM finance.categories WHERE id = %s
                            UNION ALL
                            SELECT c.id FROM finance.categories c
                            JOIN subcats s ON c.parent_id = s.id
                        )
                        SELECT id FROM subcats
                        """,
                        (category_id,),
                    )
                    cat_filter_ids = [UUID(str(r["id"])) for r in desc_rows] or [category_id]

            filter_params: tuple[Any, ...] = (
                pattern,
                pattern,
                pattern,
                pattern,
                account_id,
                account_id,
                trip_id,
                trip_id,
                cat_filter_ids,
                cat_filter_ids,
                uncategorized,
                flow_type,
                flow_type,
                flow_type,
                flow_type,
                direction,
                direction,
                direction,
                classified,
                classified,
                classified,
                channel,
                channel,
                date_from,
                date_from,
                date_to,
                date_to,
            )
            summary_rows = await _fetchall(
                conn,
                sql.SQL(
                    """
                WITH matched AS (
                    SELECT t.id, t.currency, t.amount
                    FROM finance.transactions t
                    JOIN finance.accounts a ON a.id = t.account_id
                    WHERE (%s::text IS NULL OR COALESCE(t.counterparty_name, '') ILIKE %s
                           OR COALESCE(t.description, '') ILIKE %s
                           OR COALESCE(t.merchant_raw, '') ILIKE %s)
                      AND (%s::uuid IS NULL OR t.account_id = %s)
                      AND (%s::uuid IS NULL OR EXISTS (
                           SELECT 1 FROM finance.transaction_allocations al
                           WHERE al.transaction_id = t.id AND al.trip_id = %s
                      ))
                      AND (%s::uuid[] IS NULL OR EXISTS (
                           SELECT 1 FROM finance.transaction_allocations al
                           WHERE al.transaction_id = t.id AND al.category_id = ANY(%s::uuid[])
                      ))
                      AND (NOT %s::boolean OR EXISTS (
                           SELECT 1 FROM finance.transaction_allocations al
                           WHERE al.transaction_id = t.id AND al.category_id IS NULL
                      ))
                      AND (%s::text IS NULL
                           OR (%s = 'real' AND EXISTS (
                               SELECT 1 FROM finance.transaction_allocations al
                               WHERE al.transaction_id = t.id
                                 AND al.flow_type IN (
                                     'income', 'expense', 'fee_tax', 'refund_offset'
                                 )
                           ))
                           OR (%s = 'spending' AND EXISTS (
                               SELECT 1 FROM finance.transaction_allocations al
                               WHERE al.transaction_id = t.id
                                 AND al.flow_type IN (
                                     'expense', 'fee_tax', 'refund_offset'
                                 )
                           ))
                           OR EXISTS (
                               SELECT 1 FROM finance.transaction_allocations al
                               WHERE al.transaction_id = t.id AND al.flow_type = %s
                           ))
                      AND (%s::text IS NULL
                           OR (%s = 'in' AND t.amount > 0)
                           OR (%s = 'out' AND t.amount < 0))
                      AND (%s::text IS NULL
                           OR (%s = 'yes' AND EXISTS (
                               SELECT 1 FROM finance.transaction_allocations al
                               WHERE al.transaction_id = t.id
                           ))
                           OR (%s = 'no' AND NOT EXISTS (
                               SELECT 1 FROM finance.transaction_allocations al
                               WHERE al.transaction_id = t.id
                           )))
                      AND (%s::text IS NULL OR ({channel_expr}) = %s)
                      AND (%s::date IS NULL OR COALESCE(
                           t.value_date, (t.booked_at AT TIME ZONE 'UTC')::date
                      ) >= %s)
                      AND (%s::date IS NULL OR COALESCE(
                           t.value_date, (t.booked_at AT TIME ZONE 'UTC')::date
                      ) <= %s)
                )
                SELECT
                    m.currency,
                    COUNT(DISTINCT m.id) AS cnt,
                    COUNT(DISTINCT m.id) FILTER (WHERE al.id IS NULL) AS unclassified_cnt,
                    COUNT(DISTINCT m.id) FILTER (
                        WHERE al.flow_type IN ('transfer_internal', 'transfer_own_untracked')
                    ) AS transfers_cnt,
                    COUNT(DISTINCT m.id) FILTER (
                        WHERE al.flow_type = 'investment_flow'
                    ) AS investments_cnt,
                    COALESCE(SUM(al.amount) FILTER (WHERE al.flow_type = 'income'), 0)
                        AS real_income,
                    COALESCE(
                        SUM(al.amount) FILTER (
                            WHERE al.flow_type IN ('expense', 'fee_tax', 'refund_offset')
                        ),
                        0
                    ) AS real_spending,
                    COALESCE(
                        SUM(al.amount) FILTER (WHERE al.flow_type = 'investment_flow'),
                        0
                    ) AS investments_net,
                    COALESCE(SUM(m.amount) FILTER (WHERE al.id IS NULL), 0) AS unclassified_net
                FROM matched m
                LEFT JOIN finance.transaction_allocations al ON al.transaction_id = m.id
                GROUP BY m.currency
                ORDER BY COUNT(DISTINCT m.id) DESC
                """
                ).format(channel_expr=sql.SQL(TX_CHANNEL_SQL)),
                filter_params,
            )
            items = await _fetchall(
                conn,
                sql.SQL(
                    """
                SELECT t.id, t.account_id, t.booked_at, t.value_date, t.amount, t.currency,
                       t.status, t.counterparty_name, t.description, t.merchant_raw,
                       a.alias AS account_alias, a.provider AS account_provider,
                       ({channel_expr}) AS channel,
                       COALESCE(
                           (SELECT array_agg(DISTINCT COALESCE(c.name, al.flow_type))
                            FROM finance.transaction_allocations al
                            LEFT JOIN finance.categories c ON c.id = al.category_id
                            WHERE al.transaction_id = t.id),
                           ARRAY[]::text[]
                       ) AS category_labels,
                       COALESCE(
                           (SELECT json_agg(DISTINCT jsonb_build_object(
                                'id', tr.id::text, 'name', tr.name, 'slug', tr.slug
                            ))
                            FROM finance.transaction_allocations al
                            JOIN finance.trips tr ON tr.id = al.trip_id
                            WHERE al.transaction_id = t.id),
                           '[]'::json
                       ) AS trip_badges,
                       (SELECT COUNT(*) FROM finance.transaction_allocations al
                        WHERE al.transaction_id = t.id) AS allocation_count,
                       (SELECT COUNT(*) FROM finance.evidence_links el
                        WHERE el.transaction_id = t.id) AS evidence_count
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE (%s::text IS NULL OR COALESCE(t.counterparty_name, '') ILIKE %s
                       OR COALESCE(t.description, '') ILIKE %s
                       OR COALESCE(t.merchant_raw, '') ILIKE %s)
                  AND (%s::uuid IS NULL OR t.account_id = %s)
                  AND (%s::uuid IS NULL OR EXISTS (
                       SELECT 1 FROM finance.transaction_allocations al
                       WHERE al.transaction_id = t.id AND al.trip_id = %s
                  ))
                  AND (%s::uuid[] IS NULL OR EXISTS (
                       SELECT 1 FROM finance.transaction_allocations al
                       WHERE al.transaction_id = t.id AND al.category_id = ANY(%s::uuid[])
                  ))
                  AND (NOT %s::boolean OR EXISTS (
                       SELECT 1 FROM finance.transaction_allocations al
                       WHERE al.transaction_id = t.id AND al.category_id IS NULL
                  ))
                  AND (%s::text IS NULL
                       OR (%s = 'real' AND EXISTS (
                           SELECT 1 FROM finance.transaction_allocations al
                           WHERE al.transaction_id = t.id
                             AND al.flow_type IN (
                                 'income', 'expense', 'fee_tax', 'refund_offset'
                             )
                       ))
                       OR (%s = 'spending' AND EXISTS (
                           SELECT 1 FROM finance.transaction_allocations al
                           WHERE al.transaction_id = t.id
                             AND al.flow_type IN (
                                 'expense', 'fee_tax', 'refund_offset'
                             )
                       ))
                       OR EXISTS (
                           SELECT 1 FROM finance.transaction_allocations al
                           WHERE al.transaction_id = t.id AND al.flow_type = %s
                       ))
                  AND (%s::text IS NULL
                       OR (%s = 'in' AND t.amount > 0)
                       OR (%s = 'out' AND t.amount < 0))
                  AND (%s::text IS NULL
                       OR (%s = 'yes' AND EXISTS (
                           SELECT 1 FROM finance.transaction_allocations al
                           WHERE al.transaction_id = t.id
                       ))
                       OR (%s = 'no' AND NOT EXISTS (
                           SELECT 1 FROM finance.transaction_allocations al
                           WHERE al.transaction_id = t.id
                       )))
                  AND (%s::text IS NULL OR ({channel_expr}) = %s)
                  AND (%s::date IS NULL OR COALESCE(
                       t.value_date, (t.booked_at AT TIME ZONE 'UTC')::date
                  ) >= %s)
                  AND (%s::date IS NULL OR COALESCE(
                       t.value_date, (t.booked_at AT TIME ZONE 'UTC')::date
                  ) <= %s)
                ORDER BY {order_by}
                LIMIT %s OFFSET %s
                """
                ).format(
                    channel_expr=sql.SQL(TX_CHANNEL_SQL),
                    order_by=sql.SQL(order_sql),
                ),
                (*filter_params, limit, offset),
            )
            accounts = await _fetchall(
                conn,
                """
                SELECT a.id, a.alias, a.provider, a.account_type, COUNT(t.id) AS tx_count
                FROM finance.accounts a
                LEFT JOIN finance.transactions t ON t.account_id = a.id
                GROUP BY a.id
                HAVING COUNT(t.id) > 0
                ORDER BY a.alias ASC
                """,
            )
            trips = await _fetchall(
                conn,
                """
                SELECT id, slug, name, start_date, end_date
                FROM finance.trips
                WHERE is_archived = false
                ORDER BY start_date DESC, name ASC
                """,
            )
            categories = await _fetchall(
                conn,
                """
                SELECT id, slug, name, full_path
                FROM finance.v_category_paths
                ORDER BY full_path ASC
                """,
            )

        total_count = sum(int(r["cnt"]) for r in summary_rows)
        total_unclassified = sum(int(r["unclassified_cnt"]) for r in summary_rows)
        total_transfers = sum(int(r["transfers_cnt"]) for r in summary_rows)
        total_investments = sum(int(r["investments_cnt"]) for r in summary_rows)
        currency_summary = []
        for r in summary_rows:
            real_inc = Decimal(str(r["real_income"]))
            real_spend = Decimal(str(r["real_spending"]))
            inv_net = Decimal(str(r["investments_net"]))
            unc_net = Decimal(str(r["unclassified_net"]))
            currency_summary.append(
                {
                    "currency": str(r["currency"]).strip(),
                    "count": int(r["cnt"]),
                    "unclassified_count": int(r["unclassified_cnt"]),
                    "transfers_count": int(r["transfers_cnt"]),
                    "investments_count": int(r["investments_cnt"]),
                    "real_income": real_inc,
                    "real_spending": real_spend,
                    "real_net": real_inc + real_spend,
                    "investments_net": inv_net,
                    "unclassified_net": unc_net,
                }
            )
        return {
            "items": [dict(r) for r in items],
            "total_count": total_count,
            "total_unclassified": total_unclassified,
            "total_transfers": total_transfers,
            "total_investments": total_investments,
            "currency_summary": currency_summary,
            "accounts": [dict(r) for r in accounts],
            "trips": [dict(r) for r in trips],
            "categories": [dict(r) for r in categories],
        }

    async def get_trips_and_spending_for_ui(
        self,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
        """Fetch active trips, trip-linked allocations, and vacation category presence."""
        async with self._pools.ingestor_conn() as conn:
            trips = await _fetchall(
                conn,
                """
                SELECT id, slug, name, start_date, end_date, destination, country, region,
                       trip_type, travelers_count, tags, notes, is_archived, metadata
                FROM finance.trips
                WHERE is_archived = false
                ORDER BY start_date DESC, name ASC
                """,
            )
            allocs = await _fetchall(
                conn,
                """
                SELECT trip_id, trip_slug, trip_name, start_date, end_date, duration_days,
                       trip_year, payment_year, destination, country, region, trip_type,
                       travelers_count, trip_tags, transaction_id, booked_at, account_id,
                       account_alias, counterparty_name, description, currency,
                       allocation_id, amount, flow_type, category_id, category_name,
                       category_path, allocation_tags, allocation_note
                FROM finance.v_trip_spending
                ORDER BY booked_at DESC
                """,
            )
            vac_cat = await _fetchone(
                conn,
                "SELECT id FROM finance.categories WHERE slug = 'vacation' AND is_archived = false",
            )
        return [dict(r) for r in trips], [dict(r) for r in allocs], (vac_cat is not None)

    async def upsert_trip_ui(self, req: TripUpsertRequest) -> dict[str, Any]:
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            row = await _fetchone(
                conn,
                """
                INSERT INTO finance.trips (
                    slug, name, start_date, end_date, destination, country, region,
                    trip_type, travelers_count, tags, notes, metadata
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (slug) DO UPDATE SET
                    name = EXCLUDED.name,
                    start_date = EXCLUDED.start_date,
                    end_date = EXCLUDED.end_date,
                    destination = EXCLUDED.destination,
                    country = EXCLUDED.country,
                    region = EXCLUDED.region,
                    trip_type = EXCLUDED.trip_type,
                    travelers_count = EXCLUDED.travelers_count,
                    tags = EXCLUDED.tags,
                    notes = EXCLUDED.notes,
                    metadata = EXCLUDED.metadata,
                    is_archived = false,
                    updated_at = now()
                RETURNING id, slug, name, start_date, end_date, destination, country, region,
                          trip_type, travelers_count, tags, notes, is_archived, metadata
                """,
                (
                    req.slug,
                    req.name,
                    req.start_date,
                    req.end_date,
                    req.destination,
                    req.country,
                    req.region,
                    req.trip_type,
                    req.travelers_count,
                    req.tags,
                    req.notes,
                    Jsonb(req.metadata),
                ),
            )
            assert row is not None
            return _serialize_row(dict(row))

    async def archive_trip_ui(self, trip_id: UUID) -> bool:
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            row = await _fetchone(
                conn,
                "UPDATE finance.trips SET is_archived = true, updated_at = now() "
                "WHERE id = %s RETURNING id",
                (trip_id,),
            )
            return row is not None

    async def seed_vacation_categories(self) -> int:
        """Idempotently create the starter Vacation parent + subcategory tree."""
        subs = [
            ("vacation_flights_rail", "Flights & Rail"),
            ("vacation_lodging", "Lodging & Rentals"),
            ("vacation_food_dining", "Food & Dining"),
            ("vacation_activities", "Activities & Day Trips"),
            ("vacation_local_transport", "Local Transport & Car"),
            ("vacation_souvenirs_shopping", "Souvenirs & Shopping"),
            ("vacation_insurance_fees", "Insurance, Visa & Fees"),
        ]
        created = 0
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            parent = await _fetchone(
                conn,
                """
                INSERT INTO finance.categories (slug, name, parent_id, default_flow_type)
                VALUES ('vacation', 'Vacation & Travel', NULL, 'expense')
                ON CONFLICT (slug) DO UPDATE SET is_archived = false, updated_at = now()
                RETURNING id
                """,
            )
            assert parent is not None
            parent_id = parent["id"]
            for slug, name in subs:
                res = await conn.execute(
                    """
                    INSERT INTO finance.categories (slug, name, parent_id, default_flow_type)
                    VALUES (%s, %s, %s, 'expense')
                    ON CONFLICT (slug) DO NOTHING
                    """,
                    (slug, name, parent_id),
                )
                created += res.rowcount or 0
        return created

    async def seed_starter_categories_and_rules(self) -> dict[str, int]:
        """Idempotently seed generic German/EU starter categories and built-in accounting rules."""
        cats_created = 0
        rules_created = 0
        slug_to_id: dict[str, UUID] = {}
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            for slug, name, parent_slug, default_flow in STARTER_CATEGORIES:
                parent_id = slug_to_id.get(parent_slug) if parent_slug else None
                existing = await _fetchone(
                    conn, "SELECT id FROM finance.categories WHERE slug = %s", (slug,)
                )
                if existing is not None:
                    slug_to_id[slug] = UUID(str(existing["id"]))
                    continue
                row = await _fetchone(
                    conn,
                    """
                    INSERT INTO finance.categories (slug, name, parent_id, default_flow_type)
                    VALUES (%s, %s, %s, %s)
                    RETURNING id
                    """,
                    (slug, name, parent_id, default_flow),
                )
                assert row is not None
                slug_to_id[slug] = UUID(str(row["id"]))
                cats_created += 1

            for r in STARTER_RULES:
                cat_slug = r.get("category_slug")
                cat_id = slug_to_id.get(str(cat_slug)) if cat_slug else None
                res = await conn.execute(
                    """
                    INSERT INTO finance.classification_rules (
                        slug, name, priority, enabled, is_builtin, provider, account_type,
                        direction, counterparty_regex, description_regex, full_text_regex,
                        flow_type, category_id, tags, note
                    ) VALUES (%s, %s, %s, true, true, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (slug) DO UPDATE SET
                        name = EXCLUDED.name,
                        priority = EXCLUDED.priority,
                        provider = EXCLUDED.provider,
                        account_type = EXCLUDED.account_type,
                        direction = EXCLUDED.direction,
                        counterparty_regex = EXCLUDED.counterparty_regex,
                        description_regex = EXCLUDED.description_regex,
                        full_text_regex = EXCLUDED.full_text_regex,
                        flow_type = EXCLUDED.flow_type,
                        category_id = EXCLUDED.category_id,
                        tags = EXCLUDED.tags,
                        note = EXCLUDED.note,
                        updated_at = now()
                    WHERE finance.classification_rules.is_builtin = true
                    """,
                    (
                        r["slug"],
                        r["name"],
                        int(r["priority"]),
                        r.get("provider"),
                        r.get("account_type"),
                        r.get("direction", "any"),
                        r.get("counterparty_regex"),
                        r.get("description_regex"),
                        r.get("full_text_regex"),
                        r["flow_type"],
                        cat_id,
                        list(r.get("tags") or []),
                        r.get("note"),
                    ),
                )
                rules_created += res.rowcount or 0
        return {"categories_created": cats_created, "rules_created": rules_created}

    async def list_rules_ui(self) -> list[dict[str, Any]]:
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT r.id, r.slug, r.name, r.priority, r.enabled, r.is_builtin,
                       r.account_id, a.alias AS account_alias, r.provider, r.account_type,
                       r.direction, r.currency, r.min_amount, r.max_amount,
                       r.counterparty_regex, r.description_regex, r.full_text_regex,
                       r.flow_type, r.category_id, c.name AS category_name,
                       c.slug AS category_slug, r.tags, r.note
                FROM finance.classification_rules r
                LEFT JOIN finance.accounts a ON a.id = r.account_id
                LEFT JOIN finance.categories c ON c.id = r.category_id
                ORDER BY r.priority ASC, r.slug ASC
                """,
            )
        return [dict(r) for r in rows]

    async def list_categories_ui(self) -> list[dict[str, Any]]:
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT cp.id, cp.slug, cp.name, cp.parent_id, cp.default_flow_type,
                       cp.full_path, cp.slug_path
                FROM finance.v_category_paths cp
                WHERE cp.is_archived = false
                ORDER BY cp.full_path ASC
                """,
            )
        return [dict(r) for r in rows]

    async def upsert_rule_ui(self, req: ClassificationRuleUpsertRequest) -> dict[str, Any]:
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            row = await _fetchone(
                conn,
                """
                INSERT INTO finance.classification_rules (
                    slug, name, priority, enabled, is_builtin, account_id, provider,
                    account_type, direction, currency, min_amount, max_amount,
                    counterparty_regex, description_regex, full_text_regex,
                    flow_type, category_id, tags, note
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                )
                ON CONFLICT (slug) DO UPDATE SET
                    name = EXCLUDED.name,
                    priority = EXCLUDED.priority,
                    enabled = EXCLUDED.enabled,
                    account_id = EXCLUDED.account_id,
                    provider = EXCLUDED.provider,
                    account_type = EXCLUDED.account_type,
                    direction = EXCLUDED.direction,
                    currency = EXCLUDED.currency,
                    min_amount = EXCLUDED.min_amount,
                    max_amount = EXCLUDED.max_amount,
                    counterparty_regex = EXCLUDED.counterparty_regex,
                    description_regex = EXCLUDED.description_regex,
                    full_text_regex = EXCLUDED.full_text_regex,
                    flow_type = EXCLUDED.flow_type,
                    category_id = EXCLUDED.category_id,
                    tags = EXCLUDED.tags,
                    note = EXCLUDED.note,
                    updated_at = now()
                RETURNING id, slug, name, priority, enabled
                """,
                (
                    req.slug,
                    req.name,
                    req.priority,
                    req.enabled,
                    req.is_builtin,
                    req.account_id,
                    req.provider,
                    req.account_type.value if req.account_type else None,
                    req.direction,
                    req.currency,
                    req.min_amount,
                    req.max_amount,
                    req.counterparty_regex,
                    req.description_regex,
                    req.full_text_regex,
                    req.flow_type.value,
                    req.category_id,
                    req.tags,
                    req.note,
                ),
            )
            assert row is not None
            return _serialize_row(dict(row))

    async def toggle_rule_ui(self, rule_id: UUID) -> bool:
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            row = await _fetchone(
                conn,
                "UPDATE finance.classification_rules SET enabled = NOT enabled, updated_at = now() "
                "WHERE id = %s RETURNING id",
                (rule_id,),
            )
            return row is not None

    async def delete_rule_ui(self, rule_id: UUID) -> bool:
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            row = await _fetchone(
                conn,
                "DELETE FROM finance.classification_rules WHERE id = %s RETURNING id",
                (rule_id,),
            )
            return row is not None

    async def list_non_eur_tx_currencies(self) -> list[str]:
        """Return supported Bundesbank non-EUR currencies in transactions (always incl. USD)."""
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT DISTINCT upper(trim(currency)) AS ccy
                FROM finance.transactions
                WHERE upper(trim(currency)) <> 'EUR'
                """,
            )
        ccys = {"USD"}
        for r in rows:
            c = str(r.get("ccy") or "").strip().upper()
            if c in SUPPORTED_FX_CURRENCIES:
                ccys.add(c)
        return sorted(ccys)

    async def list_untracked_own_accounts_ui(self) -> list[dict[str, Any]]:
        """List untracked own accounts with masked IBANs from ingestor-only account_sources."""
        async with self._pools.ingestor_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT a.id, a.alias, a.institution_name, a.currency,
                       s.iban,
                       (
                           SELECT COUNT(DISTINCT al.transaction_id)
                           FROM finance.transaction_allocations al
                           WHERE al.counterparty_account_id = a.id
                       ) AS matched_tx_count
                FROM finance.accounts a
                JOIN finance.account_sources s
                  ON s.account_id = a.id AND s.iban IS NOT NULL
                WHERE a.is_tracked = false AND a.is_active = true
                ORDER BY a.alias ASC
                """,
            )
        out: list[dict[str, Any]] = []
        for r in rows:
            iban = str(r.get("iban") or "").strip().upper()
            masked = f"{iban[:6]}…{iban[-4:]}" if len(iban) >= 12 else iban
            out.append(
                {
                    "id": str(r["id"]),
                    "alias": str(r["alias"]),
                    "institution_name": str(r.get("institution_name") or ""),
                    "currency": str(r.get("currency") or "EUR"),
                    "iban_masked": masked,
                    "iban_last4": iban[-4:] if len(iban) >= 4 else iban,
                    "matched_tx_count": int(r.get("matched_tx_count") or 0),
                }
            )
        return out

    async def suggest_untracked_own_ibans_ui(self, *, limit: int = 12) -> list[dict[str, Any]]:
        """Auto-suggest unregistered own/household IBANs from unclassified txs (ingestor-only)."""
        async with self._pools.ingestor_conn() as conn:
            known_rows = await _fetchall(
                conn,
                """
                SELECT iban FROM finance.account_sources WHERE iban IS NOT NULL
                UNION
                SELECT external_id AS iban
                FROM finance.accounts
                WHERE external_id ~ '^[A-Z]{2}[0-9]{2}'
                """,
            )
            known_ibans = {
                str(r["iban"]).replace(" ", "").upper() for r in known_rows if r.get("iban")
            }

            seed_rows = await _fetchall(
                conn,
                """
                SELECT t.counterparty_name
                FROM finance.transaction_allocations al
                JOIN finance.transactions t ON t.id = al.transaction_id
                WHERE al.flow_type = 'transfer_internal'
                  AND al.tags @> ARRAY['internal_transfer']
                  AND t.counterparty_name IS NOT NULL
                UNION ALL
                SELECT t.counterparty_name
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE a.is_tracked = true
                  AND t.counterparty_name IS NOT NULL
                  AND t.counterparty_iban IS NOT NULL
                  AND upper(replace(t.counterparty_iban, ' ', '')) IN (
                      SELECT upper(replace(s.iban, ' ', ''))
                      FROM finance.account_sources s
                      JOIN finance.accounts ta ON ta.id = s.account_id
                      WHERE ta.is_tracked = true AND s.iban IS NOT NULL
                  )
                """,
            )
            holder_seed_names = [
                str(r["counterparty_name"]) for r in seed_rows if r.get("counterparty_name")
            ]

            grp_rows = await _fetchall(
                conn,
                """
                SELECT upper(replace(t.counterparty_iban, ' ', '')) AS iban,
                       COUNT(*) AS tx_count,
                       MIN(t.booked_at)::date AS first_date,
                       MAX(t.booked_at)::date AS last_date,
                       SUM(ABS(t.amount)) AS gross_amount,
                       array_agg(DISTINCT t.counterparty_name)
                           FILTER (WHERE t.counterparty_name IS NOT NULL) AS counterparty_names,
                       (array_agg(COALESCE(t.description, '') ORDER BY t.booked_at DESC))[1:5]
                           AS sample_descriptions
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE a.is_tracked = true
                  AND t.counterparty_iban IS NOT NULL
                  AND NOT EXISTS (
                      SELECT 1 FROM finance.transaction_allocations al
                      WHERE al.transaction_id = t.id
                  )
                GROUP BY 1
                """,
            )

        return suggest_untracked_own_ibans(
            holder_seed_names=holder_seed_names,
            unclassified_iban_groups=[dict(r) for r in grp_rows],
            known_ibans=known_ibans,
            bank_resolver=resolve_bank_name_from_iban,
            limit=limit,
        )

    async def upsert_untracked_own_iban_ui(
        self,
        *,
        alias: str,
        iban: str,
        institution_name: str = "",
    ) -> dict[str, Any]:
        """Register an untracked own IBAN (ingestor-only) for Stage 1d static transfer matching."""
        clean_alias = alias.strip()[:80]
        if not clean_alias:
            raise ValueError("Account name / alias is required.")
        norm_iban = normalize_iban(iban)
        if not norm_iban or not re.match(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$", norm_iban):
            raise ValueError("Invalid IBAN format (expected e.g. DE00100000001234567890).")
        inst = institution_name.strip()[:80] or "Untracked Own Account"
        slug = re.sub(r"[^a-z0-9]+", "_", clean_alias.lower()).strip("_")[:48] or "own_iban"
        ext_id = f"untracked_iban:{norm_iban[-8:].lower()}:{slug}"

        async with self._pools.ingestor_conn() as conn, conn.transaction():
            existing_src = await _fetchone(
                conn,
                """
                SELECT a.id, a.alias, a.is_tracked
                FROM finance.account_sources s
                JOIN finance.accounts a ON a.id = s.account_id
                WHERE s.iban = %s
                LIMIT 1
                """,
                (norm_iban,),
            )
            if existing_src is not None:
                if bool(existing_src["is_tracked"]):
                    raise ValueError(
                        f"This IBAN is already attached to tracked account "
                        f"'{existing_src['alias']}'."
                    )
                acct_id = UUID(str(existing_src["id"]))
                await conn.execute(
                    """
                    UPDATE finance.accounts
                    SET alias = %s, institution_name = %s, is_active = true, updated_at = NOW()
                    WHERE id = %s
                    """,
                    (clean_alias, inst, acct_id),
                )
            else:
                row = await _fetchone(
                    conn,
                    """
                    INSERT INTO finance.accounts (
                        provider, institution_name, external_id, alias,
                        account_type, currency, is_tracked, is_active
                    )
                    VALUES ('manual_untracked', %s, %s, %s, 'checking', 'EUR', false, true)
                    ON CONFLICT (provider, institution_name, external_id) DO UPDATE SET
                        alias = EXCLUDED.alias,
                        is_active = true,
                        updated_at = NOW()
                    RETURNING id
                    """,
                    (inst, ext_id, clean_alias),
                )
                assert row is not None
                acct_id = UUID(str(row["id"]))
                await conn.execute(
                    """
                    INSERT INTO finance.account_sources (
                        account_id, provider, institution_name, external_id, iban, source_alias
                    )
                    VALUES (%s, 'manual_untracked', %s, %s, %s, %s)
                    ON CONFLICT (provider, institution_name, external_id) DO UPDATE SET
                        account_id = EXCLUDED.account_id,
                        iban = EXCLUDED.iban,
                        source_alias = EXCLUDED.source_alias,
                        updated_at = NOW()
                    """,
                    (acct_id, inst, norm_iban, norm_iban, clean_alias),
                )
        return {
            "id": str(acct_id),
            "alias": clean_alias,
            "iban_masked": f"{norm_iban[:6]}…{norm_iban[-4:]}",
        }

    async def delete_untracked_own_account_ui(self, account_id: UUID) -> bool:
        """Remove an untracked own IBAN source (deactivates account if still referenced)."""
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            acct = await _fetchone(
                conn,
                """
                SELECT id FROM finance.accounts
                WHERE id = %s AND is_tracked = false AND provider = 'manual_untracked'
                """,
                (account_id,),
            )
            if acct is None:
                return False
            await conn.execute(
                "DELETE FROM finance.account_sources WHERE account_id = %s",
                (account_id,),
            )
            ref = await _fetchone(
                conn,
                """
                SELECT 1 FROM finance.transaction_allocations
                WHERE counterparty_account_id = %s
                LIMIT 1
                """,
                (account_id,),
            )
            if ref is None:
                await conn.execute("DELETE FROM finance.accounts WHERE id = %s", (account_id,))
            else:
                await conn.execute(
                    "UPDATE finance.accounts SET is_active = false, updated_at = NOW() "
                    "WHERE id = %s",
                    (account_id,),
                )
            return True

    async def get_new_receipt_review_count(self) -> int:
        """Count agent_api-classified txs lacking evidence_keys that now have a linked receipt."""
        async with self._pools.ingestor_conn() as conn:
            row = await _fetchone(conn, _NEW_RECEIPT_REVIEW_COUNT_SQL)
            return int(row["cnt"]) if row else 0

    async def run_static_matcher_ui(
        self,
        req: StaticMatchRunRequest,
        *,
        fx_lookup: FxLookup | None = None,
        evidence_lookup: EvidenceLookup | None = None,
    ) -> dict[str, Any]:
        """Preview or atomically apply deterministic static matching with full audit rollback."""
        async with self._pools.ingestor_conn() as conn:
            accounts = await _fetchall(
                conn,
                """
                SELECT a.id, a.alias, a.provider, a.institution_name, a.external_id,
                       a.account_type, a.currency, a.is_tracked,
                       (
                           SELECT array_agg(DISTINCT s.iban)
                           FROM finance.account_sources s
                           WHERE s.account_id = a.id AND s.iban IS NOT NULL
                       ) AS known_ibans,
                       (
                           SELECT MIN(t.booked_at)
                           FROM finance.transactions t
                           WHERE t.account_id = a.id
                       ) AS min_booked_at,
                       (
                           SELECT MAX(t.booked_at)
                           FROM finance.transactions t
                           WHERE t.account_id = a.id
                       ) AS max_booked_at
                FROM finance.accounts a
                WHERE a.is_tracked = true
                """,
            )
            untracked_own_accounts = await _fetchall(
                conn,
                """
                SELECT a.id, a.alias, a.provider, a.institution_name, a.external_id,
                       a.account_type, a.currency,
                       array_agg(DISTINCT s.iban) AS known_ibans
                FROM finance.accounts a
                JOIN finance.account_sources s
                  ON s.account_id = a.id AND s.iban IS NOT NULL
                WHERE a.is_tracked = false AND a.is_active = true
                GROUP BY a.id
                """,
            )
            existing_agent_by_tx_id = (
                await _fetch_existing_agent_map(conn) if req.overwrite_agent else {}
            )
            agent_tx_ids = [UUID(tid) for tid in existing_agent_by_tx_id]
            if agent_tx_ids:
                unclassified = await _fetchall(
                    conn,
                    """
                    SELECT t.id, t.account_id, a.alias AS account_alias,
                           t.booked_at, t.value_date, t.amount, t.currency, t.counterparty_name,
                           t.counterparty_iban, t.description, t.merchant_raw
                    FROM finance.transactions t
                    JOIN finance.accounts a ON a.id = t.account_id
                    WHERE a.is_tracked = true
                      AND (
                          NOT EXISTS (
                              SELECT 1 FROM finance.transaction_allocations al
                              WHERE al.transaction_id = t.id
                          )
                          OR t.id = ANY(%s::uuid[])
                      )
                    ORDER BY t.booked_at DESC, t.id ASC
                    """,
                    (agent_tx_ids,),
                )
            else:
                unclassified = await _fetchall(
                    conn,
                    """
                    SELECT t.id, t.account_id, a.alias AS account_alias,
                           t.booked_at, t.value_date, t.amount, t.currency, t.counterparty_name,
                           t.counterparty_iban, t.description, t.merchant_raw
                    FROM finance.transactions t
                    JOIN finance.accounts a ON a.id = t.account_id
                    WHERE a.is_tracked = true
                      AND NOT EXISTS (
                          SELECT 1 FROM finance.transaction_allocations al
                          WHERE al.transaction_id = t.id
                      )
                    ORDER BY t.booked_at DESC, t.id ASC
                    """,
                )
            pp_outflows = await _fetchall(
                conn,
                """
                SELECT t.id, t.account_id, a.alias AS account_alias,
                       t.booked_at, t.value_date, t.amount, t.currency, t.counterparty_name,
                       t.description, t.merchant_raw
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE a.is_tracked = true AND t.amount <> 0
                  AND (a.institution_name ILIKE '%paypal%' OR a.alias ILIKE '%paypal%')
                """,
            )
            if "fx_wires" in req.stages:
                untracked_wire_outs = await _fetchall(
                    conn,
                    """
                    SELECT t.id, t.account_id, a.alias AS account_alias,
                           t.booked_at, t.value_date, t.amount, t.currency, t.counterparty_name,
                           t.description, t.merchant_raw
                    FROM finance.transactions t
                    JOIN finance.accounts a ON a.id = t.account_id
                    WHERE a.is_tracked = true
                      AND a.account_type = 'brokerage'
                      AND t.amount < 0
                      AND upper(trim(t.currency)) <> 'EUR'
                      AND EXISTS (
                          SELECT 1 FROM finance.transaction_allocations al
                          WHERE al.transaction_id = t.id
                            AND al.flow_type = 'transfer_own_untracked'
                            AND al.transfer_group_id IS NULL
                      )
                    ORDER BY t.booked_at DESC, t.id ASC
                    """,
                )
            else:
                untracked_wire_outs = []
            rules = await _fetchall(
                conn,
                """
                SELECT id, slug, name, priority, enabled, account_id, provider, account_type,
                       direction, currency, min_amount, max_amount,
                       counterparty_regex, description_regex, full_text_regex,
                       flow_type, category_id, tags, note
                FROM finance.classification_rules
                WHERE enabled = true
                ORDER BY priority ASC, slug ASC
                """,
            )
            cat_rows = await _fetchall(
                conn,
                "SELECT id, slug FROM finance.categories WHERE is_archived = false",
            )
            if "amazon_evidence" in req.stages and evidence_lookup is not None:
                if agent_tx_ids:
                    ev_links = await _fetchall(
                        conn,
                        """
                        SELECT el.transaction_id, el.evidence_key
                        FROM finance.evidence_links el
                        JOIN finance.transactions t ON t.id = el.transaction_id
                        JOIN finance.accounts a ON a.id = t.account_id
                        WHERE a.is_tracked = true
                          AND (
                              NOT EXISTS (
                                  SELECT 1 FROM finance.transaction_allocations al
                                  WHERE al.transaction_id = t.id
                              )
                              OR t.id = ANY(%s::uuid[])
                          )
                        """,
                        (agent_tx_ids,),
                    )
                else:
                    ev_links = await _fetchall(
                        conn,
                        """
                        SELECT el.transaction_id, el.evidence_key
                        FROM finance.evidence_links el
                        JOIN finance.transactions t ON t.id = el.transaction_id
                        JOIN finance.accounts a ON a.id = t.account_id
                        WHERE a.is_tracked = true
                          AND NOT EXISTS (
                              SELECT 1 FROM finance.transaction_allocations al
                              WHERE al.transaction_id = t.id
                          )
                        """,
                    )
            else:
                ev_links = []

        category_ids_by_slug = {str(r["slug"]): UUID(str(r["id"])) for r in cat_rows}
        evidence_by_tx_id = _resolve_evidence_by_tx_id([dict(r) for r in ev_links], evidence_lookup)

        effective_rules = [dict(r) for r in rules]
        if req.dry_run and req.include_starter_rules:
            existing_slugs = {str(r["slug"]) for r in effective_rules}
            for sr in STARTER_RULES:
                if sr["slug"] not in existing_slugs:
                    sr_cat = (
                        category_ids_by_slug.get(str(sr["category_slug"]))
                        if sr.get("category_slug")
                        else None
                    )
                    effective_rules.append({**sr, "enabled": True, "category_id": sr_cat})
            effective_rules.sort(key=lambda r: (int(r.get("priority", 100)), str(r["slug"])))

        plan = build_static_match_plan(
            unclassified_txs=[dict(r) for r in unclassified],
            all_paypal_outflows=[dict(r) for r in pp_outflows],
            accounts=[dict(r) for r in accounts],
            rules=effective_rules,
            stages=req.stages,
            days_window=req.days_window,
            fx_lookup=fx_lookup,
            category_ids_by_slug=category_ids_by_slug,
            evidence_by_tx_id=evidence_by_tx_id,
            existing_agent_by_tx_id=existing_agent_by_tx_id or None,
            untracked_wire_outs=[dict(r) for r in untracked_wire_outs] or None,
            untracked_own_accounts=[dict(r) for r in untracked_own_accounts] or None,
            sample_limit=req.sample_limit,
        )
        summary = plan.to_summary_dict()
        summary["dry_run"] = req.dry_run
        summary["overwrite_agent"] = req.overwrite_agent
        summary["batch_id"] = None

        if req.dry_run or not plan.items:
            return summary

        batch_id = uuid4()
        ow_suffix = (
            f" (overwrote {plan.overwritten_agent_count} LLM match(es))"
            if plan.overwritten_agent_count
            else ""
        )
        reason = (
            f"Static matcher ({', '.join(req.stages)}): {len(plan.items)} tx(s) matched{ow_suffix}"
        )
        async with self._pools.ingestor_conn() as conn, conn.transaction():
            await _lock_transactions(conn, [item.tx_id for item in plan.items])
            for item in plan.items:
                await _replace_allocations_with_audit(
                    conn,
                    tx_id=item.tx_id,
                    allocations=[a.model_dump(mode="json") for a in item.allocations],
                    batch_id=batch_id,
                    actor="static_matcher",
                    batch_reason=reason,
                )
        summary["batch_id"] = str(batch_id)
        return summary

    async def get_ledger_overview(self) -> dict[str, Any]:
        """Single-call executive ledger snapshot for AI agents connecting over REST/MCP."""
        async with self._pools.agent_conn() as conn:
            totals = await _fetchone(
                conn,
                """
                SELECT
                    COUNT(*) AS total_transactions,
                    COUNT(*) FILTER (
                        WHERE EXISTS (
                            SELECT 1 FROM finance.transaction_allocations al
                            WHERE al.transaction_id = t.id
                        )
                    ) AS classified_count,
                    MIN(t.booked_at)::date AS min_date,
                    MAX(t.booked_at)::date AS max_date
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE a.is_tracked = true
                """,
            )
            accts = await _fetchall(
                conn,
                """
                SELECT a.id, a.alias, a.provider, a.institution_name, a.account_type, a.currency,
                       COUNT(t.id) AS total_txs,
                       COUNT(t.id) FILTER (
                           WHERE NOT EXISTS (
                               SELECT 1 FROM finance.transaction_allocations al
                               WHERE al.transaction_id = t.id
                           )
                       ) AS unclassified_txs,
                       MIN(t.booked_at)::date AS min_date,
                       MAX(t.booked_at)::date AS max_date
                FROM finance.accounts a
                LEFT JOIN finance.transactions t ON t.account_id = a.id
                WHERE a.is_tracked = true
                GROUP BY a.id
                ORDER BY a.alias ASC
                """,
            )
            counts = await _fetchone(
                conn,
                """
                SELECT
                    (SELECT COUNT(*) FROM finance.categories WHERE is_archived = false)
                        AS categories_count,
                    (SELECT COUNT(*) FROM finance.classification_rules WHERE enabled = true)
                        AS active_rules_count,
                    (SELECT COUNT(*) FROM finance.trips WHERE is_archived = false)
                        AS trips_count,
                    (SELECT COUNT(DISTINCT transaction_id) FROM finance.evidence_links)
                        AS linked_evidence_tx_count,
                    (SELECT COUNT(*) FROM finance.v_latest_positions)
                        AS positions_count,
                    (SELECT COUNT(*) FROM finance.brokerage_events)
                        AS brokerage_events_count
                """,
            )
            new_receipt_row = await _fetchone(conn, _NEW_RECEIPT_REVIEW_COUNT_SQL)
        total_txs = int(totals["total_transactions"]) if totals else 0
        classified_txs = int(totals["classified_count"]) if totals else 0
        unclassified_txs = total_txs - classified_txs
        return _serialize_row(
            {
                "total_transactions": total_txs,
                "classified_count": classified_txs,
                "unclassified_count": unclassified_txs,
                "classified_pct": (
                    round((classified_txs / total_txs) * 100.0, 1) if total_txs > 0 else 0.0
                ),
                "min_date": totals["min_date"] if totals else None,
                "max_date": totals["max_date"] if totals else None,
                "categories_count": int(counts["categories_count"]) if counts else 0,
                "active_rules_count": int(counts["active_rules_count"]) if counts else 0,
                "trips_count": int(counts["trips_count"]) if counts else 0,
                "linked_evidence_tx_count": (
                    int(counts["linked_evidence_tx_count"]) if counts else 0
                ),
                "classified_without_evidence_now_has_receipt": (
                    int(new_receipt_row["cnt"]) if new_receipt_row else 0
                ),
                "positions_count": int(counts["positions_count"]) if counts else 0,
                "brokerage_events_count": int(counts["brokerage_events_count"]) if counts else 0,
                "accounts": [dict(a) for a in accts],
            }
        )

    async def get_unclassified_counterparties(
        self,
        *,
        limit: int = 80,
        min_count: int = 2,
        direction: str = "any",
        account_id: UUID | None = None,
    ) -> list[dict[str, Any]]:
        """Aggregate unclassified transactions by PayPal-unwrapped effective counterparty."""
        clean_dir = direction if direction in {"in", "out"} else None
        async with self._pools.agent_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT
                    t.booked_at,
                    t.amount,
                    t.currency,
                    t.counterparty_name,
                    t.merchant_raw,
                    t.description,
                    EXISTS (
                        SELECT 1 FROM finance.evidence_links el
                        WHERE el.transaction_id = t.id
                    ) AS has_evidence
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE a.is_tracked = true
                  AND NOT EXISTS (
                      SELECT 1 FROM finance.transaction_allocations al
                      WHERE al.transaction_id = t.id
                  )
                  AND (%s::uuid IS NULL OR t.account_id = %s)
                  AND (%s::text IS NULL
                       OR (%s = 'in' AND t.amount > 0)
                       OR (%s = 'out' AND t.amount < 0))
                """,
                (
                    account_id,
                    account_id,
                    clean_dir,
                    clean_dir,
                    clean_dir,
                ),
            )
        grouped = aggregate_unclassified_counterparties(
            [dict(r) for r in rows],
            limit=limit,
            min_count=min_count,
        )
        return [_serialize_row(item) for item in grouped]

    async def discover_vacation_candidates(
        self,
        *,
        min_year: int | None = None,
        max_year: int | None = None,
        gap_days: int = 5,
    ) -> dict[str, Any]:
        """Scan non-trip-linked transactions for vacation clusters & pre-trip bookings."""
        async with self._pools.agent_conn() as conn:
            accounts = await _fetchall(
                conn,
                """
                SELECT id, alias, provider, institution_name, account_type, currency, is_tracked
                FROM finance.accounts
                WHERE is_tracked = true
                """,
            )
            txs = await _fetchall(
                conn,
                """
                SELECT t.id, t.account_id, a.alias AS account_alias, t.booked_at, t.value_date,
                       t.amount, t.currency, t.counterparty_name, t.merchant_raw, t.description,
                       (SELECT COUNT(*) FROM finance.evidence_links el
                        WHERE el.transaction_id = t.id) AS evidence_count
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE a.is_tracked = true
                  AND t.amount < 0
                  AND NOT EXISTS (
                      SELECT 1 FROM finance.transaction_allocations al
                      WHERE al.transaction_id = t.id
                        AND (al.trip_id IS NOT NULL OR al.flow_type = 'transfer_internal')
                  )
                ORDER BY t.booked_at ASC
                """,
            )
        return discover_vacation_candidates(
            [dict(t) for t in txs],
            [dict(a) for a in accounts],
            gap_days=max(1, min(gap_days, 21)),
            min_year=min_year,
            max_year=max_year,
        )

    async def export_portable_config(self) -> dict[str, Any]:
        """Export zero-PII portable config: categories, static rules, and trip definitions."""
        async with self._pools.ingestor_conn() as conn:
            cats = await _fetchall(
                conn,
                """
                SELECT cp.slug, cp.name, p.slug AS parent_slug, cp.default_flow_type,
                       c.metadata
                FROM finance.v_category_paths cp
                JOIN finance.categories c ON c.id = cp.id
                LEFT JOIN finance.categories p ON p.id = cp.parent_id
                WHERE cp.is_archived = false
                ORDER BY cp.depth ASC, cp.slug ASC
                """,
            )
            rules = await _fetchall(
                conn,
                """
                SELECT r.slug, r.name, r.priority, r.enabled, r.is_builtin,
                       r.provider, r.account_type, r.direction, r.currency,
                       r.min_amount, r.max_amount,
                       r.counterparty_regex, r.description_regex, r.full_text_regex,
                       r.flow_type, c.slug AS category_slug, r.tags, r.note
                FROM finance.classification_rules r
                LEFT JOIN finance.categories c ON c.id = r.category_id
                ORDER BY r.priority ASC, r.slug ASC
                """,
            )
            trips = await _fetchall(
                conn,
                """
                SELECT slug, name, start_date, end_date, destination, country, region,
                       trip_type, travelers_count, tags, notes, metadata
                FROM finance.trips
                WHERE is_archived = false
                ORDER BY start_date DESC, slug ASC
                """,
            )
        return {
            "schema_version": 1,
            "categories": [_serialize_row(dict(c)) for c in cats],
            "rules": [_serialize_row(dict(r)) for r in rules],
            "trips": [_serialize_row(dict(t)) for t in trips],
        }

    async def import_portable_config(self, payload: dict[str, Any]) -> dict[str, int]:
        """Idempotently import categories, rules, and trips from a portable config JSON."""
        cats_in = payload.get("categories") or []
        rules_in = payload.get("rules") or []
        trips_in = payload.get("trips") or []
        if (
            not isinstance(cats_in, list)
            or not isinstance(rules_in, list)
            or not isinstance(trips_in, list)
        ):
            raise ValueError("Invalid config format: categories, rules, and trips must be lists")

        cats_saved = 0
        rules_saved = 0
        trips_saved = 0
        slug_to_cat: dict[str, UUID] = {}

        async with self._pools.ingestor_conn() as conn, conn.transaction():
            existing_cats = await _fetchall(conn, "SELECT id, slug FROM finance.categories")
            for ec in existing_cats:
                slug_to_cat[str(ec["slug"])] = UUID(str(ec["id"]))

            # Multi-pass category insert so parents always resolve regardless of ordering
            remaining = [c for c in cats_in if isinstance(c, dict)]
            for _ in range(10):
                if not remaining:
                    break
                next_rem: list[dict[str, Any]] = []
                progressed = False
                for c in remaining:
                    pslug = c.get("parent_slug")
                    if pslug and str(pslug) not in slug_to_cat:
                        next_rem.append(c)
                        continue
                    req_c = CategoryUpsertRequest(
                        slug=str(c["slug"]),
                        name=str(c["name"]),
                        parent_id=slug_to_cat.get(str(pslug)) if pslug else None,
                        default_flow_type=(
                            FlowType(str(c["default_flow_type"]))
                            if c.get("default_flow_type")
                            else None
                        ),
                        metadata=dict(c.get("metadata") or {}),
                    )
                    row = await _fetchone(
                        conn,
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
                        RETURNING id
                        """,
                        (
                            req_c.slug,
                            req_c.name,
                            req_c.parent_id,
                            req_c.default_flow_type.value if req_c.default_flow_type else None,
                            Jsonb(req_c.metadata),
                        ),
                    )
                    assert row is not None
                    slug_to_cat[req_c.slug] = UUID(str(row["id"]))
                    cats_saved += 1
                    progressed = True
                remaining = next_rem
                if not progressed:
                    break

            for r in rules_in:
                if not isinstance(r, dict):
                    continue
                cat_slug = r.get("category_slug")
                req_r = ClassificationRuleUpsertRequest(
                    slug=str(r["slug"]),
                    name=str(r["name"]),
                    priority=int(r.get("priority", 100)),
                    enabled=bool(r.get("enabled", True)),
                    is_builtin=bool(r.get("is_builtin", False)),
                    provider=r.get("provider"),
                    account_type=(
                        AccountType(str(r["account_type"])) if r.get("account_type") else None
                    ),
                    direction=r.get("direction", "any"),
                    currency=r.get("currency"),
                    min_amount=Decimal(str(r["min_amount"]))
                    if r.get("min_amount") is not None
                    else None,
                    max_amount=Decimal(str(r["max_amount"]))
                    if r.get("max_amount") is not None
                    else None,
                    counterparty_regex=r.get("counterparty_regex"),
                    description_regex=r.get("description_regex"),
                    full_text_regex=r.get("full_text_regex"),
                    flow_type=FlowType(str(r["flow_type"])),
                    category_id=slug_to_cat.get(str(cat_slug)) if cat_slug else None,
                    tags=list(r.get("tags") or []),
                    note=r.get("note"),
                )
                await conn.execute(
                    """
                    INSERT INTO finance.classification_rules (
                        slug, name, priority, enabled, is_builtin, provider, account_type,
                        direction, currency, min_amount, max_amount,
                        counterparty_regex, description_regex, full_text_regex,
                        flow_type, category_id, tags, note
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                    )
                    ON CONFLICT (slug) DO UPDATE SET
                        name = EXCLUDED.name,
                        priority = EXCLUDED.priority,
                        enabled = EXCLUDED.enabled,
                        provider = EXCLUDED.provider,
                        account_type = EXCLUDED.account_type,
                        direction = EXCLUDED.direction,
                        currency = EXCLUDED.currency,
                        min_amount = EXCLUDED.min_amount,
                        max_amount = EXCLUDED.max_amount,
                        counterparty_regex = EXCLUDED.counterparty_regex,
                        description_regex = EXCLUDED.description_regex,
                        full_text_regex = EXCLUDED.full_text_regex,
                        flow_type = EXCLUDED.flow_type,
                        category_id = EXCLUDED.category_id,
                        tags = EXCLUDED.tags,
                        note = EXCLUDED.note,
                        updated_at = now()
                    """,
                    (
                        req_r.slug,
                        req_r.name,
                        req_r.priority,
                        req_r.enabled,
                        req_r.is_builtin,
                        req_r.provider,
                        req_r.account_type.value if req_r.account_type else None,
                        req_r.direction,
                        req_r.currency,
                        req_r.min_amount,
                        req_r.max_amount,
                        req_r.counterparty_regex,
                        req_r.description_regex,
                        req_r.full_text_regex,
                        req_r.flow_type.value,
                        req_r.category_id,
                        req_r.tags,
                        req_r.note,
                    ),
                )
                rules_saved += 1

            for t in trips_in:
                if not isinstance(t, dict):
                    continue
                req_t = TripUpsertRequest(
                    slug=str(t["slug"]),
                    name=str(t["name"]),
                    start_date=date.fromisoformat(str(t["start_date"])[:10]),
                    end_date=date.fromisoformat(str(t["end_date"])[:10]),
                    destination=str(t.get("destination") or ""),
                    country=str(t.get("country") or ""),
                    region=str(t.get("region") or ""),
                    trip_type=str(t.get("trip_type") or ""),
                    travelers_count=int(t.get("travelers_count") or 1),
                    tags=list(t.get("tags") or []),
                    notes=str(t.get("notes") or ""),
                    metadata=dict(t.get("metadata") or {}),
                )
                await conn.execute(
                    """
                    INSERT INTO finance.trips (
                        slug, name, start_date, end_date, destination, country, region,
                        trip_type, travelers_count, tags, notes, metadata
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (slug) DO UPDATE SET
                        name = EXCLUDED.name,
                        start_date = EXCLUDED.start_date,
                        end_date = EXCLUDED.end_date,
                        destination = EXCLUDED.destination,
                        country = EXCLUDED.country,
                        region = EXCLUDED.region,
                        trip_type = EXCLUDED.trip_type,
                        travelers_count = EXCLUDED.travelers_count,
                        tags = EXCLUDED.tags,
                        notes = EXCLUDED.notes,
                        metadata = EXCLUDED.metadata,
                        is_archived = false,
                        updated_at = now()
                    """,
                    (
                        req_t.slug,
                        req_t.name,
                        req_t.start_date,
                        req_t.end_date,
                        req_t.destination,
                        req_t.country,
                        req_t.region,
                        req_t.trip_type,
                        req_t.travelers_count,
                        req_t.tags,
                        req_t.notes,
                        Jsonb(req_t.metadata),
                    ),
                )
                trips_saved += 1

        return {"categories": cats_saved, "rules": rules_saved, "trips": trips_saved}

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
                    preserve_classified_by=True,
                )

        return {
            "rolled_back_batch_id": str(batch_id),
            "rollback_batch_id": str(rollback_batch_id),
            "restored_transactions": len(audit_rows),
        }

    async def export_full_state(
        self,
        dest_path: Path,
        *,
        kv_store: Any = None,
        doc_vault: Any = None,
        fx_cache_dir: Path | None = None,
        secret_vault: Any = None,
        include_kv: bool = True,
        include_fx_cache: bool = True,
        include_doc_vault: bool = True,
        include_gmail_pdfs: bool = False,
        include_credentials: bool = False,
    ) -> dict[str, Any]:
        """Export full PostgreSQL state + optional KV/FX/Vault/Credentials into a .tar.gz file."""
        async with self._pools.ingestor_conn() as conn:
            return await export_full_state_archive(
                conn,
                dest_path,
                kv_store=kv_store,
                doc_vault=doc_vault,
                fx_cache_dir=fx_cache_dir,
                secret_vault=secret_vault,
                include_kv=include_kv,
                include_fx_cache=include_fx_cache,
                include_doc_vault=include_doc_vault,
                include_gmail_pdfs=include_gmail_pdfs,
                include_credentials=include_credentials,
            )

    async def import_full_state(
        self,
        archive_path: Path,
        *,
        kv_store: Any = None,
        doc_vault: Any = None,
        fx_cache_dir: Path | None = None,
        secret_vault: Any = None,
        restore_credentials: bool = False,
    ) -> dict[str, Any]:
        """Atomically restore full PostgreSQL state + optional KV/FX/Vault/Credentials."""
        async with self._pools.ingestor_conn() as conn:
            return await import_full_state_archive(
                conn,
                archive_path,
                kv_store=kv_store,
                doc_vault=doc_vault,
                fx_cache_dir=fx_cache_dir,
                secret_vault=secret_vault,
                restore_credentials=restore_credentials,
            )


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
        if query.trip_id is not None:
            clauses.append(
                "EXISTS (SELECT 1 FROM finance.transaction_allocations al "
                "WHERE al.transaction_id = t.id AND al.trip_id = %s)"
            )
            params.append(query.trip_id)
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
                               'trip_id', al.trip_id::text,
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
                "SELECT id, amount, flow_type, category_id, trip_id, transfer_group_id, "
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

    async def list_trips(
        self,
        *,
        include_archived: bool = False,
        year: int | None = None,
        trip_type: str | None = None,
        region: str | None = None,
        tag: str | None = None,
    ) -> list[dict[str, Any]]:
        clean_type = trip_type.strip().lower() if trip_type and trip_type.strip() else None
        clean_region = region.strip() if region and region.strip() else None
        clean_tag = tag.strip().lower() if tag and tag.strip() else None
        async with self._pools.agent_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT tr.id, tr.slug, tr.name, tr.start_date, tr.end_date,
                       (tr.end_date - tr.start_date + 1) AS duration_days,
                       EXTRACT(YEAR FROM tr.start_date)::int AS trip_year,
                       tr.destination, tr.country, tr.region, tr.trip_type,
                       tr.travelers_count, tr.tags, tr.notes, tr.is_archived, tr.metadata,
                       COUNT(DISTINCT al.transaction_id) AS tx_count,
                       COUNT(al.id) AS allocation_count
                FROM finance.trips tr
                LEFT JOIN finance.transaction_allocations al ON al.trip_id = tr.id
                WHERE (%s OR tr.is_archived = false)
                  AND (%s::int IS NULL OR EXTRACT(YEAR FROM tr.start_date)::int = %s)
                  AND (%s::text IS NULL OR LOWER(tr.trip_type) = %s)
                  AND (%s::text IS NULL OR tr.region ILIKE %s)
                  AND (%s::text IS NULL OR %s = ANY(tr.tags))
                GROUP BY tr.id
                ORDER BY tr.start_date DESC, tr.name ASC
                LIMIT 500
                """,
                (
                    include_archived,
                    year,
                    year,
                    clean_type,
                    clean_type,
                    clean_region,
                    clean_region,
                    clean_tag,
                    clean_tag,
                ),
            )
        return [_serialize_row(dict(r)) for r in rows]

    async def upsert_trip(self, req: TripUpsertRequest) -> dict[str, Any]:
        async with (
            self._pools.agent_conn() as conn,
            conn.transaction(force_rollback=req.dry_run),
        ):
            row = await _fetchone(
                conn,
                """
                INSERT INTO finance.trips (
                    slug, name, start_date, end_date, destination, country, region,
                    trip_type, travelers_count, tags, notes, metadata
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (slug) DO UPDATE SET
                    name = EXCLUDED.name,
                    start_date = EXCLUDED.start_date,
                    end_date = EXCLUDED.end_date,
                    destination = EXCLUDED.destination,
                    country = EXCLUDED.country,
                    region = EXCLUDED.region,
                    trip_type = EXCLUDED.trip_type,
                    travelers_count = EXCLUDED.travelers_count,
                    tags = EXCLUDED.tags,
                    notes = EXCLUDED.notes,
                    metadata = EXCLUDED.metadata,
                    is_archived = false,
                    updated_at = now()
                RETURNING id, slug, name, start_date, end_date, destination, country, region,
                          trip_type, travelers_count, tags, notes, is_archived, metadata
                """,
                (
                    req.slug,
                    req.name,
                    req.start_date,
                    req.end_date,
                    req.destination,
                    req.country,
                    req.region,
                    req.trip_type,
                    req.travelers_count,
                    req.tags,
                    req.notes,
                    Jsonb(req.metadata),
                ),
            )
            assert row is not None
            return {**_serialize_row(dict(row)), "dry_run": req.dry_run}

    async def archive_trip(self, trip_id: UUID, *, dry_run: bool = False) -> dict[str, Any]:
        async with self._pools.agent_conn() as conn, conn.transaction(force_rollback=dry_run):
            updated = await _fetchone(
                conn,
                "UPDATE finance.trips SET is_archived = true, updated_at = now() "
                "WHERE id = %s RETURNING id",
                (trip_id,),
            )
            if not updated:
                raise LookupError(f"Trip {trip_id} not found")
            return {"dry_run": dry_run, "trip_id": str(trip_id), "archived": True}

    async def get_trip_analytics_inputs(
        self,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Fetch active trips & v_trip_spending rows using the restricted agent role."""
        async with self._pools.agent_conn() as conn:
            trips = await _fetchall(
                conn,
                """
                SELECT id, slug, name, start_date, end_date, destination, country, region,
                       trip_type, travelers_count, tags, notes, is_archived, metadata
                FROM finance.trips
                WHERE is_archived = false
                ORDER BY start_date DESC, name ASC
                """,
            )
            allocs = await _fetchall(
                conn,
                """
                SELECT trip_id, trip_slug, trip_name, start_date, end_date, duration_days,
                       trip_year, payment_year, destination, country, region, trip_type,
                       travelers_count, trip_tags, transaction_id, booked_at, account_id,
                       account_alias, counterparty_name, description, currency,
                       allocation_id, amount, flow_type, category_id, category_name,
                       category_path, allocation_tags, allocation_note
                FROM finance.v_trip_spending
                ORDER BY booked_at DESC
                """,
            )
        return [dict(r) for r in trips], [dict(r) for r in allocs]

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

        # Resolve optional category_slug / trip_slug aliases into UUIDs cleanly
        needed_cat_slugs = {
            a.category_slug
            for item in req.items
            for a in item.allocations
            if a.category_id is None and a.category_slug
        }
        needed_trip_slugs = {
            a.trip_slug
            for item in req.items
            for a in item.allocations
            if a.trip_id is None and a.trip_slug
        }
        cat_slug_map: dict[str, UUID] = {}
        trip_slug_map: dict[str, UUID] = {}
        if needed_cat_slugs:
            c_rows = await _fetchall(
                conn,
                "SELECT id, slug FROM finance.categories WHERE slug = ANY(%s)",
                (list(needed_cat_slugs),),
            )
            cat_slug_map = {str(r["slug"]): UUID(str(r["id"])) for r in c_rows}
            unknown_cats = sorted(needed_cat_slugs - set(cat_slug_map))
            if unknown_cats:
                raise ValueError(f"Unknown category_slug(s): {', '.join(unknown_cats)}")
        if needed_trip_slugs:
            t_rows = await _fetchall(
                conn,
                "SELECT id, slug FROM finance.trips WHERE slug = ANY(%s)",
                (list(needed_trip_slugs),),
            )
            trip_slug_map = {str(r["slug"]): UUID(str(r["id"])) for r in t_rows}
            unknown_trips = sorted(needed_trip_slugs - set(trip_slug_map))
            if unknown_trips:
                raise ValueError(f"Unknown trip_slug(s): {', '.join(unknown_trips)}")

        # Auto-attach already-linked evidence_keys whenever an allocation leaves them empty
        # (skipping internal transfer legs where receipts don't apply).
        need_ev_tx_ids = [
            item.tx_id
            for item in req.items
            if any(
                not a.evidence_keys
                and a.flow_type not in {FlowType.TRANSFER_INTERNAL, FlowType.TRANSFER_OWN_UNTRACKED}
                for a in item.allocations
            )
        ]
        linked_ev_by_tx: dict[UUID, list[str]] = {}
        if need_ev_tx_ids:
            ev_rows = await _fetchall(
                conn,
                """
                SELECT transaction_id, evidence_key
                FROM finance.evidence_links
                WHERE transaction_id = ANY(%s)
                ORDER BY matched_at ASC, evidence_key ASC
                """,
                (need_ev_tx_ids,),
            )
            for er in ev_rows:
                tid = UUID(str(er["transaction_id"]))
                ek = str(er["evidence_key"])
                bucket = linked_ev_by_tx.setdefault(tid, [])
                if ek not in bucket and len(bucket) < 10:
                    bucket.append(ek)

        batch_id = uuid4()
        diff_preview: list[dict[str, Any]] = []
        try:
            for item in req.items:
                serialized_allocs: list[dict[str, Any]] = []
                for a in item.allocations:
                    d = a.model_dump(mode="json", exclude={"category_slug", "trip_slug"})
                    if d.get("category_id") is None and a.category_slug:
                        d["category_id"] = str(cat_slug_map[a.category_slug])
                    if d.get("trip_id") is None and a.trip_slug:
                        d["trip_id"] = str(trip_slug_map[a.trip_slug])
                    if (
                        not d.get("evidence_keys")
                        and a.flow_type
                        not in {FlowType.TRANSFER_INTERNAL, FlowType.TRANSFER_OWN_UNTRACKED}
                        and item.tx_id in linked_ev_by_tx
                    ):
                        d["evidence_keys"] = list(linked_ev_by_tx[item.tx_id])
                    serialized_allocs.append(d)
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

    async def list_rules(self, *, include_disabled: bool = False) -> list[dict[str, Any]]:
        where = "" if include_disabled else "WHERE r.enabled = true"
        async with self._pools.agent_conn() as conn:
            rows = await _fetchall(
                conn,
                f"""
                SELECT r.id, r.slug, r.name, r.priority, r.enabled, r.is_builtin,
                       r.account_id, r.provider, r.account_type, r.direction, r.currency,
                       r.min_amount, r.max_amount,
                       r.counterparty_regex, r.description_regex, r.full_text_regex,
                       r.flow_type, r.category_id, c.slug AS category_slug,
                       c.name AS category_name, r.tags, r.note
                FROM finance.classification_rules r
                LEFT JOIN finance.categories c ON c.id = r.category_id
                {where}
                ORDER BY r.priority ASC, r.slug ASC
                LIMIT 500
                """,  # noqa: S608
            )
        return [_serialize_row(dict(r)) for r in rows]

    async def upsert_rule(self, req: ClassificationRuleUpsertRequest) -> dict[str, Any]:
        async with (
            self._pools.agent_conn() as conn,
            conn.transaction(force_rollback=req.dry_run),
        ):
            resolved_cat_id = req.category_id
            if resolved_cat_id is None and req.category_slug:
                cat_row = await _fetchone(
                    conn,
                    "SELECT id FROM finance.categories WHERE slug = %s",
                    (req.category_slug,),
                )
                if cat_row is not None:
                    resolved_cat_id = UUID(str(cat_row["id"]))
            row = await _fetchone(
                conn,
                """
                INSERT INTO finance.classification_rules (
                    slug, name, priority, enabled, is_builtin, account_id, provider,
                    account_type, direction, currency, min_amount, max_amount,
                    counterparty_regex, description_regex, full_text_regex,
                    flow_type, category_id, tags, note
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                )
                ON CONFLICT (slug) DO UPDATE SET
                    name = EXCLUDED.name,
                    priority = EXCLUDED.priority,
                    enabled = EXCLUDED.enabled,
                    account_id = EXCLUDED.account_id,
                    provider = EXCLUDED.provider,
                    account_type = EXCLUDED.account_type,
                    direction = EXCLUDED.direction,
                    currency = EXCLUDED.currency,
                    min_amount = EXCLUDED.min_amount,
                    max_amount = EXCLUDED.max_amount,
                    counterparty_regex = EXCLUDED.counterparty_regex,
                    description_regex = EXCLUDED.description_regex,
                    full_text_regex = EXCLUDED.full_text_regex,
                    flow_type = EXCLUDED.flow_type,
                    category_id = EXCLUDED.category_id,
                    tags = EXCLUDED.tags,
                    note = EXCLUDED.note,
                    updated_at = now()
                RETURNING id, slug, name, priority, enabled, flow_type, category_id, tags, note
                """,
                (
                    req.slug,
                    req.name,
                    req.priority,
                    req.enabled,
                    req.is_builtin,
                    req.account_id,
                    req.provider,
                    req.account_type.value if req.account_type else None,
                    req.direction,
                    req.currency,
                    req.min_amount,
                    req.max_amount,
                    req.counterparty_regex,
                    req.description_regex,
                    req.full_text_regex,
                    req.flow_type.value,
                    resolved_cat_id,
                    req.tags,
                    req.note,
                ),
            )
            assert row is not None
            result = {**_serialize_row(dict(row)), "dry_run": req.dry_run}

            if req.dry_run:
                # Also preview how many currently unclassified transactions this rule matches!
                accounts = await _fetchall(
                    conn,
                    "SELECT id, alias, provider, institution_name, account_type, currency, "
                    "is_tracked FROM finance.accounts WHERE is_tracked = true",
                )
                unclassified = await _fetchall(
                    conn,
                    """
                    SELECT t.id, t.account_id, a.alias AS account_alias,
                           t.booked_at, t.amount, t.currency, t.counterparty_name,
                           t.description, t.merchant_raw
                    FROM finance.transactions t
                    JOIN finance.accounts a ON a.id = t.account_id
                    WHERE a.is_tracked = true
                      AND NOT EXISTS (
                          SELECT 1 FROM finance.transaction_allocations al
                          WHERE al.transaction_id = t.id
                      )
                    ORDER BY t.booked_at DESC, t.id ASC
                    """,
                )
                preview = build_static_match_plan(
                    unclassified_txs=[dict(r) for r in unclassified],
                    all_paypal_outflows=[],
                    accounts=[dict(a) for a in accounts],
                    rules=[
                        {
                            "slug": req.slug,
                            "name": req.name,
                            "priority": req.priority,
                            "enabled": True,
                            "account_id": req.account_id,
                            "provider": req.provider,
                            "account_type": req.account_type.value if req.account_type else None,
                            "direction": req.direction,
                            "currency": req.currency,
                            "min_amount": req.min_amount,
                            "max_amount": req.max_amount,
                            "counterparty_regex": req.counterparty_regex,
                            "description_regex": req.description_regex,
                            "full_text_regex": req.full_text_regex,
                            "flow_type": req.flow_type.value,
                            "category_id": resolved_cat_id,
                            "tags": req.tags,
                            "note": req.note,
                        }
                    ],
                    stages=["rules"],
                    sample_limit=5,
                )
                result["matched_unclassified_count"] = len(preview.items)
                result["sample_matches"] = preview.samples_by_stage.get("rules", [])
            return result

    async def delete_rule(self, rule_id: UUID, *, dry_run: bool = False) -> dict[str, Any]:
        async with self._pools.agent_conn() as conn, conn.transaction(force_rollback=dry_run):
            row = await _fetchone(
                conn,
                "DELETE FROM finance.classification_rules WHERE id = %s RETURNING id",
                (rule_id,),
            )
            if not row:
                raise LookupError(f"Classification rule {rule_id} not found")
            return {"dry_run": dry_run, "rule_id": str(rule_id), "deleted": True}

    async def seed_starter_categories_and_rules(self, *, dry_run: bool = False) -> dict[str, Any]:
        """Idempotently seed starter taxonomy & built-in accounting rules via agent role."""
        cats_created = 0
        rules_created = 0
        slug_to_id: dict[str, UUID] = {}
        async with self._pools.agent_conn() as conn, conn.transaction(force_rollback=dry_run):
            await self._lock_category_tree(conn)
            for slug, name, parent_slug, default_flow in STARTER_CATEGORIES:
                parent_id = slug_to_id.get(parent_slug) if parent_slug else None
                existing = await _fetchone(
                    conn, "SELECT id FROM finance.categories WHERE slug = %s", (slug,)
                )
                if existing is not None:
                    slug_to_id[slug] = UUID(str(existing["id"]))
                    continue
                row = await _fetchone(
                    conn,
                    """
                    INSERT INTO finance.categories (slug, name, parent_id, default_flow_type)
                    VALUES (%s, %s, %s, %s)
                    RETURNING id
                    """,
                    (slug, name, parent_id, default_flow),
                )
                assert row is not None
                slug_to_id[slug] = UUID(str(row["id"]))
                cats_created += 1

            for r in STARTER_RULES:
                cat_slug = r.get("category_slug")
                cat_id = slug_to_id.get(str(cat_slug)) if cat_slug else None
                res = await conn.execute(
                    """
                    INSERT INTO finance.classification_rules (
                        slug, name, priority, enabled, is_builtin, provider, account_type,
                        direction, counterparty_regex, description_regex, full_text_regex,
                        flow_type, category_id, tags, note
                    ) VALUES (%s, %s, %s, true, true, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (slug) DO UPDATE SET
                        name = EXCLUDED.name,
                        priority = EXCLUDED.priority,
                        provider = EXCLUDED.provider,
                        account_type = EXCLUDED.account_type,
                        direction = EXCLUDED.direction,
                        counterparty_regex = EXCLUDED.counterparty_regex,
                        description_regex = EXCLUDED.description_regex,
                        full_text_regex = EXCLUDED.full_text_regex,
                        flow_type = EXCLUDED.flow_type,
                        category_id = EXCLUDED.category_id,
                        tags = EXCLUDED.tags,
                        note = EXCLUDED.note,
                        updated_at = now()
                    WHERE finance.classification_rules.is_builtin = true
                    """,
                    (
                        r["slug"],
                        r["name"],
                        int(r["priority"]),
                        r.get("provider"),
                        r.get("account_type"),
                        r.get("direction", "any"),
                        r.get("counterparty_regex"),
                        r.get("description_regex"),
                        r.get("full_text_regex"),
                        r["flow_type"],
                        cat_id,
                        list(r.get("tags") or []),
                        r.get("note"),
                    ),
                )
                rules_created += res.rowcount or 0
        return {
            "dry_run": dry_run,
            "categories_created": cats_created,
            "rules_created": rules_created,
            "starter_categories": [
                {"slug": s, "name": n, "parent_slug": p, "default_flow_type": f}
                for s, n, p, f in STARTER_CATEGORIES
            ],
            "starter_rules": [
                {
                    "slug": r["slug"],
                    "name": r["name"],
                    "priority": r["priority"],
                    "flow_type": r["flow_type"],
                    "category_slug": r.get("category_slug"),
                }
                for r in STARTER_RULES
            ],
        }

    async def list_non_eur_tx_currencies(self) -> list[str]:
        """Return supported Bundesbank non-EUR currencies in transactions (always incl. USD)."""
        async with self._pools.agent_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT DISTINCT upper(trim(currency)) AS ccy
                FROM finance.transactions
                WHERE upper(trim(currency)) <> 'EUR'
                """,
            )
        ccys = {"USD"}
        for r in rows:
            c = str(r.get("ccy") or "").strip().upper()
            if c in SUPPORTED_FX_CURRENCIES:
                ccys.add(c)
        return sorted(ccys)

    async def run_static_matcher(
        self,
        req: StaticMatchRunRequest,
        *,
        fx_lookup: FxLookup | None = None,
        evidence_lookup: EvidenceLookup | None = None,
        actor: str = "agent_static_matcher",
    ) -> dict[str, Any]:
        """Run deterministic static matching using restricted agent_conn with full audit trail."""
        async with self._pools.agent_conn() as conn:
            accounts = await _fetchall(
                conn,
                """
                SELECT a.id, a.alias, a.provider, a.institution_name, a.account_type,
                       a.currency, a.is_tracked,
                       (
                           SELECT MIN(t.booked_at)
                           FROM finance.transactions t
                           WHERE t.account_id = a.id
                       ) AS min_booked_at
                FROM finance.accounts a
                WHERE a.is_tracked = true
                """,
            )
            existing_agent_by_tx_id = (
                await _fetch_existing_agent_map(conn) if req.overwrite_agent else {}
            )
            agent_tx_ids = [UUID(tid) for tid in existing_agent_by_tx_id]
            if agent_tx_ids:
                unclassified = await _fetchall(
                    conn,
                    """
                    SELECT t.id, t.account_id, a.alias AS account_alias,
                           t.booked_at, t.value_date, t.amount, t.currency, t.counterparty_name,
                           t.description, t.merchant_raw
                    FROM finance.transactions t
                    JOIN finance.accounts a ON a.id = t.account_id
                    WHERE a.is_tracked = true
                      AND (
                          NOT EXISTS (
                              SELECT 1 FROM finance.transaction_allocations al
                              WHERE al.transaction_id = t.id
                          )
                          OR t.id = ANY(%s::uuid[])
                      )
                    ORDER BY t.booked_at DESC, t.id ASC
                    """,
                    (agent_tx_ids,),
                )
            else:
                unclassified = await _fetchall(
                    conn,
                    """
                    SELECT t.id, t.account_id, a.alias AS account_alias,
                           t.booked_at, t.value_date, t.amount, t.currency, t.counterparty_name,
                           t.description, t.merchant_raw
                    FROM finance.transactions t
                    JOIN finance.accounts a ON a.id = t.account_id
                    WHERE a.is_tracked = true
                      AND NOT EXISTS (
                          SELECT 1 FROM finance.transaction_allocations al
                          WHERE al.transaction_id = t.id
                      )
                    ORDER BY t.booked_at DESC, t.id ASC
                    """,
                )
            pp_outflows = await _fetchall(
                conn,
                """
                SELECT t.id, t.account_id, a.alias AS account_alias,
                       t.booked_at, t.value_date, t.amount, t.currency, t.counterparty_name,
                       t.description, t.merchant_raw
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE a.is_tracked = true AND t.amount <> 0
                  AND (a.institution_name ILIKE '%paypal%' OR a.alias ILIKE '%paypal%')
                """,
            )
            if "fx_wires" in req.stages:
                untracked_wire_outs = await _fetchall(
                    conn,
                    """
                    SELECT t.id, t.account_id, a.alias AS account_alias,
                           t.booked_at, t.value_date, t.amount, t.currency, t.counterparty_name,
                           t.description, t.merchant_raw
                    FROM finance.transactions t
                    JOIN finance.accounts a ON a.id = t.account_id
                    WHERE a.is_tracked = true
                      AND a.account_type = 'brokerage'
                      AND t.amount < 0
                      AND upper(trim(t.currency)) <> 'EUR'
                      AND EXISTS (
                          SELECT 1 FROM finance.transaction_allocations al
                          WHERE al.transaction_id = t.id
                            AND al.flow_type = 'transfer_own_untracked'
                            AND al.transfer_group_id IS NULL
                      )
                    ORDER BY t.booked_at DESC, t.id ASC
                    """,
                )
            else:
                untracked_wire_outs = []
            rules = await _fetchall(
                conn,
                """
                SELECT id, slug, name, priority, enabled, account_id, provider, account_type,
                       direction, currency, min_amount, max_amount,
                       counterparty_regex, description_regex, full_text_regex,
                       flow_type, category_id, tags, note
                FROM finance.classification_rules
                WHERE enabled = true
                ORDER BY priority ASC, slug ASC
                """,
            )
            cat_rows = await _fetchall(
                conn,
                "SELECT id, slug FROM finance.categories WHERE is_archived = false",
            )
            if "amazon_evidence" in req.stages and evidence_lookup is not None:
                if agent_tx_ids:
                    ev_links = await _fetchall(
                        conn,
                        """
                        SELECT el.transaction_id, el.evidence_key
                        FROM finance.evidence_links el
                        JOIN finance.transactions t ON t.id = el.transaction_id
                        JOIN finance.accounts a ON a.id = t.account_id
                        WHERE a.is_tracked = true
                          AND (
                              NOT EXISTS (
                                  SELECT 1 FROM finance.transaction_allocations al
                                  WHERE al.transaction_id = t.id
                              )
                              OR t.id = ANY(%s::uuid[])
                          )
                        """,
                        (agent_tx_ids,),
                    )
                else:
                    ev_links = await _fetchall(
                        conn,
                        """
                        SELECT el.transaction_id, el.evidence_key
                        FROM finance.evidence_links el
                        JOIN finance.transactions t ON t.id = el.transaction_id
                        JOIN finance.accounts a ON a.id = t.account_id
                        WHERE a.is_tracked = true
                          AND NOT EXISTS (
                              SELECT 1 FROM finance.transaction_allocations al
                              WHERE al.transaction_id = t.id
                          )
                        """,
                    )
            else:
                ev_links = []

        category_ids_by_slug = {str(r["slug"]): UUID(str(r["id"])) for r in cat_rows}
        evidence_by_tx_id = _resolve_evidence_by_tx_id([dict(r) for r in ev_links], evidence_lookup)

        effective_rules = [dict(r) for r in rules]
        if req.dry_run and req.include_starter_rules:
            existing_slugs = {str(r["slug"]) for r in effective_rules}
            for sr in STARTER_RULES:
                if sr["slug"] not in existing_slugs:
                    sr_cat = (
                        category_ids_by_slug.get(str(sr["category_slug"]))
                        if sr.get("category_slug")
                        else None
                    )
                    effective_rules.append({**sr, "enabled": True, "category_id": sr_cat})
            effective_rules.sort(key=lambda r: (int(r.get("priority", 100)), str(r["slug"])))

        plan = build_static_match_plan(
            unclassified_txs=[dict(r) for r in unclassified],
            all_paypal_outflows=[dict(r) for r in pp_outflows],
            accounts=[dict(r) for r in accounts],
            rules=effective_rules,
            stages=req.stages,
            days_window=req.days_window,
            fx_lookup=fx_lookup,
            category_ids_by_slug=category_ids_by_slug,
            evidence_by_tx_id=evidence_by_tx_id,
            existing_agent_by_tx_id=existing_agent_by_tx_id or None,
            untracked_wire_outs=[dict(r) for r in untracked_wire_outs] or None,
            sample_limit=req.sample_limit,
        )
        summary = plan.to_summary_dict()
        summary["dry_run"] = req.dry_run
        summary["overwrite_agent"] = req.overwrite_agent
        summary["batch_id"] = None

        if req.dry_run or not plan.items:
            return summary

        batch_id = uuid4()
        ow_suffix = (
            f" (overwrote {plan.overwritten_agent_count} LLM match(es))"
            if plan.overwritten_agent_count
            else ""
        )
        reason = (
            f"Agent static matcher ({', '.join(req.stages)}): "
            f"{len(plan.items)} tx(s) matched{ow_suffix}"
        )
        async with self._pools.agent_conn() as conn, conn.transaction():
            await _lock_transactions(conn, [item.tx_id for item in plan.items])
            for item in plan.items:
                await _replace_allocations_with_audit(
                    conn,
                    tx_id=item.tx_id,
                    allocations=[a.model_dump(mode="json") for a in item.allocations],
                    batch_id=batch_id,
                    actor=actor,
                    batch_reason=reason,
                )
        summary["batch_id"] = str(batch_id)
        return summary

    async def get_ledger_overview(self) -> dict[str, Any]:
        """Single-call executive ledger snapshot for AI agents connecting over REST/MCP."""
        async with self._pools.agent_conn() as conn:
            totals = await _fetchone(
                conn,
                """
                SELECT
                    COUNT(*) AS total_transactions,
                    COUNT(*) FILTER (
                        WHERE EXISTS (
                            SELECT 1 FROM finance.transaction_allocations al
                            WHERE al.transaction_id = t.id
                        )
                    ) AS classified_count,
                    MIN(t.booked_at)::date AS min_date,
                    MAX(t.booked_at)::date AS max_date
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE a.is_tracked = true
                """,
            )
            accts = await _fetchall(
                conn,
                """
                SELECT a.id, a.alias, a.provider, a.institution_name, a.account_type, a.currency,
                       COUNT(t.id) AS total_txs,
                       COUNT(t.id) FILTER (
                           WHERE NOT EXISTS (
                               SELECT 1 FROM finance.transaction_allocations al
                               WHERE al.transaction_id = t.id
                           )
                       ) AS unclassified_txs,
                       MIN(t.booked_at)::date AS min_date,
                       MAX(t.booked_at)::date AS max_date
                FROM finance.accounts a
                LEFT JOIN finance.transactions t ON t.account_id = a.id
                WHERE a.is_tracked = true
                GROUP BY a.id
                ORDER BY a.alias ASC
                """,
            )
            counts = await _fetchone(
                conn,
                """
                SELECT
                    (SELECT COUNT(*) FROM finance.categories WHERE is_archived = false)
                        AS categories_count,
                    (SELECT COUNT(*) FROM finance.classification_rules WHERE enabled = true)
                        AS active_rules_count,
                    (SELECT COUNT(*) FROM finance.trips WHERE is_archived = false)
                        AS trips_count,
                    (SELECT COUNT(DISTINCT transaction_id) FROM finance.evidence_links)
                        AS linked_evidence_tx_count,
                    (SELECT COUNT(*) FROM finance.v_latest_positions)
                        AS positions_count,
                    (SELECT COUNT(*) FROM finance.brokerage_events)
                        AS brokerage_events_count
                """,
            )
            new_receipt_row = await _fetchone(conn, _NEW_RECEIPT_REVIEW_COUNT_SQL)
        total_txs = int(totals["total_transactions"]) if totals else 0
        classified_txs = int(totals["classified_count"]) if totals else 0
        unclassified_txs = total_txs - classified_txs
        return _serialize_row(
            {
                "total_transactions": total_txs,
                "classified_count": classified_txs,
                "unclassified_count": unclassified_txs,
                "classified_pct": (
                    round((classified_txs / total_txs) * 100.0, 1) if total_txs > 0 else 0.0
                ),
                "min_date": totals["min_date"] if totals else None,
                "max_date": totals["max_date"] if totals else None,
                "categories_count": int(counts["categories_count"]) if counts else 0,
                "active_rules_count": int(counts["active_rules_count"]) if counts else 0,
                "trips_count": int(counts["trips_count"]) if counts else 0,
                "linked_evidence_tx_count": (
                    int(counts["linked_evidence_tx_count"]) if counts else 0
                ),
                "classified_without_evidence_now_has_receipt": (
                    int(new_receipt_row["cnt"]) if new_receipt_row else 0
                ),
                "positions_count": int(counts["positions_count"]) if counts else 0,
                "brokerage_events_count": int(counts["brokerage_events_count"]) if counts else 0,
                "accounts": [dict(a) for a in accts],
            }
        )

    async def get_unclassified_counterparties(
        self,
        *,
        limit: int = 80,
        min_count: int = 2,
        direction: str = "any",
        account_id: UUID | None = None,
    ) -> list[dict[str, Any]]:
        """Aggregate unclassified transactions by PayPal-unwrapped effective counterparty."""
        clean_dir = direction if direction in {"in", "out"} else None
        async with self._pools.agent_conn() as conn:
            rows = await _fetchall(
                conn,
                """
                SELECT
                    t.booked_at,
                    t.amount,
                    t.currency,
                    t.counterparty_name,
                    t.merchant_raw,
                    t.description,
                    EXISTS (
                        SELECT 1 FROM finance.evidence_links el
                        WHERE el.transaction_id = t.id
                    ) AS has_evidence
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE a.is_tracked = true
                  AND NOT EXISTS (
                      SELECT 1 FROM finance.transaction_allocations al
                      WHERE al.transaction_id = t.id
                  )
                  AND (%s::uuid IS NULL OR t.account_id = %s)
                  AND (%s::text IS NULL
                       OR (%s = 'in' AND t.amount > 0)
                       OR (%s = 'out' AND t.amount < 0))
                """,
                (
                    account_id,
                    account_id,
                    clean_dir,
                    clean_dir,
                    clean_dir,
                ),
            )
        grouped = aggregate_unclassified_counterparties(
            [dict(r) for r in rows],
            limit=limit,
            min_count=min_count,
        )
        return [_serialize_row(item) for item in grouped]

    async def discover_vacation_candidates(
        self,
        *,
        min_year: int | None = None,
        max_year: int | None = None,
        gap_days: int = 5,
    ) -> dict[str, Any]:
        """Scan non-trip-linked transactions for vacation clusters & pre-trip bookings."""
        async with self._pools.agent_conn() as conn:
            accounts = await _fetchall(
                conn,
                """
                SELECT id, alias, provider, institution_name, account_type, currency, is_tracked
                FROM finance.accounts
                WHERE is_tracked = true
                """,
            )
            txs = await _fetchall(
                conn,
                """
                SELECT t.id, t.account_id, a.alias AS account_alias, t.booked_at, t.value_date,
                       t.amount, t.currency, t.counterparty_name, t.merchant_raw, t.description,
                       (SELECT COUNT(*) FROM finance.evidence_links el
                        WHERE el.transaction_id = t.id) AS evidence_count
                FROM finance.transactions t
                JOIN finance.accounts a ON a.id = t.account_id
                WHERE a.is_tracked = true
                  AND t.amount < 0
                  AND NOT EXISTS (
                      SELECT 1 FROM finance.transaction_allocations al
                      WHERE al.transaction_id = t.id
                        AND (al.trip_id IS NOT NULL OR al.flow_type = 'transfer_internal')
                  )
                ORDER BY t.booked_at ASC
                """,
            )
        return discover_vacation_candidates(
            [dict(t) for t in txs],
            [dict(a) for a in accounts],
            gap_days=max(1, min(gap_days, 21)),
            min_year=min_year,
            max_year=max_year,
        )
