"""Scoped MCP server and shared evidence helpers calling AgentRepository directly."""

from __future__ import annotations

import logging
from datetime import datetime
from decimal import Decimal
from typing import Annotated, Any
from uuid import UUID

from mcp.server.mcpserver import MCPServer
from pydantic import Field

from app.connectors.gmail import GmailConnectorError
from app.db.repositories import AgentRepository
from app.domain.models import (
    BrokerageEventType,
    CategoryMoveRequest,
    CategoryUpsertRequest,
    ClassifiedFilter,
    ClassifyBatchRequest,
    ClassifyItemInput,
    EvidenceSearchRequest,
    FlowType,
    LinkTransferRequest,
    ListBrokerageEventsQuery,
    ListTransactionsQuery,
    TransferCandidatesQuery,
    UntrackedAccountUpsertRequest,
)
from app.evidence.matcher import EvidenceService

logger = logging.getLogger(__name__)


class EvidenceUpstreamError(RuntimeError):
    """Sanitized upstream error raised when Gmail evidence lookup fails."""


async def get_tx_evidence(
    repo: AgentRepository, evidence: EvidenceService, tx_id: UUID
) -> list[dict[str, Any]]:
    tx = await repo.get_transaction(tx_id)
    keys = [link["evidence_key"] for link in tx.get("evidence_links", [])]
    return evidence.get_evidence_items(keys)


async def search_tx_evidence(
    repo: AgentRepository, evidence: EvidenceService, tx_id: UUID, req: EvidenceSearchRequest
) -> list[dict[str, Any]]:
    tx = await repo.get_transaction(tx_id)
    try:
        matches = await evidence.match_for_transaction(
            booked_at=datetime.fromisoformat(tx["booked_at"]),
            amount=Decimal(str(tx["amount"])),
            merchant_text=str(tx.get("merchant_raw") or ""),
            description=str(tx.get("description") or ""),
            extra_keywords=req.keywords or None,
            days_before=req.days_before,
            days_after=req.days_after,
            max_per_account=req.max_per_account,
            rate_limit_tx_key=str(tx_id),
        )
    except GmailConnectorError as exc:
        logger.warning("Upstream Gmail evidence search failed for tx %s: %s", tx_id, exc)
        raise EvidenceUpstreamError("Gmail evidence search temporarily unavailable") from exc

    for msg in matches:
        await repo.link_agent_evidence(
            transaction_id=tx_id,
            evidence_key=str(msg["evidence_key"]),
            source_account=str(msg.get("account_alias") or "gmail"),
        )
    return matches


def build_agent_mcp_server(repo: AgentRepository, evidence: EvidenceService) -> MCPServer:
    mcp = MCPServer(
        name="ha-finance-agent",
        instructions=(
            "Strictly scoped financial classification interface for ha-finance. "
            "Read transactions and receipt evidence; manage categories and untracked own accounts; "
            "submit validated split/transfer allocations with dry_run and atomic audit logging."
        ),
    )

    @mcp.tool()
    async def list_accounts(include_untracked: bool = True) -> list[dict[str, Any]]:
        """List tracked financial accounts and untracked_own pseudo-accounts."""
        return await repo.list_accounts(include_untracked=include_untracked)

    @mcp.tool()
    async def list_positions(account_id: UUID | None = None) -> list[dict[str, Any]]:
        """List latest brokerage holdings snapshots across tracked brokerage accounts."""
        return await repo.list_positions(account_id=account_id)

    @mcp.tool()
    async def list_brokerage_events(
        account_id: UUID | None = None,
        event_type: BrokerageEventType | None = None,
        tax_year: Annotated[int | None, Field(ge=1990, le=2100)] = None,
        isin: Annotated[str | None, Field(max_length=20)] = None,
        limit: Annotated[int, Field(ge=1, le=500)] = 100,
        offset: Annotated[int, Field(ge=0, le=100_000)] = 0,
    ) -> list[dict[str, Any]]:
        """List read-only brokerage trades, dividends, and German/US tax lines."""
        return await repo.list_brokerage_events(
            ListBrokerageEventsQuery(
                account_id=account_id,
                event_type=event_type,
                tax_year=tax_year,
                isin=isin,
                limit=limit,
                offset=offset,
            )
        )

    @mcp.tool()
    async def list_transactions(
        classified: ClassifiedFilter = "unclassified",
        since: datetime | None = None,
        until: datetime | None = None,
        account_id: UUID | None = None,
        flow_type: FlowType | None = None,
        category_id: UUID | None = None,
        include_descendants: bool = True,
        tag: Annotated[str | None, Field(max_length=64)] = None,
        search: Annotated[str | None, Field(max_length=200)] = None,
        limit: Annotated[int, Field(ge=1, le=500)] = 100,
        offset: Annotated[int, Field(ge=0, le=100_000)] = 0,
    ) -> list[dict[str, Any]]:
        """List canonical transactions with current allocations and linked evidence keys."""
        return await repo.list_transactions(
            ListTransactionsQuery(
                classified=classified,
                since=since,
                until=until,
                account_id=account_id,
                flow_type=flow_type,
                category_id=category_id,
                include_descendants=include_descendants,
                tag=tag,
                search=search,
                limit=limit,
                offset=offset,
            )
        )

    @mcp.tool()
    async def get_transaction(tx_id: UUID) -> dict[str, Any]:
        """Get full details for one transaction: allocations and evidence links."""
        return await repo.get_transaction(tx_id)

    @mcp.tool()
    async def get_evidence(tx_id: UUID) -> list[dict[str, Any]]:
        """Fetch cleaned receipt/email text from the private side KV store for a transaction."""
        return await get_tx_evidence(repo, evidence, tx_id)

    @mcp.tool()
    async def search_transaction_evidence(
        tx_id: UUID,
        keywords: Annotated[list[str] | None, Field(max_length=5)] = None,
        days_before: Annotated[int, Field(ge=0, le=14)] = 7,
        days_after: Annotated[int, Field(ge=0, le=14)] = 7,
        max_per_account: Annotated[int, Field(ge=1, le=10)] = 6,
    ) -> list[dict[str, Any]]:
        """Run a transaction-anchored, rate-limited Gmail receipt search and cache in KV."""
        req = EvidenceSearchRequest(
            keywords=keywords or [],
            days_before=days_before,
            days_after=days_after,
            max_per_account=max_per_account,
        )
        return await search_tx_evidence(repo, evidence, tx_id, req)

    @mcp.tool()
    async def list_categories(include_archived: bool = False) -> list[dict[str, Any]]:
        """Return the full arbitrary-depth category hierarchy with resolved paths and metadata."""
        return await repo.list_categories(include_archived=include_archived)

    @mcp.tool()
    async def upsert_category(
        slug: str,
        name: str,
        parent_id: UUID | None = None,
        default_flow_type: FlowType | None = None,
        metadata: dict[str, Any] | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Create or update a category node at any depth in the category tree."""
        return await repo.upsert_category(
            CategoryUpsertRequest(
                slug=slug,
                name=name,
                parent_id=parent_id,
                default_flow_type=default_flow_type,
                metadata=metadata or {},
                dry_run=dry_run,
            )
        )

    @mcp.tool()
    async def move_category(
        category_id: UUID, new_parent_id: UUID | None = None, dry_run: bool = False
    ) -> dict[str, Any]:
        """Reparent a category node (with cycle detection)."""
        return await repo.move_category(
            category_id, CategoryMoveRequest(new_parent_id=new_parent_id, dry_run=dry_run)
        )

    @mcp.tool()
    async def archive_category(category_id: UUID, dry_run: bool = False) -> dict[str, Any]:
        """Soft-archive a category (never hard-deletes historical references)."""
        return await repo.archive_category(category_id, dry_run=dry_run)

    @mcp.tool()
    async def upsert_untracked_account(
        slug: str,
        name: str,
        currency: str = "EUR",
        metadata: dict[str, Any] | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Register an untracked own account (e.g. trade_republic_pre_sync) for capital flows."""
        return await repo.upsert_untracked_account(
            UntrackedAccountUpsertRequest(
                slug=slug, name=name, currency=currency, metadata=metadata or {}, dry_run=dry_run
            )
        )

    @mcp.tool()
    async def find_transfer_candidates(
        tx_id: UUID,
        days_window: Annotated[int, Field(ge=1, le=30)] = 5,
        amount_tolerance: Decimal = Decimal("0.02"),
    ) -> list[dict[str, Any]]:
        """Find opposite-sign candidate transfer legs across other tracked accounts."""
        return await repo.find_transfer_candidates(
            tx_id,
            TransferCandidatesQuery(days_window=days_window, amount_tolerance=amount_tolerance),
        )

    @mcp.tool()
    async def classify_transactions(
        batch_reason: str, items: list[ClassifyItemInput], dry_run: bool = False
    ) -> dict[str, Any]:
        """Atomically validate and replace split/transfer allocations for a transaction batch."""
        return await repo.classify_transactions(
            ClassifyBatchRequest(batch_reason=batch_reason, dry_run=dry_run, items=items)
        )

    @mcp.tool()
    async def link_transfer(
        tx_id_a: UUID,
        tx_id_b: UUID,
        fee_tx_id: UUID | None = None,
        note: Annotated[str | None, Field(max_length=500)] = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Link two opposite-sign transactions as paired internal transfer legs."""
        return await repo.link_transfer(
            LinkTransferRequest(
                tx_id_a=tx_id_a, tx_id_b=tx_id_b, fee_tx_id=fee_tx_id, note=note, dry_run=dry_run
            )
        )

    @mcp.tool()
    async def get_classification_history(
        tx_id: UUID | None = None,
        batch_id: UUID | None = None,
        limit: Annotated[int, Field(ge=1, le=200)] = 50,
    ) -> list[dict[str, Any]]:
        """Inspect append-only classification audit history by transaction or batch_id."""
        return await repo.get_classification_history(tx_id=tx_id, batch_id=batch_id, limit=limit)

    return mcp
