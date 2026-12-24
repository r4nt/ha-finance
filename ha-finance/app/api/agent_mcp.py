"""Scoped MCP server delegating cleanly to AgentService with typed Pydantic schemas."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

from mcp.server.mcpserver import MCPServer

from app.api.agent_service import AgentService
from app.domain.models import (
    CategoryMoveRequest,
    CategoryUpsertRequest,
    ClassifiedFilter,
    ClassifyBatchRequest,
    ClassifyItemInput,
    EvidenceSearchRequest,
    FlowType,
    LinkTransferRequest,
    ListTransactionsQuery,
    TransferCandidatesQuery,
    UntrackedAccountUpsertRequest,
)


def build_agent_mcp_server(service: AgentService) -> MCPServer:
    mcp = MCPServer(
        name="ha-finance-agent",
        instructions=(
            "Strictly scoped financial classification interface for ha-finance. "
            "Read transactions and receipt evidence; manage the arbitrary-depth category tree "
            "and untracked own accounts; submit validated split/transfer allocations with dry_run "
            "and atomic audit logging."
        ),
    )

    @mcp.tool()
    async def list_accounts(include_untracked: bool = True) -> list[dict[str, Any]]:
        """List tracked financial accounts and untracked_own pseudo-accounts."""
        return await service.list_accounts(include_untracked=include_untracked)

    @mcp.tool()
    async def list_transactions(
        classified: ClassifiedFilter = "unclassified",
        since: str | None = None,
        until: str | None = None,
        account_id: str | None = None,
        flow_type: FlowType | None = None,
        category_id: str | None = None,
        include_descendants: bool = True,
        tag: str | None = None,
        search: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """List canonical transactions with current allocations and linked evidence keys."""
        query = ListTransactionsQuery(
            classified=classified,
            since=datetime.fromisoformat(since) if since else None,
            until=datetime.fromisoformat(until) if until else None,
            account_id=UUID(account_id) if account_id else None,
            flow_type=flow_type,
            category_id=UUID(category_id) if category_id else None,
            include_descendants=include_descendants,
            tag=tag,
            search=search,
            limit=limit,
            offset=offset,
        )
        return await service.list_transactions(query)

    @mcp.tool()
    async def get_transaction(tx_id: str) -> dict[str, Any]:
        """Get full details for one transaction: allocations and evidence links."""
        return await service.get_transaction(UUID(tx_id))

    @mcp.tool()
    async def get_evidence(tx_id: str) -> list[dict[str, Any]]:
        """Fetch cleaned receipt/email text from the private side KV store for a transaction."""
        return await service.get_evidence(UUID(tx_id))

    @mcp.tool()
    async def search_transaction_evidence(
        tx_id: str,
        keywords: list[str] | None = None,
        days_before: int = 7,
        days_after: int = 7,
        max_per_account: int = 6,
    ) -> list[dict[str, Any]]:
        """Run a transaction-anchored, rate-limited Gmail receipt search and cache in KV."""
        req = EvidenceSearchRequest(
            keywords=keywords or [],
            days_before=days_before,
            days_after=days_after,
            max_per_account=max_per_account,
        )
        return await service.search_transaction_evidence(UUID(tx_id), req)

    @mcp.tool()
    async def list_categories(include_archived: bool = False) -> list[dict[str, Any]]:
        """Return the full arbitrary-depth category hierarchy with resolved paths and metadata."""
        return await service.list_categories(include_archived=include_archived)

    @mcp.tool()
    async def upsert_category(
        slug: str,
        name: str,
        parent_id: str | None = None,
        default_flow_type: FlowType | None = None,
        metadata: dict[str, Any] | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Create or update a category node at any depth in the category tree."""
        return await service.upsert_category(
            CategoryUpsertRequest(
                slug=slug,
                name=name,
                parent_id=UUID(parent_id) if parent_id else None,
                default_flow_type=default_flow_type,
                metadata=metadata or {},
                dry_run=dry_run,
            )
        )

    @mcp.tool()
    async def move_category(
        category_id: str, new_parent_id: str | None = None, dry_run: bool = False
    ) -> dict[str, Any]:
        """Reparent a category node (with cycle detection)."""
        return await service.move_category(
            UUID(category_id),
            CategoryMoveRequest(
                new_parent_id=UUID(new_parent_id) if new_parent_id else None,
                dry_run=dry_run,
            ),
        )

    @mcp.tool()
    async def archive_category(category_id: str, dry_run: bool = False) -> dict[str, Any]:
        """Soft-archive a category (never hard-deletes historical references)."""
        return await service.archive_category(UUID(category_id), dry_run=dry_run)

    @mcp.tool()
    async def upsert_untracked_account(
        slug: str,
        name: str,
        currency: str = "EUR",
        metadata: dict[str, Any] | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Register an untracked own account (e.g. trade_republic_pre_sync) for capital flows."""
        return await service.upsert_untracked_account(
            UntrackedAccountUpsertRequest(
                slug=slug,
                name=name,
                currency=currency,
                metadata=metadata or {},
                dry_run=dry_run,
            )
        )

    @mcp.tool()
    async def find_transfer_candidates(
        tx_id: str, days_window: int = 5, amount_tolerance: str = "0.02"
    ) -> list[dict[str, Any]]:
        """Find opposite-sign candidate transfer legs across other tracked accounts."""
        query = TransferCandidatesQuery(
            days_window=days_window,
            amount_tolerance=Decimal(amount_tolerance),
        )
        return await service.find_transfer_candidates(UUID(tx_id), query)

    @mcp.tool()
    async def classify_transactions(
        batch_reason: str,
        items: list[ClassifyItemInput],
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Atomically validate and replace split/transfer allocations for a transaction batch."""
        return await service.classify_transactions(
            ClassifyBatchRequest(batch_reason=batch_reason, dry_run=dry_run, items=items)
        )

    @mcp.tool()
    async def link_transfer(
        tx_id_a: str,
        tx_id_b: str,
        fee_tx_id: str | None = None,
        note: str | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Link two opposite-sign transactions as paired internal transfer legs."""
        return await service.link_transfer(
            LinkTransferRequest(
                tx_id_a=UUID(tx_id_a),
                tx_id_b=UUID(tx_id_b),
                fee_tx_id=UUID(fee_tx_id) if fee_tx_id else None,
                note=note,
                dry_run=dry_run,
            )
        )

    @mcp.tool()
    async def get_classification_history(
        tx_id: str | None = None, batch_id: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        """Inspect append-only classification audit history by transaction or batch_id."""
        return await service.get_classification_history(
            tx_id=UUID(tx_id) if tx_id else None,
            batch_id=UUID(batch_id) if batch_id else None,
            limit=limit,
        )

    return mcp
