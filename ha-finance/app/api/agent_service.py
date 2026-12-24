"""Unified AgentService shared by both REST (/api/v1/*) and MCP (/mcp) transports."""

from __future__ import annotations

import logging
from datetime import datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

from app.connectors.gmail import GmailConnectorError
from app.db.repositories import AgentRepository
from app.domain.models import (
    CategoryMoveRequest,
    CategoryUpsertRequest,
    ClassifyBatchRequest,
    EvidenceSearchRequest,
    LinkTransferRequest,
    ListTransactionsQuery,
    TransferCandidatesQuery,
    UntrackedAccountUpsertRequest,
)
from app.evidence.matcher import EvidenceService

logger = logging.getLogger(__name__)

# Server-enforced actor identity for all writes over the Agent API (:8080)
AGENT_API_ACTOR = "agent_api"


class EvidenceUpstreamError(RuntimeError):
    """Sanitized upstream error raised when Gmail evidence lookup fails."""


class AgentService:
    """Single source of truth for validation, evidence orchestration, and agent-scoped writes."""

    def __init__(self, repo: AgentRepository, evidence: EvidenceService) -> None:
        self._repo = repo
        self._evidence = evidence

    async def list_accounts(self, *, include_untracked: bool = True) -> list[dict[str, Any]]:
        return await self._repo.list_accounts(include_untracked=include_untracked)

    async def upsert_untracked_account(self, req: UntrackedAccountUpsertRequest) -> dict[str, Any]:
        return await self._repo.upsert_untracked_account(req)

    async def list_transactions(self, query: ListTransactionsQuery) -> list[dict[str, Any]]:
        return await self._repo.list_transactions(query)

    async def get_transaction(self, tx_id: UUID) -> dict[str, Any]:
        tx = await self._repo.get_transaction(tx_id)
        if tx is None:
            raise LookupError(f"Transaction {tx_id} not found")
        return tx

    async def get_evidence(self, tx_id: UUID) -> list[dict[str, Any]]:
        tx = await self.get_transaction(tx_id)
        keys = [link["evidence_key"] for link in tx.get("evidence_links", [])]
        return self._evidence.get_evidence_items(keys)

    async def search_transaction_evidence(
        self, tx_id: UUID, req: EvidenceSearchRequest
    ) -> list[dict[str, Any]]:
        tx = await self.get_transaction(tx_id)
        try:
            matches = await self._evidence.match_for_transaction(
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
            await self._repo.link_agent_evidence(
                transaction_id=tx_id,
                evidence_key=str(msg["evidence_key"]),
                source_account=str(msg.get("account_alias") or "gmail"),
            )
        return matches

    async def find_transfer_candidates(
        self, tx_id: UUID, query: TransferCandidatesQuery
    ) -> list[dict[str, Any]]:
        return await self._repo.find_transfer_candidates(tx_id, query)

    async def list_categories(self, *, include_archived: bool = False) -> list[dict[str, Any]]:
        return await self._repo.list_categories(include_archived=include_archived)

    async def upsert_category(self, req: CategoryUpsertRequest) -> dict[str, Any]:
        return await self._repo.upsert_category(req)

    async def move_category(self, category_id: UUID, req: CategoryMoveRequest) -> dict[str, Any]:
        return await self._repo.move_category(category_id, req)

    async def archive_category(self, category_id: UUID, *, dry_run: bool = False) -> dict[str, Any]:
        return await self._repo.archive_category(category_id, dry_run=dry_run)

    async def classify_transactions(self, req: ClassifyBatchRequest) -> dict[str, Any]:
        return await self._repo.classify_transactions(req, actor=AGENT_API_ACTOR)

    async def link_transfer(self, req: LinkTransferRequest) -> dict[str, Any]:
        return await self._repo.link_transfer(req, actor=AGENT_API_ACTOR)

    async def get_classification_history(
        self, *, tx_id: UUID | None = None, batch_id: UUID | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        return await self._repo.get_classification_history(
            tx_id=tx_id, batch_id=batch_id, limit=limit
        )
