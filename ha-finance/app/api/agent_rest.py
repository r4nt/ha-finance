"""Isolated Agent API ASGI application (:8080) exposing REST /api/v1/* and MCP /mcp.

Structurally mounts ZERO admin, re-auth, vault, or sync-mutation routes.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query, status
from mcp.server.transport_security import TransportSecuritySettings
from starlette.types import ASGIApp, Receive, Scope, Send

from app.api.agent_mcp import build_agent_mcp_server
from app.api.agent_service import AgentService, EvidenceUpstreamError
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
from app.evidence.matcher import EvidenceRateLimitError, EvidenceService
from app.security.auth import AgentBearerAuthMiddleware
from app.security.vault import AgentTokenManager


class _McpPathNormalizer:
    """Serve MCP directly on both /mcp and /mcp/ without Starlette 307 redirects."""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope.get("path") == "/mcp/":
            scope = {**scope, "path": "/mcp"}
        await self._app(scope, receive, send)


def create_agent_app(
    *,
    agent_repo: AgentRepository,
    evidence_service: EvidenceService,
    token_manager: AgentTokenManager,
) -> FastAPI:
    service = AgentService(agent_repo, evidence_service)
    mcp_server = build_agent_mcp_server(service)
    # :8080 is bound solely to the internal hassio Docker network (reached via
    # dynamic <hash>-ha-finance:8080 hostnames) and protected by Bearer AGENT_TOKEN.
    mcp_asgi = mcp_server.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with mcp_server.session_manager.run():
            yield

    app = FastAPI(
        title="ha-finance Scoped Agent API",
        version="0.1.0",
        docs_url="/api/v1/docs",
        openapi_url="/api/v1/openapi.json",
        lifespan=lifespan,
    )
    app.add_middleware(AgentBearerAuthMiddleware, token_manager=token_manager)

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "surface": "agent_api"}

    @app.get("/api/v1/accounts")
    async def list_accounts(include_untracked: bool = True) -> list[dict[str, Any]]:
        return await service.list_accounts(include_untracked=include_untracked)

    @app.post("/api/v1/accounts/untracked")
    async def upsert_untracked_account(req: UntrackedAccountUpsertRequest) -> dict[str, Any]:
        try:
            return await service.upsert_untracked_account(req)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
            ) from exc

    @app.get("/api/v1/transactions")
    async def list_transactions(
        query: ListTransactionsQuery = Depends(),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return await service.list_transactions(query)

    @app.get("/api/v1/transactions/{tx_id}")
    async def get_transaction(tx_id: UUID) -> dict[str, Any]:
        try:
            return await service.get_transaction(tx_id)
        except LookupError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @app.get("/api/v1/transactions/{tx_id}/evidence")
    async def get_transaction_evidence(tx_id: UUID) -> list[dict[str, Any]]:
        try:
            return await service.get_evidence(tx_id)
        except LookupError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @app.post("/api/v1/transactions/{tx_id}/evidence/search")
    async def search_transaction_evidence(
        tx_id: UUID, req: EvidenceSearchRequest
    ) -> list[dict[str, Any]]:
        try:
            return await service.search_transaction_evidence(tx_id, req)
        except LookupError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except EvidenceRateLimitError as exc:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)
            ) from exc
        except EvidenceUpstreamError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    @app.get("/api/v1/transactions/{tx_id}/transfer-candidates")
    async def find_transfer_candidates(
        tx_id: UUID,
        query: TransferCandidatesQuery = Depends(),  # noqa: B008
    ) -> list[dict[str, Any]]:
        try:
            return await service.find_transfer_candidates(tx_id, query)
        except LookupError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @app.get("/api/v1/categories")
    async def list_categories(include_archived: bool = False) -> list[dict[str, Any]]:
        return await service.list_categories(include_archived=include_archived)

    @app.post("/api/v1/categories")
    async def upsert_category(req: CategoryUpsertRequest) -> dict[str, Any]:
        try:
            return await service.upsert_category(req)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
            ) from exc

    @app.post("/api/v1/categories/{category_id}/move")
    async def move_category(category_id: UUID, req: CategoryMoveRequest) -> dict[str, Any]:
        try:
            return await service.move_category(category_id, req)
        except LookupError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
            ) from exc

    @app.post("/api/v1/categories/{category_id}/archive")
    async def archive_category(category_id: UUID, dry_run: bool = False) -> dict[str, Any]:
        try:
            return await service.archive_category(category_id, dry_run=dry_run)
        except LookupError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @app.post("/api/v1/classify")
    async def classify_transactions(req: ClassifyBatchRequest) -> dict[str, Any]:
        try:
            return await service.classify_transactions(req)
        except LookupError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
            ) from exc

    @app.post("/api/v1/transfers/link")
    async def link_transfer(req: LinkTransferRequest) -> dict[str, Any]:
        try:
            return await service.link_transfer(req)
        except LookupError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
            ) from exc

    @app.get("/api/v1/audit")
    async def classification_history(
        tx_id: UUID | None = None,
        batch_id: UUID | None = None,
        limit: int = Query(default=50, ge=1, le=200),
    ) -> list[dict[str, Any]]:
        return await service.get_classification_history(tx_id=tx_id, batch_id=batch_id, limit=limit)

    # Mount MCP at "/" (handling /mcp and /mcp/ directly with zero 307 redirects)
    app.mount("/", _McpPathNormalizer(mcp_asgi))
    return app
