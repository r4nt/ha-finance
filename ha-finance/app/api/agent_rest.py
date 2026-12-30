"""Isolated Agent API ASGI application (:8080) exposing REST /api/v1/* and MCP /mcp.

Structurally mounts ZERO admin, re-auth, vault, or sync-mutation routes.
"""

from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import date
from typing import Any
from uuid import UUID

from fastapi import Depends, FastAPI, Query, Request, status
from fastapi.responses import JSONResponse
from mcp.server.transport_security import TransportSecuritySettings
from starlette.types import ASGIApp, Receive, Scope, Send

from app.api.agent_mcp import (
    EvidenceUpstreamError,
    build_agent_mcp_server,
    get_tx_evidence,
    search_tx_evidence,
)
from app.db.repositories import AgentRepository
from app.domain.models import (
    CategoryMoveRequest,
    CategoryUpsertRequest,
    ClassificationRuleUpsertRequest,
    ClassifyBatchRequest,
    EvidenceSearchRequest,
    LinkTransferRequest,
    ListBrokerageEventsQuery,
    ListTransactionsQuery,
    StaticMatchRunRequest,
    TransferCandidatesQuery,
    TripUpsertRequest,
    UntrackedAccountUpsertRequest,
)
from app.evidence.matcher import EvidenceRateLimitError, EvidenceService
from app.fx.bundesbank import BundesbankFxStore, FxRateError
from app.ledger.trips import ClusterBy, YearMode, compute_trip_analytics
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
    fx_store: BundesbankFxStore | None = None,
) -> FastAPI:
    mcp_server = build_agent_mcp_server(agent_repo, evidence_service, fx_store=fx_store)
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
        version="0.4.0",
        docs_url="/api/v1/docs",
        openapi_url="/api/v1/openapi.json",
        lifespan=lifespan,
    )
    app.add_middleware(AgentBearerAuthMiddleware, token_manager=token_manager)

    @app.exception_handler(LookupError)
    async def _handle_not_found(_request: Request, exc: LookupError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content={"detail": str(exc)})

    @app.exception_handler(ValueError)
    async def _handle_validation(_request: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, content={"detail": str(exc)}
        )

    @app.exception_handler(EvidenceRateLimitError)
    async def _handle_rate_limit(_request: Request, exc: EvidenceRateLimitError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS, content={"detail": str(exc)}
        )

    @app.exception_handler(EvidenceUpstreamError)
    async def _handle_upstream(_request: Request, exc: EvidenceUpstreamError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_502_BAD_GATEWAY, content={"detail": str(exc)})

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "surface": "agent_api"}

    @app.get("/api/v1/overview")
    async def get_ledger_overview() -> dict[str, Any]:
        return await agent_repo.get_ledger_overview()

    @app.get("/api/v1/unclassified/counterparties")
    async def get_unclassified_counterparties(
        limit: int = Query(default=80, ge=1, le=250),
        min_count: int = Query(default=2, ge=1, le=500),
        direction: str = Query(default="any"),
        account_id: UUID | None = None,
    ) -> list[dict[str, Any]]:
        return await agent_repo.get_unclassified_counterparties(
            limit=limit,
            min_count=min_count,
            direction=direction,
            account_id=account_id,
        )

    @app.get("/api/v1/trips/discover")
    async def discover_vacation_candidates(
        min_year: int | None = Query(default=None, ge=1990, le=2100),
        max_year: int | None = Query(default=None, ge=1990, le=2100),
        gap_days: int = Query(default=5, ge=1, le=21),
    ) -> dict[str, Any]:
        return await agent_repo.discover_vacation_candidates(
            min_year=min_year,
            max_year=max_year,
            gap_days=gap_days,
        )

    @app.get("/api/v1/accounts")
    async def list_accounts(include_untracked: bool = True) -> list[dict[str, Any]]:
        return await agent_repo.list_accounts(include_untracked=include_untracked)

    @app.get("/api/v1/positions")
    async def list_positions(account_id: UUID | None = None) -> list[dict[str, Any]]:
        return await agent_repo.list_positions(account_id=account_id)

    @app.get("/api/v1/brokerage-events")
    async def list_brokerage_events(
        query: ListBrokerageEventsQuery = Depends(),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return await agent_repo.list_brokerage_events(query)

    @app.post("/api/v1/accounts/untracked")
    async def upsert_untracked_account(req: UntrackedAccountUpsertRequest) -> dict[str, Any]:
        return await agent_repo.upsert_untracked_account(req)

    @app.get("/api/v1/transactions")
    async def list_transactions(
        query: ListTransactionsQuery = Depends(),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return await agent_repo.list_transactions(query)

    @app.get("/api/v1/transactions/{tx_id}")
    async def get_transaction(tx_id: UUID) -> dict[str, Any]:
        return await agent_repo.get_transaction(tx_id)

    @app.get("/api/v1/transactions/{tx_id}/evidence")
    async def get_transaction_evidence(tx_id: UUID) -> list[dict[str, Any]]:
        return await get_tx_evidence(agent_repo, evidence_service, tx_id)

    @app.post("/api/v1/transactions/{tx_id}/evidence/search")
    async def search_transaction_evidence(
        tx_id: UUID, req: EvidenceSearchRequest
    ) -> list[dict[str, Any]]:
        return await search_tx_evidence(agent_repo, evidence_service, tx_id, req)

    @app.get("/api/v1/transactions/{tx_id}/transfer-candidates")
    async def find_transfer_candidates(
        tx_id: UUID,
        query: TransferCandidatesQuery = Depends(),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return await agent_repo.find_transfer_candidates(tx_id, query)

    @app.get("/api/v1/categories")
    async def list_categories(include_archived: bool = False) -> list[dict[str, Any]]:
        return await agent_repo.list_categories(include_archived=include_archived)

    @app.post("/api/v1/categories")
    async def upsert_category(req: CategoryUpsertRequest) -> dict[str, Any]:
        return await agent_repo.upsert_category(req)

    @app.post("/api/v1/categories/{category_id}/move")
    async def move_category(category_id: UUID, req: CategoryMoveRequest) -> dict[str, Any]:
        return await agent_repo.move_category(category_id, req)

    @app.post("/api/v1/categories/{category_id}/archive")
    async def archive_category(category_id: UUID, dry_run: bool = False) -> dict[str, Any]:
        return await agent_repo.archive_category(category_id, dry_run=dry_run)

    @app.get("/api/v1/trips")
    async def list_trips(
        include_archived: bool = False,
        year: int | None = Query(default=None, ge=1990, le=2100),
        trip_type: str | None = Query(default=None, max_length=64),
        region: str | None = Query(default=None, max_length=80),
        tag: str | None = Query(default=None, max_length=64),
    ) -> list[dict[str, Any]]:
        return await agent_repo.list_trips(
            include_archived=include_archived,
            year=year,
            trip_type=trip_type,
            region=region,
            tag=tag,
        )

    @app.post("/api/v1/trips")
    async def upsert_trip(req: TripUpsertRequest) -> dict[str, Any]:
        return await agent_repo.upsert_trip(req)

    @app.post("/api/v1/trips/{trip_id}/archive")
    async def archive_trip(trip_id: UUID, dry_run: bool = False) -> dict[str, Any]:
        return await agent_repo.archive_trip(trip_id, dry_run=dry_run)

    @app.get("/api/v1/rules")
    async def list_rules(include_disabled: bool = False) -> list[dict[str, Any]]:
        return await agent_repo.list_rules(include_disabled=include_disabled)

    @app.post("/api/v1/rules")
    async def upsert_rule(req: ClassificationRuleUpsertRequest) -> dict[str, Any]:
        return await agent_repo.upsert_rule(req)

    @app.delete("/api/v1/rules/{rule_id}")
    async def delete_rule(rule_id: UUID, dry_run: bool = False) -> dict[str, Any]:
        return await agent_repo.delete_rule(rule_id, dry_run=dry_run)

    @app.post("/api/v1/rules/seed-starter")
    async def seed_starter_rules(dry_run: bool = False) -> dict[str, Any]:
        return await agent_repo.seed_starter_categories_and_rules(dry_run=dry_run)

    @app.post("/api/v1/static-match/run")
    async def run_static_matcher(req: StaticMatchRunRequest) -> dict[str, Any]:
        if fx_store is not None:
            for ccy in await agent_repo.list_non_eur_tx_currencies():
                with contextlib.suppress(FxRateError):
                    await fx_store.ensure_loaded(ccy, max_needed_date=date.today())
        fx_fn = fx_store.lookup_rate if fx_store is not None else None
        return await agent_repo.run_static_matcher(
            req,
            fx_lookup=fx_fn,
            evidence_lookup=evidence_service.get_evidence_items,
        )

    @app.get("/api/v1/trips/analytics")
    async def get_trip_analytics(
        year_mode: YearMode = "trip_year",
        cluster_by: ClusterBy = "trip_type",
        year: int | None = Query(default=None, ge=1990, le=2100),
    ) -> dict[str, Any]:
        trips_rows, alloc_rows = await agent_repo.get_trip_analytics_inputs()
        fx_fn = fx_store.lookup_rate if fx_store is not None else None
        return compute_trip_analytics(
            trips_rows,
            alloc_rows,
            fx_lookup=fx_fn,
            year_mode=year_mode,
            cluster_by=cluster_by,
            filter_year=year,
        ).to_dict()

    @app.post("/api/v1/classify")
    async def classify_transactions(req: ClassifyBatchRequest) -> dict[str, Any]:
        return await agent_repo.classify_transactions(req)

    @app.post("/api/v1/transfers/link")
    async def link_transfer(req: LinkTransferRequest) -> dict[str, Any]:
        return await agent_repo.link_transfer(req)

    @app.get("/api/v1/audit")
    async def classification_history(
        tx_id: UUID | None = None,
        batch_id: UUID | None = None,
        limit: int = Query(default=50, ge=1, le=200),
    ) -> list[dict[str, Any]]:
        return await agent_repo.get_classification_history(
            tx_id=tx_id, batch_id=batch_id, limit=limit
        )

    app.mount("/", _McpPathNormalizer(mcp_asgi))
    return app
