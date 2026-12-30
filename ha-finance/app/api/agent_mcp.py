"""Scoped MCP server and shared evidence helpers calling AgentRepository directly."""

from __future__ import annotations

import contextlib
import logging
import re
from datetime import date, datetime
from decimal import Decimal
from typing import Annotated, Any
from uuid import UUID

from mcp.server.mcpserver import MCPServer
from pydantic import Field

from app.connectors.gmail import GmailConnectorError
from app.db.repositories import AgentRepository
from app.domain.models import (
    AccountType,
    BrokerageEventType,
    CategoryMoveRequest,
    CategoryUpsertRequest,
    ClassificationRuleUpsertRequest,
    ClassifiedFilter,
    ClassifyBatchRequest,
    ClassifyItemInput,
    EvidenceSearchRequest,
    FlowType,
    LinkTransferRequest,
    ListBrokerageEventsQuery,
    ListTransactionsQuery,
    RuleDirection,
    StaticMatchRunRequest,
    StaticStage,
    TransferCandidatesQuery,
    TripUpsertRequest,
    UntrackedAccountUpsertRequest,
)
from app.evidence.matcher import EvidenceService
from app.fx.bundesbank import BundesbankFxStore, FxRateError
from app.ledger.trips import ClusterBy, YearMode, compute_trip_analytics

logger = logging.getLogger(__name__)


class EvidenceUpstreamError(RuntimeError):
    """Sanitized upstream error raised when Gmail evidence lookup fails."""


_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff\u00ad]+")


def _clean_evidence_item(item: dict[str, Any]) -> dict[str, Any]:
    cleaned = dict(item)
    for k in ("text_body", "snippet", "subject"):
        val = cleaned.get(k)
        if isinstance(val, str) and val:
            txt = _ZERO_WIDTH_RE.sub("", val)
            txt = re.sub(r"[ \t]{3,}", "  ", txt)
            txt = re.sub(r"\n{3,}", "\n\n", txt).strip()
            cleaned[k] = txt
    return cleaned


async def get_tx_evidence(
    repo: AgentRepository, evidence: EvidenceService, tx_id: UUID
) -> list[dict[str, Any]]:
    tx = await repo.get_transaction(tx_id)
    keys = [link["evidence_key"] for link in tx.get("evidence_links", [])]
    return [_clean_evidence_item(it) for it in evidence.get_evidence_items(keys)]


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


_AGENT_PLAYBOOK_MD = """# ha-finance Agent Classification & Vacation Discovery Playbook

You are connected to the scoped, read-and-classify MCP server for `ha-finance`.
All mutations are atomic, schema-validated, support `dry_run=true`, and write a full audit log
with one-click rollback. Raw bank transactions, balances, and credentials are immutable.

## Golden Rules (Always Follow)
1. **Deterministic first, LLM second:** Always run `seed_starter_rules` and
   `run_static_matcher(dry_run=True)` BEFORE classifying individual transactions. This eliminates
   internal transfers, credit-card settlements, PayPal pass-through double-counting, cross-currency
   brokerage wires, salaries, dividends, and bank taxes deterministically.
2. **Never create static rules for opaque aggregators:** Merchants flagged with
   `is_opaque_hint=true` (`Amazon`, `PayPal`, `Apple.com/bill`, `Klarna`, `ATM/Cash`, payment
   facilitators) span many categories. Always inspect linked receipts via `get_evidence(tx_id)` or
   `search_transaction_evidence(tx_id)` and split multi-item orders with multiple allocations.
3. **Preview before committing:** Use `dry_run=True` on `run_static_matcher` (pass
   `include_starter_rules=True` to preview built-in rules before seeding), `upsert_rule`
   (returns `matched_unclassified_count` + `sample_matches` and accepts `category_slug`),
   `upsert_trip`, and `classify_transactions` whenever making large changes.
   Tip for German bank statements: line wraps occasionally split words (e.g. `Familien kasse`),
   so prefer flexible regexes when matching long merchant names.
4. **Clear audit batches:** Group related classifications into cohesive batches with descriptive
   `batch_reason` strings so the user can inspect or roll back any single batch cleanly.
5. **Vacations are orthogonal to categories:** Every vacation expense gets BOTH a category
   (`Vacation & Travel -> Flights & Rail`, `Lodging & Rentals`, `Food & Dining`, `Activities &
   Day Trips`, `Local Transport & Car`, `Souvenirs & Shopping`, `Insurance, Visa & Fees`) AND a
   `trip_id` pointing to the first-class `finance.trips` record so pre-trip bookings from the
   previous year, on-trip spend, and post-trip refunds roll up cleanly into the trip year.

## Workflow A — First-Time / Full Ledger Onboarding
1. Call `get_ledger_overview()` to see total/unclassified counts, date range, accounts, rules,
   categories, and trips.
2. Call `list_categories()` and `list_rules()`. If empty, call `seed_starter_rules(dry_run=False)`
   to create the starter category tree and built-in German/EU accounting rules.
3. Call `run_static_matcher(dry_run=True)` and review stage counts (`transfers`,
   `paypal_passthrough`, `fx_wires`, `refunds`, `amazon_evidence`, `rules`) and sample matches.
   If clean, run with `dry_run=False`.
4. Call `get_unclassified_counterparties(limit=80, min_count=3)` to discover the top recurring
   unclassified merchants (bank PayPal wrappers like `PayPal Europe S.a.r.l.` / `PAYPAL..MERCHANT`
   are automatically unwrapped to their real inner merchant, with `paypal_wrapped_count` indicating
   rows where `full_text_regex` / `description_regex` should be used for static rules).
   - For unambiguous single-purpose merchants (`is_opaque_hint=False`, e.g., supermarkets,
     bakeries, utilities, telecoms, streaming subscriptions, insurance, gyms), create
     priority-ordered rules via `upsert_rule(...)`, preview with
     `run_static_matcher(stages=["rules"], dry_run=True)`, and apply!
   - Skip `is_opaque_hint=True` merchants for static rules; classify them individually using
     `get_evidence(tx_id)` / `search_transaction_evidence(tx_id)`.
5. Classify remaining long-tail singletons in batches of 30–50 via `classify_transactions`.

## Workflow B — Incremental Sync (Daily / Weekly)
1. Call `get_ledger_overview()` to see how many newly synced transactions are unclassified (and
   check `classified_without_evidence_now_has_receipt` to see if any prior LLM classifications
   without receipts now have newly imported Gmail or Amazon GDPR receipts).
2. Call `run_static_matcher(dry_run=True)` then `dry_run=False` to auto-match new transfers,
   PayPal pass-throughs, salaries, and existing static merchant rules.
   - If you just added new static rules or imported new Amazon/Gmail receipts and want static
     rules to upgrade earlier LLM guesses, pass `overwrite_agent=True` (preview with
     `dry_run=True` first; it preserves vacation `trip_id`, never touches manual UI edits or
     `manual`/`pinned` tags, skips no-ops, and logs an atomic 1-click-rollback audit batch).
3. Fetch remaining unclassified rows via `list_transactions(classified="unclassified", limit=100)`.
4. For opaque merchants, call `get_evidence(tx_id)` (or `search_transaction_evidence(tx_id)` if no
   receipt is cached yet), classify in clean batches, and promote any newly recurring single-purpose
   merchant via `upsert_rule(...)`.

## Workflow C — Vacation & Trip Auto-Discovery
1. Call `list_trips()` and `discover_vacation_candidates()` to find candidate on-trip date
   windows (foreign currency bursts, hotels, resorts, rental cars, ski lifts) and standalone
   pre-trip bookings (airlines, Booking.com, Airbnb, tour operators).
2. For high-value pre-trip bookings with `evidence_count > 0` (or airline/Booking/Airbnb rows),
   call `get_evidence(tx_id)` (or `search_transaction_evidence(tx_id)`) to extract actual travel
   dates and destination from email confirmations.
3. Pair pre-trip bookings with their matching on-trip cluster, assign clean metadata
   (`start_date`, `end_date`, `destination`, `country`, `region`, `trip_type` like `ski`/`beach`/
   `city`/`roadtrip`/`long-haul`, `travelers_count`, `tags`), and present the proposed table to
   the user (or run `upsert_trip(..., dry_run=True)`).
4. Once approved, call `upsert_trip(...)`, fetch all transactions in each trip window via
   `list_transactions(classified="all", since=..., until=...)`, and attach `trip_id` +
   `Vacation & Travel` subcategories via `classify_transactions(...)`.
5. Call `get_trip_analytics(year_mode="trip_year")` vs `year_mode="payment_year"` to verify
   cross-year accrual totals.
"""


def build_agent_mcp_server(
    repo: AgentRepository,
    evidence: EvidenceService,
    *,
    fx_store: BundesbankFxStore | None = None,
) -> MCPServer:
    mcp = MCPServer(
        name="ha-finance-agent",
        instructions=(
            "Scoped financial classification, static-rule, and vacation-tracking interface for "
            "ha-finance (v0.4.0). ALWAYS start by calling get_ledger_overview() and reading the "
            "ha-finance://playbook resource (or built-in prompts: onboarding_full_classification, "
            "incremental_sync_classification, discover_and_tag_vacations). "
            "Run deterministic static matching (seed_starter_rules + run_static_matcher) BEFORE "
            "LLM classification, never create blanket static rules for opaque merchants "
            "(Amazon/PayPal/Apple/Klarna/generic card placeholders), and use dry_run=True to "
            "preview rule matches and large changes."
        ),
    )

    @mcp.resource(
        "ha-finance://playbook",
        name="Classification & Vacation Discovery Playbook",
        description="Repeatable step-by-step workflow for onboarding, incremental sync, and trips.",
        mime_type="text/markdown",
    )
    def read_playbook() -> str:
        return _AGENT_PLAYBOOK_MD

    @mcp.prompt(
        name="onboarding_full_classification",
        description="Repeatable workflow to classify a fresh or large unclassified ledger safely.",
    )
    def prompt_onboarding_full(dry_run_only: bool = True) -> str:
        mode_note = (
            "Stay strictly in DRY-RUN mode (dry_run=True) and produce an actionable proposal "
            "without mutating the database."
            if dry_run_only
            else "Preview each stage with dry_run=True first, then apply clean audited batches."
        )
        return (
            f"Run the ha-finance full onboarding workflow. {mode_note}\n\n"
            "Steps:\n"
            "1. Call get_ledger_overview(), list_categories(), and list_rules().\n"
            "2. Check if starter categories/rules are present; preview or seed via "
            "seed_starter_rules.\n"
            "3. Call run_static_matcher(dry_run=True) to quantify deterministic internal "
            "transfers, credit card settlements, PayPal pass-through deduplication, cross-currency "
            "wires, and built-in rules.\n"
            "4. Call get_unclassified_counterparties(limit=80, min_count=3) to identify top "
            "recurring merchants. Separate clean single-purpose merchants (propose static rules) "
            "from opaque aggregators (is_opaque_hint=true -> inspect Gmail receipts via "
            "get_evidence instead of static rules).\n"
            "5. Summarize coverage %, proposed static rules, opaque merchant counts, and next "
            "steps concisely."
        )

    @mcp.prompt(
        name="incremental_sync_classification",
        description="Fast routine workflow to classify newly synced transactions after bank sync.",
    )
    def prompt_incremental_sync() -> str:
        return (
            "Run the ha-finance incremental classification workflow:\n"
            "1. Call get_ledger_overview() to check unclassified_count.\n"
            "2. Call run_static_matcher(dry_run=True), inspect samples, and apply if clean.\n"
            "3. Call list_transactions(classified='unclassified', limit=100) for remaining rows.\n"
            "4. For opaque merchants (Amazon/PayPal/Apple), call get_evidence(tx_id) or "
            "search_transaction_evidence(tx_id) before classifying.\n"
            "5. Promote any newly recurring single-purpose merchant via upsert_rule()."
        )

    @mcp.prompt(
        name="discover_and_tag_vacations",
        description="Auto-discover past vacations, match cross-year bookings, and tag trips.",
    )
    def prompt_discover_vacations(
        min_year: int | None = None,
        dry_run_only: bool = True,
    ) -> str:
        yr_arg = f"min_year={min_year}" if min_year else "all available years"
        mode_note = (
            "Do NOT write trips or classifications yet; present a structured proposal."
            if dry_run_only
            else "Preview via dry_run=True, then create trips and attach trip_id in batches."
        )
        return (
            f"Run the ha-finance vacation discovery workflow for {yr_arg}. {mode_note}\n\n"
            "Steps:\n"
            "1. Call list_trips() and discover_vacation_candidates() to find on-trip travel "
            "clusters and standalone airline/hotel/Airbnb/Booking pre-trip payments.\n"
            "2. For bookings with evidence_count > 0, call get_evidence(tx_id) to read exact "
            "travel dates and destinations from email confirmations.\n"
            "3. Match pre-trip bookings (even from the prior calendar year!) to their trip window, "
            "infer region and trip_type (ski, beach, city, roadtrip, long-haul, family), and "
            "produce a clean per-trip summary table with estimated cross-year totals."
        )

    @mcp.tool()
    async def get_ledger_overview() -> dict[str, Any]:
        """Single-call executive snapshot: counts, date range, accounts, rules, trips, receipts."""
        return await repo.get_ledger_overview()

    @mcp.tool()
    async def get_unclassified_counterparties(
        limit: Annotated[int, Field(ge=1, le=250)] = 80,
        min_count: Annotated[int, Field(ge=1, le=500)] = 2,
        direction: RuleDirection = "any",
        account_id: UUID | None = None,
    ) -> list[dict[str, Any]]:
        """Group unclassified transactions by PayPal-unwrapped merchant with opaque hints."""
        return await repo.get_unclassified_counterparties(
            limit=limit,
            min_count=min_count,
            direction=direction,
            account_id=account_id,
        )

    @mcp.tool()
    async def discover_vacation_candidates(
        min_year: Annotated[int | None, Field(ge=1990, le=2100)] = None,
        max_year: Annotated[int | None, Field(ge=1990, le=2100)] = None,
        gap_days: Annotated[int, Field(ge=1, le=21)] = 5,
    ) -> dict[str, Any]:
        """Detect probable vacation date windows & pre-trip airline/hotel/Airbnb bookings."""
        return await repo.discover_vacation_candidates(
            min_year=min_year,
            max_year=max_year,
            gap_days=gap_days,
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
        since: str | None = None,
        until: str | None = None,
        account_id: UUID | None = None,
        flow_type: FlowType | None = None,
        category_id: UUID | None = None,
        trip_id: UUID | None = None,
        include_descendants: bool = True,
        tag: Annotated[str | None, Field(max_length=64)] = None,
        search: Annotated[str | None, Field(max_length=200)] = None,
        limit: Annotated[int, Field(ge=1, le=500)] = 100,
        offset: Annotated[int, Field(ge=0, le=100_000)] = 0,
    ) -> list[dict[str, Any]]:
        """List canonical transactions (since/until accept YYYY-MM-DD or RFC3339)."""
        return await repo.list_transactions(
            ListTransactionsQuery(
                classified=classified,
                since=since,  # type: ignore[arg-type]
                until=until,  # type: ignore[arg-type]
                account_id=account_id,
                flow_type=flow_type,
                category_id=category_id,
                trip_id=trip_id,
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
    async def list_trips(
        include_archived: bool = False,
        year: Annotated[int | None, Field(ge=1990, le=2100)] = None,
        trip_type: Annotated[str | None, Field(max_length=64)] = None,
        region: Annotated[str | None, Field(max_length=80)] = None,
        tag: Annotated[str | None, Field(max_length=64)] = None,
    ) -> list[dict[str, Any]]:
        """List first-class vacation/trip entities with dates, tags, and transaction counts."""
        return await repo.list_trips(
            include_archived=include_archived,
            year=year,
            trip_type=trip_type,
            region=region,
            tag=tag,
        )

    @mcp.tool()
    async def upsert_trip(
        slug: str,
        name: str,
        start_date: date,
        end_date: date,
        destination: str = "",
        country: str = "",
        region: str = "",
        trip_type: str = "",
        travelers_count: int = 1,
        tags: list[str] | None = None,
        notes: str = "",
        metadata: dict[str, Any] | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Create or update a vacation/trip so pre-trip, on-trip, and post-trip spend rolls up."""
        return await repo.upsert_trip(
            TripUpsertRequest(
                slug=slug,
                name=name,
                start_date=start_date,
                end_date=end_date,
                destination=destination,
                country=country,
                region=region,
                trip_type=trip_type,
                travelers_count=travelers_count,
                tags=tags or [],
                notes=notes,
                metadata=metadata or {},
                dry_run=dry_run,
            )
        )

    @mcp.tool()
    async def archive_trip(trip_id: UUID, dry_run: bool = False) -> dict[str, Any]:
        """Soft-archive a vacation/trip (preserves historical references)."""
        return await repo.archive_trip(trip_id, dry_run=dry_run)

    @mcp.tool()
    async def get_trip_analytics(
        year_mode: YearMode = "trip_year",
        cluster_by: ClusterBy = "trip_type",
        year: Annotated[int | None, Field(ge=1990, le=2100)] = None,
    ) -> dict[str, Any]:
        """Return per-trip costs, multi-year subcategory matrix, and cluster breakdowns."""
        trips_rows, alloc_rows = await repo.get_trip_analytics_inputs()
        fx_fn = fx_store.lookup_rate if fx_store is not None else None
        return compute_trip_analytics(
            trips_rows,
            alloc_rows,
            fx_lookup=fx_fn,
            year_mode=year_mode,
            cluster_by=cluster_by,
            filter_year=year,
        ).to_dict()

    @mcp.tool()
    async def list_rules(include_disabled: bool = False) -> list[dict[str, Any]]:
        """List deterministic static classification rules ordered by priority."""
        return await repo.list_rules(include_disabled=include_disabled)

    @mcp.tool()
    async def upsert_rule(
        slug: str,
        name: str,
        flow_type: FlowType,
        priority: int = 100,
        enabled: bool = True,
        account_id: UUID | None = None,
        provider: str | None = None,
        account_type: AccountType | None = None,
        direction: RuleDirection = "any",
        currency: str | None = None,
        min_amount: Decimal | None = None,
        max_amount: Decimal | None = None,
        counterparty_regex: str | None = None,
        description_regex: str | None = None,
        full_text_regex: str | None = None,
        category_id: UUID | None = None,
        category_slug: str | None = None,
        tags: list[str] | None = None,
        note: str | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Create or update a priority-ordered rule (dry_run=True returns match count & samples)."""
        return await repo.upsert_rule(
            ClassificationRuleUpsertRequest(
                slug=slug,
                name=name,
                priority=priority,
                enabled=enabled,
                account_id=account_id,
                provider=provider,
                account_type=account_type,
                direction=direction,
                currency=currency,
                min_amount=min_amount,
                max_amount=max_amount,
                counterparty_regex=counterparty_regex,
                description_regex=description_regex,
                full_text_regex=full_text_regex,
                flow_type=flow_type,
                category_id=category_id,
                category_slug=category_slug,
                tags=tags or [],
                note=note,
                dry_run=dry_run,
            )
        )

    @mcp.tool()
    async def delete_rule(rule_id: UUID, dry_run: bool = False) -> dict[str, Any]:
        """Delete a deterministic classification rule by ID."""
        return await repo.delete_rule(rule_id, dry_run=dry_run)

    @mcp.tool()
    async def seed_starter_rules(dry_run: bool = False) -> dict[str, Any]:
        """Idempotently seed generic German/EU starter categories and built-in accounting rules."""
        return await repo.seed_starter_categories_and_rules(dry_run=dry_run)

    @mcp.tool()
    async def run_static_matcher(
        stages: list[StaticStage] | None = None,
        days_window: Annotated[int, Field(ge=1, le=14)] = 5,
        dry_run: bool = True,
        include_starter_rules: bool = False,
        overwrite_agent: bool = False,
        sample_limit: Annotated[int, Field(ge=1, le=100)] = 25,
    ) -> dict[str, Any]:
        """Preview/apply static stages; set overwrite_agent=True to upgrade prior LLM matches."""
        if fx_store is not None:
            for ccy in await repo.list_non_eur_tx_currencies():
                with contextlib.suppress(FxRateError):
                    await fx_store.ensure_loaded(ccy, max_needed_date=date.today())
        fx_fn = fx_store.lookup_rate if fx_store is not None else None
        req = StaticMatchRunRequest(
            stages=stages
            or [
                "transfers",
                "paypal_passthrough",
                "fx_wires",
                "refunds",
                "amazon_evidence",
                "rules",
            ],
            days_window=days_window,
            dry_run=dry_run,
            include_starter_rules=include_starter_rules,
            overwrite_agent=overwrite_agent,
            sample_limit=sample_limit,
        )
        return await repo.run_static_matcher(
            req,
            fx_lookup=fx_fn,
            evidence_lookup=evidence.get_evidence_items,
        )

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
        """Atomically replace allocations (auto-attaches linked evidence_keys when omitted)."""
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
