"""Orchestrates read-only financial syncs, deterministic Gmail intake matching, and HA sensors."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from typing import Any
from uuid import UUID

from app.config import Settings
from app.connectors.base import (
    ATTENDED_PSU_IP,
    BrokerageConnector,
    ConnectorAuthRequiredError,
    ConnectorError,
    FinancialConnector,
)
from app.connectors.gmail import GmailReadOnlyConnector
from app.db.repositories import IngestorRepository
from app.domain.models import AuthState, AuthStatus, PositionSnapshot, quantize_money
from app.evidence.matcher import (
    EvidenceService,
    parse_evidence_date,
    should_auto_match_evidence,
)
from app.ha.supervisor import HASupervisorClient
from app.market.quotes import MarketQuoteService

logger = logging.getLogger(__name__)

_MAX_AUTO_GMAIL_MATCHES_PER_RUN = 500
_MAX_LOOKBACK_DAYS = 3650
_INITIAL_BACKFILL_DAYS = 3650
_GMAIL_BACKFILL_META_KEY = "gmail_continuous_backfill"


class SyncOrchestrator:
    """Runs idempotent provider syncs and deterministic Gmail receipt pre-matching."""

    def __init__(
        self,
        *,
        settings: Settings,
        ingestor_repo: IngestorRepository,
        connectors: list[FinancialConnector],
        gmail_connector: GmailReadOnlyConnector,
        evidence_service: EvidenceService,
        ha_client: HASupervisorClient,
        quote_service: MarketQuoteService | None = None,
    ) -> None:
        self._settings = settings
        self._repo = ingestor_repo
        self._connectors = {c.provider_name: c for c in connectors}
        self._gmail = gmail_connector
        self._evidence = evidence_service
        self._ha = ha_client
        self._quotes = quote_service or MarketQuoteService()
        self._lock = asyncio.Lock()
        self._gmail_bf_lock = asyncio.Lock()
        self._gmail_bf_wake = asyncio.Event()
        self._bg_task: asyncio.Task[None] | None = None
        self._bg_job_status: dict[str, Any] | None = None

    def get_background_job_status(self) -> dict[str, Any] | None:
        return dict(self._bg_job_status) if self._bg_job_status is not None else None

    def get_gmail_backfill_status(self) -> dict[str, Any]:
        """Return persisted + live continuous backwards Gmail backfill status."""
        kv = self._evidence.kv_store
        state = kv.get_meta(_GMAIL_BACKFILL_META_KEY) or {}
        checked_count = len(kv.get_checked_tx_ids())
        gmail_cached = len(kv.list_keys(source_type="gmail_receipt"))
        has_gmail = bool(self._gmail.list_account_aliases())
        return {
            "enabled": bool(state.get("enabled", False)),
            "running_now": self._gmail_bf_lock.locked(),
            "has_gmail": has_gmail,
            "phase": str(state.get("phase") or ("idle" if has_gmail else "no_gmail")),
            "cursor_date": state.get("cursor_date"),
            "checked_count": checked_count,
            "remaining_merchants": int(state.get("remaining_merchants") or 0),
            "remaining_txs": state.get("remaining_txs"),
            "merchants_done_count": len(state.get("done_merchants") or []),
            "last_merchants": list(state.get("last_merchants") or []),
            "total_links_created": int(state.get("total_links_created") or 0),
            "total_emails_cached": gmail_cached,
            "last_run_at": state.get("last_run_at"),
            "status_message": str(
                state.get("status_message")
                or (
                    "Off — enable to continuously sweep recurring merchants first, "
                    "then walk backwards through time."
                )
            ),
        }

    def set_gmail_backfill_enabled(self, enabled: bool) -> dict[str, Any]:
        kv = self._evidence.kv_store
        state = kv.get_meta(_GMAIL_BACKFILL_META_KEY) or {}
        state["enabled"] = bool(enabled)
        if enabled:
            state["paused_until"] = None
            state["status_message"] = (
                "Enabled — starting recurring merchant bulk sweep + backwards scan..."
            )
        else:
            state["status_message"] = "Paused by user — progress and cursor saved."
        kv.set_meta(_GMAIL_BACKFILL_META_KEY, state)
        if enabled:
            self._gmail_bf_wake.set()
        return self.get_gmail_backfill_status()

    def reset_gmail_backfill(self) -> dict[str, Any]:
        kv = self._evidence.kv_store
        cleared = kv.clear_checked_txs()
        state = kv.get_meta(_GMAIL_BACKFILL_META_KEY) or {}
        state["done_merchants"] = []
        state["cursor_date"] = None
        state["phase"] = "idle"
        state["paused_until"] = None
        state["remaining_merchants"] = 0
        state["remaining_txs"] = None
        state["last_merchants"] = []
        state["local_rematch_kv_count"] = 0
        state["status_message"] = (
            f"Reset scan cursor ({cleared} checked tx markers cleared). "
            "Cached Gmail emails are preserved."
        )
        kv.set_meta(_GMAIL_BACKFILL_META_KEY, state)
        if state.get("enabled"):
            self._gmail_bf_wake.set()
        return self.get_gmail_backfill_status()

    async def run_gmail_backfill_step(
        self,
        *,
        max_merchants: int = 12,
        max_single_txs: int = 60,
        concurrency: int = 5,
    ) -> dict[str, Any]:
        """Run one resumable, concurrent step of continuous Gmail backfill (year-by-year)."""
        if not self._gmail.list_account_aliases():
            return self.get_gmail_backfill_status()
        async with self._gmail_bf_lock:
            kv = self._evidence.kv_store
            state = kv.get_meta(_GMAIL_BACKFILL_META_KEY) or {}
            started_iso = datetime.now(UTC).isoformat()
            state["status_message"] = "Running Gmail backfill batch (year-by-year bulk + one-offs)…"
            kv.set_meta(_GMAIL_BACKFILL_META_KEY, state)
            self._bg_job_status = {
                "job": "gmail_backfill",
                "state": "running",
                "started_at": started_iso,
                "message": "Running Gmail backfill batch (year-by-year bulk + one-offs)…",
            }
            try:
                done_merchants = set(state.get("done_merchants") or [])
                unlinked = await self._repo.get_unlinked_txs_for_gmail_backfill(limit=25000)
                cached_before = len(kv.list_keys(source_type="gmail_receipt"))
                skip_local = (
                    int(state.get("local_rematch_kv_count") or -1) == cached_before
                    and cached_before > 0
                )
                anchor_txs = (
                    None
                    if skip_local
                    else await self._repo.get_travel_anchor_txs_for_gmail_backfill()
                )

                step_links_created = 0

                async def _persist_links(
                    links: list[tuple[UUID, str, str, date | None]],
                ) -> None:
                    nonlocal step_links_created
                    for tx_id, ev_key, alias, ev_date in links:
                        if await self._repo.link_evidence(
                            transaction_id=tx_id,
                            evidence_key=ev_key,
                            source_account=alias,
                            match_method="deterministic",
                            evidence_date=ev_date,
                        ):
                            step_links_created += 1

                async def _persist_bundle_links(
                    links: list[tuple[UUID, str, str, date | None]],
                ) -> None:
                    nonlocal step_links_created
                    for tx_id, ev_key, alias, ev_date in links:
                        if await self._repo.link_evidence(
                            transaction_id=tx_id,
                            evidence_key=ev_key,
                            source_account=alias,
                            match_method="deterministic",
                            evidence_date=ev_date,
                            allow_multi_tx=True,
                        ):
                            step_links_created += 1

                res = await self._evidence.run_continuous_backfill_step(
                    unlinked,
                    done_merchants=done_merchants,
                    anchor_txs=anchor_txs,
                    max_merchants=max_merchants,
                    max_single_txs=max_single_txs,
                    concurrency=concurrency,
                    skip_local_rematch=skip_local,
                    on_links=_persist_links,
                    on_bundle_links=_persist_bundle_links,
                )
            except Exception as exc:
                state["status_message"] = f"Backfill error ({type(exc).__name__}): {exc}"
                kv.set_meta(_GMAIL_BACKFILL_META_KEY, state)
                self._bg_job_status = {
                    "job": "gmail_backfill",
                    "state": "error",
                    "started_at": started_iso,
                    "finished_at": datetime.now(UTC).isoformat(),
                    "message": state["status_message"],
                }
                raise

            now_iso = datetime.now(UTC).isoformat()
            state["done_merchants"] = sorted(done_merchants)
            state["phase"] = res["phase"]
            if res["cursor_date"]:
                state["cursor_date"] = res["cursor_date"]
            state["remaining_merchants"] = res["remaining_merchants"]
            state["remaining_txs"] = res["remaining_txs"]
            state["last_merchants"] = res["merchants_swept"]
            state["local_rematch_kv_count"] = len(kv.list_keys(source_type="gmail_receipt"))
            state["total_links_created"] = (
                int(state.get("total_links_created") or 0) + step_links_created
            )
            state["last_run_at"] = now_iso

            if res["rate_limited"]:
                pause_at = (datetime.now(UTC) + timedelta(minutes=15)).isoformat()
                state["paused_until"] = pause_at
                state["status_message"] = (
                    "Gmail rate limit hit — backing off 15 min before resuming automatically."
                )
            elif res["phase"] == "completed":
                state["paused_until"] = None
                state["status_message"] = (
                    f"Completed — all eligible historical transactions scanned "
                    f"(+{step_links_created} linked this step, "
                    f"{state['total_links_created']} total)."
                )
            elif res["merchants_swept"]:
                state["paused_until"] = None
                swept_str = ", ".join(res["merchants_swept"][:4])
                state["status_message"] = (
                    f"Phase 1 (Merchant Bulk): swept {swept_str} "
                    f"(+{step_links_created} linked, {res['remaining_merchants']} recurring "
                    f"merchants & {res['remaining_txs']} txs left)."
                )
            else:
                state["paused_until"] = None
                cur_str = f" (at {state['cursor_date']})" if state.get("cursor_date") else ""
                state["status_message"] = (
                    f"Phase 2 (Backwards Sweep{cur_str}): checked {res['single_txs_checked']} txs, "
                    f"+{step_links_created} linked, {res['remaining_txs']} eligible txs left."
                )
            kv.set_meta(_GMAIL_BACKFILL_META_KEY, state)
            self._bg_job_status = {
                "job": "gmail_backfill",
                "state": "done",
                "started_at": started_iso,
                "finished_at": now_iso,
                "message": state["status_message"],
            }
            return {**self.get_gmail_backfill_status(), "step": res}

    async def search_gmail_for_single_tx(self, tx_id: UUID) -> dict[str, Any]:
        """On-demand 1-click Gmail receipt search for a single transaction from the UI."""
        if not self._gmail.list_account_aliases():
            raise RuntimeError("No Gmail account connected. Connect Gmail on Connections first.")
        tx = await self._repo.get_transaction_for_gmail_search(tx_id)
        if tx is None:
            raise LookupError("Transaction not found")
        amt = Decimal(str(tx["amount"]))
        merchant = str(tx.get("counterparty_name") or tx.get("merchant_raw") or "")
        desc = str(tx.get("description") or "")
        booked = tx.get("value_date") or tx["booked_at"]
        matches = await self._evidence.match_for_transaction(
            booked_at=booked,
            amount=amt,
            merchant_text=merchant,
            description=desc,
        )
        linked = 0
        for msg in matches:
            if await self._repo.link_evidence(
                transaction_id=tx_id,
                evidence_key=str(msg["evidence_key"]),
                source_account=str(msg.get("account_alias") or "gmail"),
                match_method="deterministic",
                evidence_date=parse_evidence_date(msg),
            ):
                linked += 1
        self._evidence.kv_store.mark_txs_checked([(str(tx_id), len(matches))])
        return {"found": len(matches), "linked": linked}

    async def collect_auth_statuses(self) -> list[AuthStatus]:
        statuses: list[AuthStatus] = []
        for connector in self._connectors.values():
            statuses.extend(await connector.auth_status())
        statuses.extend(await self._gmail.auth_status())
        return statuses

    async def _compute_account_lookback_days(
        self,
        account_id: UUID,
        explicit_days: int | None,
        provider_last_ok: datetime | None,
    ) -> int:
        if explicit_days is not None:
            return max(1, min(explicit_days, _MAX_LOOKBACK_DAYS))
        last_ok = await self._repo.get_account_last_synced_at(account_id) or provider_last_ok
        if last_ok is None:
            return _INITIAL_BACKFILL_DAYS
        if last_ok.tzinfo is None:
            last_ok = last_ok.replace(tzinfo=UTC)
        elapsed_days = int((datetime.now(UTC) - last_ok).total_seconds() // 86400)
        return min(max(elapsed_days + 7, 14), 90)

    def available_providers(self) -> list[str]:
        return list(self._connectors.keys())

    def trigger_background_sync(
        self,
        *,
        lookback_days: int = 30,
        psu_ip: str | None = None,
        provider: str | None = None,
        account_id: UUID | None = None,
    ) -> bool:
        """Start an asynchronous sync if none is currently running; returns True if started."""
        if provider is not None and provider not in self._connectors:
            raise LookupError(f"Unknown connector provider: {provider}")

        async def _job() -> None:
            tok = ATTENDED_PSU_IP.set(psu_ip) if psu_ip else None
            try:
                if provider is not None:
                    res = await self.sync_provider(
                        provider, lookback_days=lookback_days, account_id=account_id
                    )
                    await self._publish_health(
                        sync_succeeded=res.get("status") == "ok"
                        and int(res.get("accounts") or 0) > 0
                    )
                else:
                    await self.sync_all(lookback_days=lookback_days)
            finally:
                if tok is not None:
                    ATTENDED_PSU_IP.reset(tok)

        return self.start_background_job(_job)

    @property
    def is_sync_running(self) -> bool:
        return self._lock.locked() or (self._bg_task is not None and not self._bg_task.done())

    def start_background_job(self, coro_factory: Any) -> bool:
        """Start a single tracked background job if none is currently running."""
        if self.is_sync_running:
            return False

        async def _runner() -> None:
            try:
                await coro_factory()
            except asyncio.CancelledError:
                logger.info("Background job cancelled during shutdown")
                raise
            except Exception:
                logger.exception("Background job failed")

        self._bg_task = asyncio.create_task(_runner())
        return True

    async def backfill_amazon_receipts(
        self,
        *,
        max_orders: int = 640,
        include_date_amount: bool = True,
        max_card_txs: int = 200,
    ) -> dict[str, Any]:
        """Batch-fetch & link historical Gmail receipts for Amazon (Order ID + date/amount)."""
        import re

        order_re = re.compile(r"\b((?:\d{3}|D\d{2})-\d{7}-\d{7})\b", re.IGNORECASE)
        started_iso = datetime.now(UTC).isoformat()
        self._bg_job_status = {
            "job": "amazon_backfill",
            "state": "running",
            "started_at": started_iso,
            "finished_at": None,
            "links_created": 0,
            "message": "Scanning unlinked Amazon Order IDs and card charges against Gmail...",
        }
        try:
            txs = await self._repo.get_unlinked_amazon_order_txs(limit=max_orders * 2)
            order_to_txs: dict[str, list[UUID]] = {}
            for tx in txs:
                txt = f"{tx.get('counterparty_name') or ''} {tx.get('description') or ''}"
                m = order_re.search(txt)
                if not m:
                    continue
                oid = m.group(1).upper()
                if oid not in order_to_txs and len(order_to_txs) >= max_orders:
                    continue
                order_to_txs.setdefault(oid, []).append(UUID(str(tx["id"])))

            links_created = 0

            async def _persist_links(chunk_links: list[tuple[UUID, str, str]]) -> None:
                nonlocal links_created
                for tx_id, ev_key, alias in chunk_links:
                    if await self._repo.link_evidence(
                        transaction_id=tx_id,
                        evidence_key=ev_key,
                        source_account=alias,
                        match_method="deterministic",
                        evidence_date=None,
                    ):
                        links_created += 1
                if self._bg_job_status is not None:
                    self._bg_job_status["links_created"] = links_created
                    self._bg_job_status["message"] = (
                        f"Amazon Gmail backfill running — {links_created} new receipt link(s) "
                        "saved so far..."
                    )

            oid_res: dict[str, Any] = {
                "orders_scanned": 0,
                "chunks_queried": 0,
                "emails_cached": 0,
                "matched_orders": 0,
                "errors": 0,
            }
            if order_to_txs:
                oid_res = await self._evidence.backfill_amazon_orders(
                    order_to_txs,
                    chunk_size=8,
                    max_chunks=max(1, (max_orders + 7) // 8),
                    on_chunk_links=_persist_links,
                )

            card_res: dict[str, Any] = {
                "txs_scanned": 0,
                "local_matches": 0,
                "gmail_queries": 0,
                "emails_cached": 0,
                "matched_txs": 0,
                "errors": 0,
            }
            if include_date_amount:
                card_txs = await self._repo.get_unlinked_amazon_card_txs(limit=max_card_txs)
                if card_txs:
                    card_res = await self._evidence.backfill_amazon_by_date_amount(
                        card_txs,
                        max_txs=max_card_txs,
                        on_tx_links=_persist_links,
                    )

            summary = {
                "orders_scanned": int(oid_res["orders_scanned"]),
                "matched_orders": int(oid_res["matched_orders"]),
                "card_txs_scanned": int(card_res["txs_scanned"]),
                "card_txs_matched": int(card_res["matched_txs"]),
                "emails_cached": int(oid_res["emails_cached"]) + int(card_res["emails_cached"]),
                "links_created": links_created,
                "errors": int(oid_res["errors"]) + int(card_res["errors"]),
            }
            self._bg_job_status = {
                "job": "amazon_backfill",
                "state": "done",
                "started_at": started_iso,
                "finished_at": datetime.now(UTC).isoformat(),
                "links_created": links_created,
                "summary": summary,
                "message": (
                    f"Amazon Gmail backfill finished: {summary['matched_orders']} Order-ID "
                    f"match(es), {summary['card_txs_matched']} card date/amount match(es), "
                    f"{summary['links_created']} new link(s), "
                    f"{summary['emails_cached']} email(s) cached"
                    + (f" ({summary['errors']} errors)" if summary["errors"] else "")
                    + "."
                ),
            }
            logger.info("Amazon receipt backfill complete: %s", summary)
            return summary
        except Exception as exc:
            self._bg_job_status = {
                "job": "amazon_backfill",
                "state": "error",
                "started_at": started_iso,
                "finished_at": datetime.now(UTC).isoformat(),
                "links_created": 0,
                "message": f"Amazon Gmail backfill failed: {type(exc).__name__}",
            }
            raise

    def trigger_amazon_receipt_backfill(
        self, *, max_orders: int = 640, include_date_amount: bool = True
    ) -> bool:
        """Start historical Amazon Gmail receipt backfill (Order ID + date/amount) in background."""
        return self.start_background_job(
            lambda: self.backfill_amazon_receipts(
                max_orders=max_orders, include_date_amount=include_date_amount
            )
        )

    async def import_amazon_gdpr_orders(
        self,
        raw_bytes: bytes,
        *,
        filename: str = "Retail.OrderHistory.1.csv",
        account_alias: str = "amazon_gdpr",
    ) -> dict[str, Any]:
        """Parse Amazon GDPR CSV/ZIP, cache orders in KV, and link to matching transactions."""
        from app.evidence.amazon_gdpr import (
            match_amazon_orders_to_transactions,
            parse_amazon_gdpr_upload,
        )

        orders = parse_amazon_gdpr_upload(raw_bytes, filename=filename)
        if not orders:
            raise ValueError(
                "No valid Amazon orders found. Upload Retail.OrderHistory.*.csv, "
                "Digital Orders.csv, or the Amazon 'Your Orders' GDPR ZIP archive."
            )

        clean_alias = (account_alias or "amazon_gdpr").strip()[:48] or "amazon_gdpr"
        for rec in orders:
            payload = rec.to_kv_payload(account_alias=clean_alias)
            self._evidence._kv.put(payload["evidence_key"], payload)  # noqa: SLF001

        amz_txs = await self._repo.get_all_amazon_transactions(limit=8000)
        matched = match_amazon_orders_to_transactions(orders, amz_txs)

        links_created = 0
        matched_by_oid = 0
        matched_by_amt_date = 0
        matched_tx_ids: set[UUID] = set()
        for tx_id, ev_key, match_kind in matched:
            created = await self._repo.link_evidence(
                transaction_id=tx_id,
                evidence_key=ev_key,
                source_account=clean_alias,
                match_method="deterministic",
                evidence_date=None,
            )
            matched_tx_ids.add(tx_id)
            if match_kind == "order_id":
                matched_by_oid += 1
            else:
                matched_by_amt_date += 1
            if created:
                links_created += 1

        return {
            "orders_parsed": len(orders),
            "items_parsed": sum(len(o.items) for o in orders),
            "transactions_matched": len(matched_tx_ids),
            "matched_by_order_id": matched_by_oid,
            "matched_by_amount_date": matched_by_amt_date,
            "links_created": links_created,
        }

    async def rematch_stored_amazon_orders(self) -> dict[str, int]:
        """Re-match cached Amazon GDPR orders from KV against unlinked Amazon transactions.

        Fast (~30-50ms, strictly local SQLite + Postgres, zero network) so it can run
        automatically during normal static rule application whenever new historical accounts
        or recent transactions have arrived.
        """
        from app.evidence.amazon_gdpr import (
            AmazonOrderRecord,
            match_amazon_orders_to_transactions,
        )

        raw_payloads = self._evidence._kv.iter_items(source_type="amazon_order_csv")  # noqa: SLF001
        if not raw_payloads:
            return {"orders_checked": 0, "links_created": 0}

        orders: list[AmazonOrderRecord] = []
        alias_by_key: dict[str, str] = {}
        for payload in raw_payloads:
            rec = AmazonOrderRecord.from_kv_payload(payload)
            if rec is not None:
                orders.append(rec)
                alias_by_key[f"amazon_csv:{rec.order_id}"] = (
                    str(payload.get("account_alias") or "amazon_gdpr").strip()[:48] or "amazon_gdpr"
                )
        if not orders:
            return {"orders_checked": 0, "links_created": 0}

        amz_txs = await self._repo.get_all_amazon_transactions(limit=12000)
        matched = match_amazon_orders_to_transactions(orders, amz_txs)

        links_created = 0
        for tx_id, ev_key, _match_kind in matched:
            created = await self._repo.link_evidence(
                transaction_id=tx_id,
                evidence_key=ev_key,
                source_account=alias_by_key.get(ev_key, "amazon_gdpr"),
                match_method="deterministic",
                evidence_date=None,
            )
            if created:
                links_created += 1

        return {"orders_checked": len(orders), "links_created": links_created}

    async def shutdown(self, *, timeout: float = 10.0) -> None:
        """Cancel and await any running background sync before DB pools are closed."""
        task = self._bg_task
        if task is None or task.done():
            return
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError, TimeoutError):
            await asyncio.wait_for(task, timeout=timeout)

    async def _publish_health(self, *, sync_succeeded: bool) -> None:
        try:
            unclassified = await self._repo.get_unclassified_count()
            statuses = await self.collect_auth_statuses()
            await self._ha.sync_health_to_ha(
                unclassified_count=unclassified,
                auth_statuses=statuses,
                sync_succeeded=sync_succeeded,
            )
        except Exception:
            logger.exception("Failed to publish health to Home Assistant")

    async def refresh_live_prices(self, *, force: bool = False) -> dict[str, int]:
        """Fetch live public quotes for all tracked positions and append fresh snapshots."""
        rows = await self._repo.get_latest_positions_with_accounts()
        if not rows:
            return {"accounts": 0, "positions": 0, "updated": 0, "failed": 0}

        items: list[dict[str, Any]] = []
        for r in rows:
            qty = Decimal(str(r["quantity"]))
            cb = Decimal(str(r["cost_basis"])) if r.get("cost_basis") is not None else None
            avg_cost = (cb / qty) if (cb is not None and qty > 0) else None
            items.append(
                {
                    "isin": r.get("isin"),
                    "ticker": r.get("ticker"),
                    "currency": str(r.get("currency") or "EUR").strip(),
                    "name": r.get("name"),
                    "avg_cost_per_unit": avg_cost,
                }
            )

        quotes = await self._quotes.fetch_quotes_batch(items, force=force)
        by_account: dict[UUID, list[tuple[dict[str, Any], Any]]] = {}
        for row, q in zip(rows, quotes, strict=True):
            by_account.setdefault(UUID(str(row["account_id"])), []).append((row, q))

        now = datetime.now(UTC)
        updated_accounts = 0
        updated_positions = 0
        failed_positions = 0

        for acct_id, pairs in by_account.items():
            acct_quoted = sum(1 for _, q in pairs if q is not None)
            if acct_quoted == 0:
                failed_positions += len(pairs)
                continue
            snaps: list[PositionSnapshot] = []
            for r, q in pairs:
                qty = Decimal(str(r["quantity"]))
                cb = Decimal(str(r["cost_basis"])) if r.get("cost_basis") is not None else None
                ccy = str(r.get("currency") or "EUR").strip().upper()[:3]
                unit_px: Decimal | None
                mkt_val: Decimal | None
                if q is not None:
                    unit_px = q.price
                    mkt_val = quantize_money((qty * q.price).quantize(Decimal("0.0001")))
                    src = q.source
                    updated_positions += 1
                else:
                    unit_px = (
                        Decimal(str(r["unit_price"])) if r.get("unit_price") is not None else None
                    )
                    mkt_val = (
                        Decimal(str(r["market_value"]))
                        if r.get("market_value") is not None
                        else None
                    )
                    src = str(r.get("source") or "carried_forward")
                    failed_positions += 1
                snaps.append(
                    PositionSnapshot(
                        captured_at=now,
                        account_external_id=str(r["account_external_id"]),
                        security_key=str(r["security_key"]),
                        isin=str(r["isin"]) if r.get("isin") else None,
                        wkn=str(r["wkn"]) if r.get("wkn") else None,
                        ticker=str(r["ticker"]) if r.get("ticker") else None,
                        name=str(r["name"]),
                        quantity=qty,
                        unit_price=unit_px,
                        market_value=mkt_val,
                        cost_basis=cb,
                        currency=ccy,
                        source=src,
                    )
                )
            await self._repo.insert_position_snapshots(acct_id, snaps)
            updated_accounts += 1

        return {
            "accounts": updated_accounts,
            "positions": len(rows),
            "updated": updated_positions,
            "failed": failed_positions,
        }

    async def sync_all(self, *, lookback_days: int | None = None) -> dict[str, Any]:
        results: dict[str, Any] = {}
        any_ok = False
        for provider in self._connectors:
            res = await self.sync_provider(provider, lookback_days=lookback_days)
            results[provider] = res
            if res.get("status") == "ok" and int(res.get("accounts") or 0) > 0:
                any_ok = True

        try:
            await self.refresh_live_prices(force=False)
        except Exception:
            logger.warning("Live market price refresh failed during sync_all", exc_info=False)

        await self._publish_health(sync_succeeded=any_ok)
        return results

    @staticmethod
    def _sync_result(
        provider: str,
        status: str,
        *,
        accounts: int = 0,
        fetched: int = 0,
        inserted: int = 0,
        matched_evidence: int = 0,
        positions: int = 0,
        brokerage_events: int = 0,
        skipped: bool = False,
        error: str | None = None,
    ) -> dict[str, Any]:
        res: dict[str, Any] = {
            "provider": provider,
            "status": status,
            "accounts": accounts,
            "fetched": fetched,
            "inserted": inserted,
            "matched_evidence": matched_evidence,
        }
        if positions:
            res["positions"] = positions
        if brokerage_events:
            res["brokerage_events"] = brokerage_events
        if skipped:
            res["skipped"] = True
        if error is not None:
            res["error"] = error
        return res

    async def sync_provider(
        self,
        provider_name: str,
        *,
        lookback_days: int | None = None,
        account_id: UUID | None = None,
    ) -> dict[str, Any]:
        connector = self._connectors.get(provider_name)
        if connector is None:
            raise LookupError(f"Unknown connector provider: {provider_name}")

        async with self._lock:
            statuses = await connector.auth_status()
            if statuses and all(st.state == AuthState.NOT_CONFIGURED for st in statuses):
                return self._sync_result(provider_name, "not_configured", skipped=True)

            run_id = await self._repo.start_sync_run(provider_name, account_id=account_id)
            fetched_total = 0
            inserted_total = 0
            matched_evidence = 0
            positions_total = 0
            brokerage_total = 0
            account_errors: list[str] = []
            auth_errors = 0

            try:
                provider_last_ok = (
                    None
                    if lookback_days is not None
                    else await self._repo.get_last_successful_sync_at(provider_name)
                )
                accounts = await connector.fetch_accounts()
                ext_to_id = {
                    acct.external_id: await self._repo.upsert_account(acct) for acct in accounts
                }

                if not ext_to_id:
                    needs_auth = any(st.state == AuthState.AUTH_REQUIRED for st in statuses)
                    final_status = "auth_required" if needs_auth else "error"
                    err_summary = (
                        "All configured connections require re-authentication"
                        if needs_auth
                        else "No active accounts available to sync"
                    )
                    await self._repo.finish_sync_run(
                        run_id,
                        status=final_status,
                        fetched_count=0,
                        inserted_count=0,
                        error_summary=err_summary,
                    )
                    return self._sync_result(provider_name, final_status)

                target_ext_to_id = (
                    {ext: aid for ext, aid in ext_to_id.items() if aid == account_id}
                    if account_id is not None
                    else ext_to_id
                )
                if account_id is not None and not target_ext_to_id:
                    await self._repo.finish_sync_run(
                        run_id,
                        status="error",
                        fetched_count=0,
                        inserted_count=0,
                        error_summary="Requested account is not active for this provider",
                    )
                    return self._sync_result(
                        provider_name,
                        "error",
                        error="Requested account is not active for this provider",
                    )

                for bal in await connector.fetch_balances():
                    acct_id = target_ext_to_id.get(bal.account_external_id)
                    if acct_id is not None:
                        await self._repo.insert_balance_snapshot(acct_id, bal)

                unpriced_positions_synced = False
                if isinstance(connector, BrokerageConnector):
                    by_acct: dict[UUID, list[Any]] = {}
                    for pos in await connector.fetch_positions():
                        aid = target_ext_to_id.get(pos.account_external_id)
                        if aid is not None:
                            by_acct.setdefault(aid, []).append(pos)
                            if pos.market_value is None:
                                unpriced_positions_synced = True
                    for aid, snaps in by_acct.items():
                        positions_total += await self._repo.insert_position_snapshots(aid, snaps)

                today = date.today()
                gmail_budget = _MAX_AUTO_GMAIL_MATCHES_PER_RUN

                for ext_id, acct_id in target_ext_to_id.items():
                    days = await self._compute_account_lookback_days(
                        acct_id, lookback_days, provider_last_ok
                    )
                    date_from = today - timedelta(days=days)
                    try:
                        txs = await connector.fetch_transactions(
                            account_external_id=ext_id,
                            date_from=date_from,
                            date_to=today,
                        )
                    except ConnectorAuthRequiredError as exc:
                        auth_errors += 1
                        account_errors.append(str(exc))
                        logger.warning("Account auth expired during sync (%s)", type(exc).__name__)
                        continue
                    except Exception as exc:
                        detail = str(exc) if isinstance(exc, ConnectorError) else type(exc).__name__
                        account_errors.append(f"Account sync error: {detail}")
                        logger.warning("Account transaction sync failed (%s)", detail)
                        continue

                    fetched_total += len(txs)
                    newly_inserted = await self._repo.insert_transactions(acct_id, txs)
                    inserted_total += len(newly_inserted)
                    await self._repo.mark_account_synced(acct_id)

                    if isinstance(connector, BrokerageConnector):
                        try:
                            br_events = await connector.fetch_brokerage_events(
                                account_external_id=ext_id,
                                date_from=date_from,
                                date_to=today,
                            )
                            brokerage_total += await self._repo.insert_brokerage_events(
                                acct_id,
                                br_events,
                                replace_on_conflict=lookback_days is not None,
                            )
                        except ConnectorAuthRequiredError as exc:
                            auth_errors += 1
                            account_errors.append(str(exc))
                            logger.warning(
                                "Brokerage auth expired during sync (%s)", type(exc).__name__
                            )
                        except Exception as exc:
                            detail = (
                                str(exc) if isinstance(exc, ConnectorError) else type(exc).__name__
                            )
                            account_errors.append(f"Brokerage sync error: {detail}")
                            logger.warning("Brokerage event sync failed (%s)", detail)

                    if self._settings.gmail_match_enabled and newly_inserted and gmail_budget > 0:
                        newest_first = sorted(
                            newly_inserted,
                            key=lambda r: r["booked_at"],
                            reverse=True,
                        )
                        matched, used = await self._match_evidence_for_rows(
                            newest_first, max_queries=gmail_budget
                        )
                        matched_evidence += matched
                        gmail_budget -= used

                if unpriced_positions_synced:
                    try:
                        await self.refresh_live_prices()
                    except Exception:
                        logger.warning("Post-sync live price refresh failed for %s", provider_name)

                if auth_errors > 0 and auth_errors == len(target_ext_to_id):
                    final_status = "auth_required"
                elif account_errors and len(account_errors) == len(target_ext_to_id):
                    final_status = "error"
                else:
                    final_status = "ok"

                final_err: str | None = "; ".join(account_errors)[:500] if account_errors else None
                await self._repo.finish_sync_run(
                    run_id,
                    status=final_status,
                    fetched_count=fetched_total,
                    inserted_count=inserted_total,
                    error_summary=final_err,
                )
                return self._sync_result(
                    provider_name,
                    final_status,
                    accounts=len(target_ext_to_id),
                    fetched=fetched_total,
                    inserted=inserted_total,
                    matched_evidence=matched_evidence,
                    positions=positions_total,
                    brokerage_events=brokerage_total,
                )
            except ConnectorAuthRequiredError as exc:
                logger.warning(
                    "Sync auth required for provider %s (%s)", provider_name, type(exc).__name__
                )
                await self._repo.finish_sync_run(
                    run_id,
                    status="auth_required",
                    fetched_count=fetched_total,
                    inserted_count=inserted_total,
                    error_summary="Authentication required",
                )
                return self._sync_result(
                    provider_name,
                    "auth_required",
                    fetched=fetched_total,
                    inserted=inserted_total,
                    error="Authentication required",
                )
            except Exception as exc:
                logger.error("Sync failed for provider %s (%s)", provider_name, type(exc).__name__)
                await self._repo.finish_sync_run(
                    run_id,
                    status="error",
                    fetched_count=fetched_total,
                    inserted_count=inserted_total,
                    error_summary=type(exc).__name__,
                )
                return self._sync_result(
                    provider_name,
                    "error",
                    fetched=fetched_total,
                    inserted=inserted_total,
                    error=type(exc).__name__,
                )

    async def _match_evidence_for_rows(
        self, rows: list[dict[str, Any]], *, max_queries: int
    ) -> tuple[int, int]:
        if not self._gmail.list_account_aliases() or max_queries <= 0:
            return 0, 0
        matched_count = 0
        queries_used = 0
        pace_delay = 0.2 if len(rows) > 10 else 0.0
        for row in rows:
            if queries_used >= max_queries:
                break
            amount = Decimal(str(row["amount"]))
            merchant = str(row.get("counterparty_name") or row.get("merchant_raw") or "")
            desc = str(row.get("description") or "")
            if not should_auto_match_evidence(
                amount=amount, merchant_text=merchant, description=desc
            ):
                continue
            if pace_delay and queries_used > 0:
                await asyncio.sleep(pace_delay)
            queries_used += 1
            try:
                matches = await self._evidence.match_for_transaction(
                    booked_at=row["booked_at"],
                    amount=amount,
                    merchant_text=merchant,
                    description=desc,
                )
                for msg in matches:
                    linked = await self._repo.link_evidence(
                        transaction_id=row["id"],
                        evidence_key=str(msg["evidence_key"]),
                        source_account=str(msg.get("account_alias") or "gmail"),
                        match_method="deterministic",
                        evidence_date=parse_evidence_date(msg),
                    )
                    if linked:
                        matched_count += 1
            except Exception as exc:
                logger.warning(
                    "Gmail evidence match failed for tx %s (%s)", row["id"], type(exc).__name__
                )
        return matched_count, queries_used

    async def _run_continuous_gmail_backfill_loop(self, stop_event: asyncio.Event) -> None:
        """Gentle background worker for opt-in continuous backwards Gmail receipt backfill."""
        while not stop_event.is_set():
            kv = self._evidence.kv_store
            state = kv.get_meta(_GMAIL_BACKFILL_META_KEY) or {}
            enabled = bool(state.get("enabled", False))
            has_gmail = bool(self._gmail.list_account_aliases())

            if not enabled or not has_gmail:
                self._gmail_bf_wake.clear()
                wait_stop = asyncio.create_task(stop_event.wait())
                wait_wake = asyncio.create_task(self._gmail_bf_wake.wait())
                try:
                    await asyncio.wait({wait_stop, wait_wake}, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    for t in (wait_stop, wait_wake):
                        t.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            await t
                continue

            # Respect rate-limit backoff window if active
            paused_until_raw = state.get("paused_until")
            sleep_sec = 0.0
            if paused_until_raw:
                with contextlib.suppress(ValueError):
                    pu = datetime.fromisoformat(str(paused_until_raw))
                    if pu.tzinfo is None:
                        pu = pu.replace(tzinfo=UTC)
                    sleep_sec = max(0.0, (pu - datetime.now(UTC)).total_seconds())

            if sleep_sec <= 0:
                try:
                    step_status = await self.run_gmail_backfill_step()
                    phase = str(step_status.get("phase") or "")
                    if phase == "rate_limited":
                        sleep_sec = 900.0
                    elif phase == "completed":
                        sleep_sec = 1800.0
                    else:
                        sleep_sec = 3.0
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("Continuous Gmail backfill step failed; retrying in 5 min")
                    sleep_sec = 300.0

            self._gmail_bf_wake.clear()
            wait_stop = asyncio.create_task(stop_event.wait())
            wait_wake = asyncio.create_task(self._gmail_bf_wake.wait())
            try:
                await asyncio.wait(
                    {wait_stop, wait_wake},
                    timeout=sleep_sec,
                    return_when=asyncio.FIRST_COMPLETED,
                )
            finally:
                for t in (wait_stop, wait_wake):
                    t.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await t

    async def run_forever(self, stop_event: asyncio.Event) -> None:
        await self._publish_health(sync_succeeded=False)
        bf_task = asyncio.create_task(self._run_continuous_gmail_backfill_loop(stop_event))
        interval_sec = max(self._settings.sync_interval_hours, 6) * 3600
        try:
            while not stop_event.is_set():
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=interval_sec)
                except TimeoutError:
                    logger.info("Running scheduled financial sync")
                    try:
                        await self.sync_all(lookback_days=None)
                    except Exception:
                        logger.exception("Scheduled sync cycle failed; continuing")
        finally:
            bf_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await bf_task
