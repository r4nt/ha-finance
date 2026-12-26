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
    FinancialConnector,
)
from app.connectors.gmail import GmailReadOnlyConnector
from app.db.repositories import IngestorRepository
from app.domain.models import AuthState, AuthStatus
from app.evidence.matcher import (
    EvidenceService,
    parse_evidence_date,
    should_auto_match_evidence,
)
from app.ha.supervisor import HASupervisorClient

logger = logging.getLogger(__name__)

_MAX_AUTO_GMAIL_MATCHES_PER_RUN = 500
_MAX_LOOKBACK_DAYS = 3650
_INITIAL_BACKFILL_DAYS = 3650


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
    ) -> None:
        self._settings = settings
        self._repo = ingestor_repo
        self._connectors = {c.provider_name: c for c in connectors}
        self._gmail = gmail_connector
        self._evidence = evidence_service
        self._ha = ha_client
        self._lock = asyncio.Lock()
        self._bg_task: asyncio.Task[None] | None = None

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

    def trigger_background_sync(
        self, *, lookback_days: int = 30, psu_ip: str | None = None
    ) -> bool:
        """Start an asynchronous sync if none is currently running; returns True if started."""

        async def _job() -> None:
            tok = ATTENDED_PSU_IP.set(psu_ip) if psu_ip else None
            try:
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

    async def sync_all(self, *, lookback_days: int | None = None) -> dict[str, Any]:
        results: dict[str, Any] = {}
        any_ok = False
        for provider in self._connectors:
            res = await self.sync_provider(provider, lookback_days=lookback_days)
            results[provider] = res
            if res.get("status") == "ok" and int(res.get("accounts") or 0) > 0:
                any_ok = True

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
        self, provider_name: str, *, lookback_days: int | None = None
    ) -> dict[str, Any]:
        connector = self._connectors.get(provider_name)
        if connector is None:
            raise LookupError(f"Unknown connector provider: {provider_name}")

        async with self._lock:
            statuses = await connector.auth_status()
            if statuses and all(st.state == AuthState.NOT_CONFIGURED for st in statuses):
                return self._sync_result(provider_name, "not_configured", skipped=True)

            run_id = await self._repo.start_sync_run(provider_name)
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

                for bal in await connector.fetch_balances():
                    acct_id = ext_to_id.get(bal.account_external_id)
                    if acct_id is not None:
                        await self._repo.insert_balance_snapshot(acct_id, bal)

                if isinstance(connector, BrokerageConnector):
                    by_acct: dict[UUID, list[Any]] = {}
                    for pos in await connector.fetch_positions():
                        aid = ext_to_id.get(pos.account_external_id)
                        if aid is not None:
                            by_acct.setdefault(aid, []).append(pos)
                    for aid, snaps in by_acct.items():
                        positions_total += await self._repo.insert_position_snapshots(aid, snaps)

                today = date.today()
                gmail_budget = _MAX_AUTO_GMAIL_MATCHES_PER_RUN

                for ext_id, acct_id in ext_to_id.items():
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
                        account_errors.append(f"Account sync error: {type(exc).__name__}")
                        logger.warning("Account transaction sync failed (%s)", type(exc).__name__)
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
                                acct_id, br_events
                            )
                        except ConnectorAuthRequiredError as exc:
                            auth_errors += 1
                            account_errors.append(str(exc))
                            logger.warning(
                                "Brokerage auth expired during sync (%s)", type(exc).__name__
                            )
                        except Exception as exc:
                            account_errors.append(f"Brokerage sync error: {type(exc).__name__}")
                            logger.warning("Brokerage event sync failed (%s)", type(exc).__name__)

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

                if auth_errors > 0 and auth_errors == len(ext_to_id):
                    final_status = "auth_required"
                elif account_errors and len(account_errors) == len(ext_to_id):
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
                    accounts=len(accounts),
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

    async def run_forever(self, stop_event: asyncio.Event) -> None:
        await self._publish_health(sync_succeeded=False)
        interval_sec = max(self._settings.sync_interval_hours, 6) * 3600
        while not stop_event.is_set():
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval_sec)
            except TimeoutError:
                logger.info("Running scheduled financial sync")
                try:
                    await self.sync_all(lookback_days=None)
                except Exception:
                    logger.exception("Scheduled sync cycle failed; continuing")
