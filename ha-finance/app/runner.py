"""Dual-server asyncio entrypoint: Ingress UI (:8099), Agent REST+MCP (:8080), and Scheduler."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
from collections.abc import Generator

import uvicorn

from app.api.agent_rest import create_agent_app
from app.api.ingress_ui import create_ingress_app
from app.config import load_settings
from app.connectors.fints import FinTSConnector
from app.connectors.gmail import GmailReadOnlyConnector
from app.db.pool import DualRolePools
from app.db.repositories import AgentRepository, IngestorRepository
from app.evidence.kv_store import EvidenceKVStore
from app.evidence.matcher import EvidenceService
from app.ha.supervisor import HASupervisorClient
from app.scheduler.runner import SyncOrchestrator
from app.security.vault import AgentTokenManager, SecretVault


class _ManagedUvicornServer(uvicorn.Server):
    """Disable Uvicorn's global signal capture so runner.py owns clean SIGTERM/SIGINT shutdown."""

    @contextlib.contextmanager
    def capture_signals(self) -> Generator[None, None, None]:
        yield


async def run_services() -> None:
    os.umask(0o077)
    settings = load_settings()
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    # Clamp verbose third-party transport loggers so log_level=debug never dumps TANs/IBANs/URLs
    for noisy_logger in ("fints", "httpx", "httpcore", "urllib3"):
        logging.getLogger(noisy_logger).setLevel(logging.WARNING)
    logger = logging.getLogger("ha_finance.runner")

    vault = SecretVault(settings.vault_dir)
    token_manager = AgentTokenManager(vault)
    kv_store = EvidenceKVStore(settings.evidence_kv_path)

    pools = DualRolePools(settings)
    await pools.open()

    ingestor_repo = IngestorRepository(pools)
    agent_repo = AgentRepository(pools)

    fints = FinTSConnector(vault)
    gmail = GmailReadOnlyConnector(vault)
    evidence_service = EvidenceService(
        gmail,
        kv_store,
        default_days_before=settings.gmail_days_before,
        default_days_after=settings.gmail_days_after,
        max_window_days=settings.gmail_max_search_window_days,
    )
    ha_client = HASupervisorClient(settings)

    orchestrator = SyncOrchestrator(
        settings=settings,
        ingestor_repo=ingestor_repo,
        connectors=[fints],
        gmail_connector=gmail,
        evidence_service=evidence_service,
        ha_client=ha_client,
    )

    ingress_app = create_ingress_app(
        settings=settings,
        ingestor_repo=ingestor_repo,
        fints=fints,
        gmail=gmail,
        kv_store=kv_store,
        orchestrator=orchestrator,
        token_manager=token_manager,
    )
    agent_app = create_agent_app(
        agent_repo=agent_repo,
        evidence_service=evidence_service,
        token_manager=token_manager,
    )

    # proxy_headers=False ensures request.client.host reflects the kernel TCP peer IP (172.30.32.2)
    ingress_server = _ManagedUvicornServer(
        uvicorn.Config(
            ingress_app,
            host=settings.ingress_host,
            port=settings.ingress_port,
            log_level=settings.log_level.lower(),
            proxy_headers=False,
        )
    )
    agent_server = _ManagedUvicornServer(
        uvicorn.Config(
            agent_app,
            host=settings.agent_host,
            port=settings.agent_port,
            log_level=settings.log_level.lower(),
            proxy_headers=False,
        )
    )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)

    async def _shutdown_watcher() -> None:
        await stop_event.wait()
        ingress_server.should_exit = True
        agent_server.should_exit = True

    logger.info(
        "Starting ha-finance (Ingress :%s, Agent REST+MCP :%s)",
        settings.ingress_port,
        settings.agent_port,
    )
    try:
        await asyncio.gather(
            ingress_server.serve(),
            agent_server.serve(),
            orchestrator.run_forever(stop_event),
            _shutdown_watcher(),
        )
    finally:
        await orchestrator.shutdown()
        await pools.close()


def main() -> None:
    asyncio.run(run_services())


if __name__ == "__main__":
    main()
