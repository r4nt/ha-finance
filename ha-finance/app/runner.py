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
from app.connectors.banking4 import build_banking4_plugin
from app.connectors.comdirect import ComdirectConnector, build_comdirect_plugin
from app.connectors.enable_banking import (
    EnableBankingConnector,
    build_enable_banking_plugin,
)
from app.connectors.fints import FinTSConnector, build_fints_plugin
from app.connectors.gmail import GmailReadOnlyConnector, build_gmail_plugin
from app.connectors.schwab import SchwabConnector, build_schwab_plugin
from app.connectors.trade_republic import TradeRepublicConnector, build_trade_republic_plugin
from app.db.pool import DualRolePools
from app.db.repositories import AgentRepository, IngestorRepository
from app.evidence.kv_store import EvidenceKVStore
from app.evidence.matcher import EvidenceService
from app.fx.bundesbank import BundesbankFxStore
from app.ha.supervisor import HASupervisorClient
from app.scheduler.runner import SyncOrchestrator
from app.security.doc_vault import DocumentVault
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
    for noisy_logger in ("fints", "httpx", "httpcore", "urllib3", "websockets"):
        logging.getLogger(noisy_logger).setLevel(logging.WARNING)
    logger = logging.getLogger("ha_finance.runner")

    vault = SecretVault(settings.vault_dir)
    doc_vault = DocumentVault(settings.doc_vault_dir, vault)
    fx_store = BundesbankFxStore(settings.fx_cache_dir)
    token_manager = AgentTokenManager(vault.scoped(AgentTokenManager.NAMESPACE))
    kv_store = EvidenceKVStore(settings.evidence_kv_path)

    pools = DualRolePools(settings)
    await pools.open()

    ingestor_repo = IngestorRepository(pools)
    agent_repo = AgentRepository(pools)

    enable_banking = EnableBankingConnector(vault.scoped(*EnableBankingConnector.VAULT_NAMESPACES))
    fints = FinTSConnector(vault.scoped(*FinTSConnector.VAULT_NAMESPACES), doc_vault=doc_vault)
    trade_republic = TradeRepublicConnector(
        vault.scoped(*TradeRepublicConnector.VAULT_NAMESPACES), doc_vault=doc_vault
    )
    comdirect = ComdirectConnector(
        vault.scoped(*ComdirectConnector.VAULT_NAMESPACES), doc_vault=doc_vault
    )
    schwab = SchwabConnector(vault.scoped(*SchwabConnector.VAULT_NAMESPACES))
    gmail = GmailReadOnlyConnector(
        vault.scoped(*GmailReadOnlyConnector.VAULT_NAMESPACES), doc_vault=doc_vault
    )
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
        connectors=[enable_banking, fints, trade_republic, comdirect, schwab],
        gmail_connector=gmail,
        evidence_service=evidence_service,
        ha_client=ha_client,
    )

    ingress_app = create_ingress_app(
        settings=settings,
        ingestor_repo=ingestor_repo,
        kv_store=kv_store,
        doc_vault=doc_vault,
        secret_vault=vault,
        fx_store=fx_store,
        orchestrator=orchestrator,
        token_manager=token_manager,
        reauth_plugins=[
            build_enable_banking_plugin(enable_banking),
            build_fints_plugin(fints, orchestrator=orchestrator),
            build_trade_republic_plugin(trade_republic, orchestrator=orchestrator),
            build_comdirect_plugin(
                comdirect,
                orchestrator=orchestrator,
                ingestor_repo=ingestor_repo,
                doc_vault=doc_vault,
            ),
            build_schwab_plugin(schwab, ingestor_repo=ingestor_repo, doc_vault=doc_vault),
            build_banking4_plugin(ingestor_repo=ingestor_repo),
            build_gmail_plugin(gmail),
        ],
    )
    agent_app = create_agent_app(
        agent_repo=agent_repo,
        evidence_service=evidence_service,
        token_manager=token_manager,
        fx_store=fx_store,
    )

    # proxy_headers=False ensures request.client.host reflects the kernel TCP peer IP (172.30.32.2)
    # In dev_mode, send Connection: close so loopback TCP tunnels never pool half-closed sockets.
    ingress_server = _ManagedUvicornServer(
        uvicorn.Config(
            ingress_app,
            host=settings.ingress_host,
            port=settings.ingress_port,
            log_level=settings.log_level.lower(),
            proxy_headers=False,
            access_log=False,
            headers=[("Connection", "close")] if settings.dev_mode else None,
        )
    )
    agent_server = _ManagedUvicornServer(
        uvicorn.Config(
            agent_app,
            host=settings.agent_host,
            port=settings.agent_port,
            log_level=settings.log_level.lower(),
            proxy_headers=False,
            access_log=False,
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
