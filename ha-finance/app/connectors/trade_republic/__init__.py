"""Strictly read-only Trade Republic connector and German PDF tax parser package."""

from app.connectors.trade_republic.connector import (
    TradeRepublicAuthRequiredError,
    TradeRepublicConnector,
    TradeRepublicError,
)
from app.connectors.trade_republic.routes import build_trade_republic_plugin

__all__ = [
    "TradeRepublicAuthRequiredError",
    "TradeRepublicConnector",
    "TradeRepublicError",
    "build_trade_republic_plugin",
]
