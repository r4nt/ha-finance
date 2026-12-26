"""Direct FinTS 3.0 connector package (DKB & comdirect)."""

from app.connectors.fints.connector import (
    FinTSAuthRequiredError,
    FinTSConnector,
    FinTSError,
)
from app.connectors.fints.routes import build_fints_plugin

__all__ = [
    "FinTSAuthRequiredError",
    "FinTSConnector",
    "FinTSError",
    "build_fints_plugin",
]
