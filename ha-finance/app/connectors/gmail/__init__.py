"""Multi-account strictly read-only Gmail evidence connector package."""

from app.connectors.gmail.connector import GmailConnectorError, GmailReadOnlyConnector
from app.connectors.gmail.routes import build_gmail_plugin

__all__ = [
    "GmailConnectorError",
    "GmailReadOnlyConnector",
    "build_gmail_plugin",
]
