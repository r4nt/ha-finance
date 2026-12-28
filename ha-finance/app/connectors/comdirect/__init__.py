"""Strictly read-only comdirect REST API (Depot + PostBox PDFs) & Finanzreport backfill."""

from app.connectors.comdirect.connector import ComdirectConnector
from app.connectors.comdirect.finanzreport_backfill import (
    analyze_finanzreport_overlap,
    scan_vaulted_finanzreports,
)
from app.connectors.comdirect.finanzreport_parser import parse_finanzreport_pdf
from app.connectors.comdirect.pdf_parser import (
    COMDIRECT_DEFAULT_DEPOT_ACCOUNT_ID,
    combine_comdirect_pdf_events,
    parse_comdirect_pdf,
    parse_comdirect_pdf_text,
)
from app.connectors.comdirect.routes import build_comdirect_plugin

__all__ = [
    "COMDIRECT_DEFAULT_DEPOT_ACCOUNT_ID",
    "ComdirectConnector",
    "analyze_finanzreport_overlap",
    "build_comdirect_plugin",
    "combine_comdirect_pdf_events",
    "parse_comdirect_pdf",
    "parse_comdirect_pdf_text",
    "parse_finanzreport_pdf",
    "scan_vaulted_finanzreports",
]
