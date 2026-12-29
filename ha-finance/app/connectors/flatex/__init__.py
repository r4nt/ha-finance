"""Flatex (biw AG / FinTech Group Bank AG / flatex Bank AG / flatexDEGIRO) PDF statement parser."""

from app.connectors.flatex.pdf_parser import (
    FLATEX_DEFAULT_DEPOT_ACCOUNT_ID,
    combine_flatex_pdf_events,
    parse_flatex_pdf,
)

__all__ = [
    "FLATEX_DEFAULT_DEPOT_ACCOUNT_ID",
    "combine_flatex_pdf_events",
    "parse_flatex_pdf",
]
