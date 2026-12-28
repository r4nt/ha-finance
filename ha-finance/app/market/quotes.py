"""Strictly read-only live security quote fetcher (no API keys required).

Sources:
- Tradegate Exchange (`https://www.tradegatebsx.com/refresh.php?isin=<ISIN>`)
  for EUR-denominated / ISIN-identified securities (UCITS ETFs, EU-traded stocks,
  and German government/corporate bonds quoted in % of nominal).
- Yahoo Finance (`https://query1.finance.yahoo.com/v8/finance/chart/<SYMBOL>`)
  for US tickers (e.g. `GOOG` in USD) and fallback for non-Tradegate symbols.

Security invariants:
- Strictly GET-only HTTPS:443 to two allowlisted hosts (`trust_env=False`,
  `follow_redirects=False` — no redirect chasing or credential headers).
- Inputs validated with strict ASCII regexes before interpolating into URLs.
- Bounded response size (256 KiB) and short per-request timeout.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from typing import Any

import httpx

from app.connectors.base import readonly_http_client

logger = logging.getLogger(__name__)

TRADEGATE_BASE = "https://www.tradegatebsx.com"
YAHOO_BASE = "https://query1.finance.yahoo.com"

_ISIN_RE = re.compile(r"\A[A-Z]{2}[A-Z0-9]{9}[0-9]\Z", re.ASCII)
_TICKER_RE = re.compile(r"\A[A-Z0-9][A-Z0-9.\-]{0,14}\Z", re.ASCII)
_BOND_ISIN_PREFIXES = ("DE000110", "DE000114", "DE000BU")
_BOND_NAME_RE = re.compile(
    r"(?:\banleihe\b|\bbund\b|\boblig|\btreasury\b|\bbond\b|"
    r"\b(?:jan|feb|mär|mar|apr|mai|may|jun|jul|aug|sep|okt|oct|nov|dez|dec)\.?\s+20\d{2}\b)",
    re.IGNORECASE,
)
_MAX_RESP_BYTES = 256 * 1024
_DEFAULT_CACHE_TTL_SEC = 300.0  # 5 minutes


class QuoteError(RuntimeError):
    """Sanitized market quote fetch/parse error."""


@dataclass(frozen=True, slots=True)
class LiveQuote:
    price: Decimal  # per 1 unit of position.quantity (for bonds: EUR per 1 EUR nominal)
    currency: str
    source: str  # "live_tradegate" or "live_yahoo"
    quoted_at: datetime
    is_bond_pct: bool = False


def parse_tradegate_number(raw: Any) -> Decimal | None:
    """Parse Tradegate numeric fields which mix JSON floats and German strings ('1 491,00')."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        val = Decimal(str(raw))
        return val if val.is_finite() and val > 0 else None
    text = str(raw).strip()
    if not text or text in {"./.", "-", "—", "n/a"}:
        return None
    # Strip spaces (German thousands separator in Tradegate strings like '1 491,00')
    cleaned = text.replace("\u00a0", "").replace(" ", "")
    if "," in cleaned and "." in cleaned:
        if cleaned.rfind(",") > cleaned.rfind("."):
            cleaned = cleaned.replace(".", "").replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    elif "," in cleaned:
        cleaned = cleaned.replace(",", ".")
    try:
        val = Decimal(cleaned)
    except InvalidOperation:
        return None
    return val if val.is_finite() and val > 0 else None


def is_percentage_quoted_bond(
    *,
    isin: str | None,
    name: str | None,
    raw_quote: Decimal,
    avg_cost_per_unit: Decimal | None,
) -> bool:
    """Detect bonds quoted in % of nominal (e.g. 88.29% vs 0.8833 EUR per 1 EUR nominal)."""
    # Ratio check against known unit cost basis is the strongest signal
    if avg_cost_per_unit is not None and Decimal("0.10") <= avg_cost_per_unit <= Decimal("2.50"):
        ratio = raw_quote / avg_cost_per_unit
        if Decimal("40") <= ratio <= Decimal("200"):
            return True
    clean_isin = (isin or "").strip().upper()
    if clean_isin.startswith(_BOND_ISIN_PREFIXES):
        return True
    return bool(
        name
        and _BOND_NAME_RE.search(name)
        and (avg_cost_per_unit is None or avg_cost_per_unit <= Decimal("2.50"))
    )


class MarketQuoteService:
    """Fetches and caches live security prices from Tradegate (ISIN/EUR) and Yahoo (tickers)."""

    def __init__(self, *, cache_ttl_sec: float = _DEFAULT_CACHE_TTL_SEC) -> None:
        self._cache_ttl = max(0.0, cache_ttl_sec)
        self._cache: dict[tuple[str, str], tuple[float, LiveQuote]] = {}

    def _get_cached(self, cache_key: tuple[str, str], *, force: bool) -> LiveQuote | None:
        if force or self._cache_ttl <= 0:
            return None
        entry = self._cache.get(cache_key)
        if entry is None:
            return None
        ts, quote = entry
        if (time.monotonic() - ts) > self._cache_ttl:
            self._cache.pop(cache_key, None)
            return None
        return quote

    def _put_cached(self, cache_key: tuple[str, str], quote: LiveQuote) -> None:
        if self._cache_ttl > 0:
            self._cache[cache_key] = (time.monotonic(), quote)

    async def fetch_tradegate_isin(
        self,
        isin: str,
        *,
        name: str | None = None,
        avg_cost_per_unit: Decimal | None = None,
        force: bool = False,
    ) -> LiveQuote | None:
        clean_isin = isin.strip().upper()
        if not _ISIN_RE.fullmatch(clean_isin):
            return None
        ckey = ("tradegate", clean_isin)
        if (cached := self._get_cached(ckey, force=force)) is not None:
            return cached

        async with readonly_http_client(base_url=TRADEGATE_BASE, timeout=12.0) as client:
            try:
                resp = await client.get(
                    "/refresh.php",
                    params={"isin": clean_isin},
                    headers={"User-Agent": "Mozilla/5.0", "Accept": "application/json"},
                )
            except httpx.HTTPError as exc:
                logger.warning("Tradegate quote request failed (%s)", type(exc).__name__)
                return None

        if resp.status_code != 200 or len(resp.content) > _MAX_RESP_BYTES:
            return None
        try:
            data = resp.json()
        except ValueError:
            return None
        if not isinstance(data, dict):
            return None

        # Prefer last traded price; fall back to bid/ask midpoint (common for Bunds), then close
        raw_price = parse_tradegate_number(data.get("last"))
        if raw_price is None:
            bid = parse_tradegate_number(data.get("bid"))
            ask = parse_tradegate_number(data.get("ask"))
            if bid is not None and ask is not None:
                raw_price = (bid + ask) / Decimal("2")
            else:
                raw_price = bid or ask or parse_tradegate_number(data.get("close"))
        if raw_price is None:
            return None

        bond_pct = is_percentage_quoted_bond(
            isin=clean_isin,
            name=name,
            raw_quote=raw_price,
            avg_cost_per_unit=avg_cost_per_unit,
        )
        unit_price = (
            (raw_price / Decimal("100")).quantize(Decimal("0.000001"))
            if bond_pct
            else raw_price.quantize(Decimal("0.000001"))
        )
        quote = LiveQuote(
            price=unit_price,
            currency="EUR",
            source="live_tradegate",
            quoted_at=datetime.now(UTC),
            is_bond_pct=bond_pct,
        )
        self._put_cached(ckey, quote)
        return quote

    async def fetch_yahoo_ticker(self, ticker: str, *, force: bool = False) -> LiveQuote | None:
        clean_sym = ticker.strip().upper()
        if not _TICKER_RE.fullmatch(clean_sym):
            return None
        ckey = ("yahoo", clean_sym)
        if (cached := self._get_cached(ckey, force=force)) is not None:
            return cached

        async with readonly_http_client(base_url=YAHOO_BASE, timeout=12.0) as client:
            try:
                resp = await client.get(
                    f"/v8/finance/chart/{clean_sym}",
                    params={"range": "5d", "interval": "1d"},
                    headers={"User-Agent": "Mozilla/5.0", "Accept": "application/json"},
                )
            except httpx.HTTPError as exc:
                logger.warning("Yahoo quote request failed (%s)", type(exc).__name__)
                return None

        if resp.status_code != 200 or len(resp.content) > _MAX_RESP_BYTES:
            return None
        try:
            payload = resp.json()
            results = (payload.get("chart") or {}).get("result") or []
            if not results or not isinstance(results[0], dict):
                return None
            meta = results[0].get("meta") or {}
        except (ValueError, AttributeError):
            return None

        raw_price = parse_tradegate_number(meta.get("regularMarketPrice"))
        if raw_price is None:
            raw_price = parse_tradegate_number(meta.get("chartPreviousClose"))
        if raw_price is None:
            return None
        ccy = str(meta.get("currency") or "USD").strip().upper()[:3]
        if len(ccy) != 3 or not ccy.isalpha():
            ccy = "USD"
        quote = LiveQuote(
            price=raw_price.quantize(Decimal("0.000001")),
            currency=ccy,
            source="live_yahoo",
            quoted_at=datetime.now(UTC),
        )
        self._put_cached(ckey, quote)
        return quote

    async def fetch_quote_for_position(
        self,
        *,
        isin: str | None,
        ticker: str | None,
        currency: str,
        name: str | None = None,
        avg_cost_per_unit: Decimal | None = None,
        force: bool = False,
    ) -> LiveQuote | None:
        """Select best public quote source for a position's identifier & currency."""
        clean_ccy = (currency or "EUR").strip().upper()
        clean_isin = (isin or "").strip().upper()
        clean_ticker = (ticker or "").strip().upper()

        # EUR positions with ISIN -> Tradegate directly in EUR (handles ETFs, stocks, & Bunds)
        if clean_ccy == "EUR" and clean_isin and _ISIN_RE.fullmatch(clean_isin):
            q = await self.fetch_tradegate_isin(
                clean_isin,
                name=name,
                avg_cost_per_unit=avg_cost_per_unit,
                force=force,
            )
            if q is not None:
                return q

        # Ticker positions (e.g. Schwab USD stocks like GOOG) -> Yahoo Finance
        if clean_ticker and _TICKER_RE.fullmatch(clean_ticker):
            q = await self.fetch_yahoo_ticker(clean_ticker, force=force)
            if q is not None and q.currency == clean_ccy:
                return q

        # Fallback: try Tradegate if ISIN exists and currency is EUR (or any currency if needed)
        if clean_isin and _ISIN_RE.fullmatch(clean_isin) and clean_ccy == "EUR":
            return await self.fetch_tradegate_isin(
                clean_isin,
                name=name,
                avg_cost_per_unit=avg_cost_per_unit,
                force=force,
            )
        return None

    async def fetch_quotes_batch(
        self,
        items: list[dict[str, Any]],
        *,
        force: bool = False,
        max_concurrency: int = 4,
    ) -> list[LiveQuote | None]:
        """Fetch live quotes concurrently with bounded concurrency."""
        sem = asyncio.Semaphore(max(1, max_concurrency))

        async def _one(item: dict[str, Any]) -> LiveQuote | None:
            async with sem:
                return await self.fetch_quote_for_position(
                    isin=item.get("isin"),
                    ticker=item.get("ticker"),
                    currency=str(item.get("currency") or "EUR"),
                    name=item.get("name"),
                    avg_cost_per_unit=item.get("avg_cost_per_unit"),
                    force=force,
                )

        return list(await asyncio.gather(*(_one(it) for it in items)))
