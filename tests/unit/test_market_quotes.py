"""Unit tests for read-only live market quotes (Tradegate ISIN/EUR + Yahoo Finance tickers)."""

from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal
from uuid import UUID

import httpx
import pytest
import respx

from app.market.quotes import (
    TRADEGATE_BASE,
    YAHOO_BASE,
    LiveQuote,
    MarketQuoteService,
    is_percentage_quoted_bond,
    parse_tradegate_number,
)


def test_parse_tradegate_number_and_bond_detection() -> None:
    assert parse_tradegate_number(107.62) == Decimal("107.62")
    assert parse_tradegate_number("1 491,00") == Decimal("1491.00")
    assert parse_tradegate_number("1\u00a0234,56") == Decimal("1234.56")
    assert parse_tradegate_number("748,10") == Decimal("748.10")
    assert parse_tradegate_number("./.") is None
    assert parse_tradegate_number(0) is None
    assert parse_tradegate_number(-5) is None
    assert parse_tradegate_number(True) is None

    # German Bund quoted in % of nominal (88.29% vs 0.8833 EUR per 1 EUR nominal)
    assert is_percentage_quoted_bond(
        isin="DE0001102531",
        name="Feb. 2031",
        raw_quote=Decimal("88.293"),
        avg_cost_per_unit=Decimal("0.8833"),
    )
    # Normal UCITS ETF is never classified as a percentage-quoted bond
    assert not is_percentage_quoted_bond(
        isin="IE00B5BMR087",
        name="Core S&P 500 USD (Acc)",
        raw_quote=Decimal("748.04"),
        avg_cost_per_unit=Decimal("450.58"),
    )


@pytest.mark.asyncio
async def test_market_quote_service_tradegate_yahoo_and_cache() -> None:
    svc = MarketQuoteService(cache_ttl_sec=300.0)

    with respx.mock as mock:
        tg_etf = mock.get(f"{TRADEGATE_BASE}/refresh.php", params={"isin": "IE00B53SZB19"}).mock(
            return_value=httpx.Response(
                200,
                json={"bid": "1 491,20", "ask": "1 491,40", "last": "1 491,00", "close": 1500.0},
            )
        )
        tg_bund = mock.get(f"{TRADEGATE_BASE}/refresh.php", params={"isin": "DE0001102531"}).mock(
            return_value=httpx.Response(
                200,
                json={"bid": 88.283, "ask": 88.303, "last": "./.", "close": 88.371},
            )
        )
        yh_goog = mock.get(
            f"{YAHOO_BASE}/v8/finance/chart/GOOG", params={"range": "5d", "interval": "1d"}
        ).mock(
            return_value=httpx.Response(
                200,
                json={
                    "chart": {
                        "result": [{"meta": {"regularMarketPrice": 289.2, "currency": "USD"}}]
                    }
                },
            )
        )

        # 1. EUR UCITS ETF -> Tradegate last price
        q_etf = await svc.fetch_quote_for_position(
            isin="IE00B53SZB19", ticker=None, currency="EUR", name="NASDAQ100"
        )
        assert q_etf is not None
        assert q_etf.price == Decimal("1491.000000")
        assert q_etf.currency == "EUR"
        assert q_etf.source == "live_tradegate"
        assert not q_etf.is_bond_pct

        # Cached call avoids duplicate HTTP request; force=True re-fetches
        q_etf2 = await svc.fetch_quote_for_position(
            isin="IE00B53SZB19", ticker=None, currency="EUR"
        )
        assert q_etf2 == q_etf
        assert tg_etf.call_count == 1
        await svc.fetch_quote_for_position(
            isin="IE00B53SZB19", ticker=None, currency="EUR", force=True
        )
        assert tg_etf.call_count == 2

        # 2. German Bund -> Tradegate bid/ask midpoint divided by 100
        q_bund = await svc.fetch_quote_for_position(
            isin="DE0001102531",
            ticker=None,
            currency="EUR",
            name="Feb. 2031",
            avg_cost_per_unit=Decimal("0.8833"),
        )
        assert q_bund is not None
        assert q_bund.price == Decimal("0.882930")
        assert q_bund.is_bond_pct
        assert tg_bund.call_count == 1

        # 3. US Ticker in USD -> Yahoo Finance
        q_goog = await svc.fetch_quote_for_position(
            isin=None, ticker="GOOG", currency="USD", name="Alphabet"
        )
        assert q_goog is not None
        assert q_goog.price == Decimal("289.200000")
        assert q_goog.currency == "USD"
        assert q_goog.source == "live_yahoo"
        assert yh_goog.call_count == 1

        # 4. Invalid identifiers rejected without making HTTP requests
        assert await svc.fetch_tradegate_isin("../evil") is None
        assert await svc.fetch_yahoo_ticker("../evil") is None


@pytest.mark.asyncio
async def test_refresh_live_prices_carries_forward_failed_quotes() -> None:
    """When one position in an account fails to quote, all positions stay in v_latest_positions."""
    from app.config import Settings
    from app.scheduler.runner import SyncOrchestrator

    acct_id = UUID("11111111-1111-1111-1111-111111111111")
    saved: list[tuple[UUID, list[object]]] = []

    class _FakeRepo:
        async def get_latest_positions_with_accounts(self) -> list[dict[str, object]]:
            return [
                {
                    "account_id": acct_id,
                    "account_external_id": "tr:depot",
                    "security_key": "IE00B5BMR087",
                    "isin": "IE00B5BMR087",
                    "wkn": None,
                    "ticker": None,
                    "name": "Core S&P 500",
                    "quantity": Decimal("10"),
                    "unit_price": None,
                    "market_value": None,
                    "cost_basis": Decimal("4500.00"),
                    "currency": "EUR",
                    "source": "trade_republic_ws",
                    "captured_at": datetime(2026, 12, 27, tzinfo=UTC),
                },
                {
                    "account_id": acct_id,
                    "account_external_id": "tr:depot",
                    "security_key": "XX0000000000",
                    "isin": "XX0000000000",
                    "wkn": None,
                    "ticker": None,
                    "name": "Illiquid Security",
                    "quantity": Decimal("5"),
                    "unit_price": Decimal("20.00"),
                    "market_value": Decimal("100.00"),
                    "cost_basis": Decimal("90.00"),
                    "currency": "EUR",
                    "source": "trade_republic_ws",
                    "captured_at": datetime(2026, 12, 27, tzinfo=UTC),
                },
            ]

        async def insert_position_snapshots(self, aid: UUID, snaps: list[object]) -> int:
            saved.append((aid, snaps))
            return len(snaps)

    class _FakeQuotes:
        async def fetch_quotes_batch(
            self, items: list[dict[str, object]], *, force: bool = False
        ) -> list[LiveQuote | None]:
            return [
                LiveQuote(
                    price=Decimal("748.040000"),
                    currency="EUR",
                    source="live_tradegate",
                    quoted_at=datetime.now(UTC),
                ),
                None,
            ]

    orch = SyncOrchestrator(
        settings=Settings(),
        ingestor_repo=_FakeRepo(),  # type: ignore[arg-type]
        connectors=[],
        gmail_connector=None,  # type: ignore[arg-type]
        evidence_service=None,  # type: ignore[arg-type]
        ha_client=None,  # type: ignore[arg-type]
        quote_service=_FakeQuotes(),  # type: ignore[arg-type]
    )
    res = await orch.refresh_live_prices(force=True)
    assert res == {"accounts": 1, "positions": 2, "updated": 1, "failed": 1}
    assert len(saved) == 1
    snaps = saved[0][1]
    assert len(snaps) == 2
    # Both snapshots share the exact same captured_at so neither disappears from v_latest_positions
    assert snaps[0].captured_at == snaps[1].captured_at  # type: ignore[attr-defined]
    assert snaps[0].market_value == Decimal("7480.4000")  # type: ignore[attr-defined]
    assert snaps[0].source == "live_tradegate"  # type: ignore[attr-defined]
    assert snaps[1].market_value == Decimal("100.00")  # type: ignore[attr-defined]
    assert snaps[1].source == "trade_republic_ws"  # type: ignore[attr-defined]
