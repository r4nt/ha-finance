"""Unit tests for Deutsche Bundesbank ECB FX store and German FIFO tax ledger."""

from __future__ import annotations

import stat
from datetime import date
from decimal import Decimal
from pathlib import Path

import httpx
import pytest

from app.connectors.base import readonly_http_client
from app.fx.bundesbank import (
    BUNDESBANK_BASE_URL,
    BUNDESBANK_HOST,
    BundesbankFxStore,
    FxRateError,
    parse_bundesbank_sdmx_csv,
)
from app.ledger.fifo import compute_fifo_ledger
from app.ledger.tax_pdf import render_anlage_kap_pdf

_SAMPLE_BBK_CSV = (
    "\ufeffDATAFLOW;BBK_STD_FREQ;BBK_STD_CURRENCY;TIME_PERIOD;OBS_VALUE\n"
    "BBK:BBEX3(1.0);D;USD;2025-01-02;1.0321\n"
    "BBK:BBEX3(1.0);D;USD;2025-01-03;1.0299\n"
    "BBK:BBEX3(1.0);D;USD;2025-01-04;.\n"
    "BBK:BBEX3(1.0);D;USD;2025-01-05;.\n"
    "BBK:BBEX3(1.0);D;USD;2025-01-06;1.0410\n"
    "BBK:BBEX3(1.0);D;USD;2025-06-16;1.1500\n"
)


def test_parse_bundesbank_sdmx_csv_and_fail_closed() -> None:
    rates = parse_bundesbank_sdmx_csv(_SAMPLE_BBK_CSV)
    assert rates == {
        "2025-01-02": "1.0321",
        "2025-01-03": "1.0299",
        "2025-01-06": "1.0410",
        "2025-06-16": "1.1500",
    }
    with pytest.raises(FxRateError, match="TIME_PERIOD"):
        parse_bundesbank_sdmx_csv("FOO;BAR\n1;2\n")
    with pytest.raises(FxRateError, match="no valid FX rates"):
        parse_bundesbank_sdmx_csv("TIME_PERIOD;OBS_VALUE\n2025-01-04;.\n")


@pytest.mark.asyncio
async def test_bundesbank_fx_store_caches_and_resolves_weekends(tmp_path: Path) -> None:
    calls = 0

    def _factory() -> httpx.AsyncClient:
        client = readonly_http_client(base_url=BUNDESBANK_BASE_URL, allowed_hosts={BUNDESBANK_HOST})

        def _handle(req: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(200, text=_SAMPLE_BBK_CSV)

        client._transport = httpx.MockTransport(_handle)
        return client

    cache_dir = tmp_path / "fx_cache"
    store = BundesbankFxStore(cache_dir, http_client_factory=_factory)
    await store.ensure_loaded("USD", max_needed_date=date(2025, 6, 16))
    assert calls == 1

    # Second load uses fresh disk cache with 0600 permissions
    await store.ensure_loaded("USD", max_needed_date=date(2025, 6, 16))
    assert calls == 1
    cache_file = cache_dir / "BBEX3_D_USD_EUR.json"
    assert stat.S_IMODE(cache_file.stat().st_mode) == 0o600

    # Exact weekday lookup
    rate_fri, dt_fri = store.lookup_rate("USD", date(2025, 1, 3))
    assert rate_fri == Decimal("1.0299") and dt_fri == date(2025, 1, 3)

    # Sunday falls back to Friday's official ECB fixing
    rate_sun, dt_sun = store.lookup_rate("USD", date(2025, 1, 5))
    assert rate_sun == Decimal("1.0299") and dt_sun == date(2025, 1, 3)

    # EUR is always 1.0 on the exact date
    assert store.lookup_rate("EUR", date(2025, 1, 5)) == (Decimal("1"), date(2025, 1, 5))

    # Unsupported currency & missing date gap fail closed
    with pytest.raises(FxRateError, match="Unsupported FX currency"):
        await store.refresh_currency("XYZ")
    with pytest.raises(FxRateError, match="No official Bundesbank FX rate"):
        store.lookup_rate("USD", date(2025, 3, 15))


def test_fifo_ledger_german_method_a_vs_b_splits_and_options() -> None:
    fx_map = {
        ("USD", date(2024, 1, 10)): (Decimal("1.0000"), date(2024, 1, 10)),
        ("USD", date(2024, 6, 10)): (Decimal("1.2500"), date(2024, 6, 10)),
        ("USD", date(2025, 2, 10)): (Decimal("1.2000"), date(2025, 2, 10)),
        ("USD", date(2025, 3, 10)): (Decimal("1.2000"), date(2025, 3, 10)),
    }

    def _fx(ccy: str, dt: date) -> tuple[Decimal, date]:
        if ccy == "EUR":
            return Decimal("1"), dt
        return fx_map[(ccy, dt)]

    events = [
        # Lot 1: 10 shares vested at $100 (FX 1.00 -> 1000 EUR cost)
        {
            "id": "e1",
            "account_id": "acct-1",
            "account_alias": "Schwab Equity Awards",
            "provider": "schwab",
            "trade_date": date(2024, 1, 10),
            "event_type": "transfer_in",
            "ticker": "ACME",
            "name": "ACME Corp",
            "quantity": Decimal("10"),
            "unit_price": Decimal("100"),
            "gross_amount": Decimal("1000"),
            "net_amount": None,
            "fees": None,
            "settlement_currency": "USD",
            "raw_payload": {"Action": "Deposit"},
        },
        # Lot 2: 10 shares vested at $125 (FX 1.25 -> 1000 EUR cost)
        {
            "id": "e2",
            "account_id": "acct-1",
            "account_alias": "Schwab Equity Awards",
            "provider": "schwab",
            "trade_date": date(2024, 6, 10),
            "event_type": "transfer_in",
            "ticker": "ACME",
            "name": "ACME Corp",
            "quantity": Decimal("10"),
            "unit_price": Decimal("125"),
            "gross_amount": Decimal("1250"),
            "net_amount": None,
            "fees": None,
            "settlement_currency": "USD",
            "raw_payload": {"Action": "Deposit"},
        },
        # 2:1 Stock split -> Lot 1 becomes 20 @ $50 (still 1000 EUR), Lot 2 becomes 20 @ $62.50
        {
            "id": "e3",
            "account_id": "acct-1",
            "account_alias": "Schwab Equity Awards",
            "provider": "schwab",
            "trade_date": date(2025, 2, 10),
            "event_type": "split",
            "ticker": "ACME",
            "name": "ACME Corp",
            "quantity": Decimal("20"),
            "unit_price": Decimal("2"),
            "gross_amount": None,
            "net_amount": None,
            "fees": None,
            "settlement_currency": "USD",
            "raw_payload": {"split_ratio": "2"},
        },
        # Same-day Option Exercise & Sell (must NOT consume RSU FIFO lots!)
        {
            "id": "e4",
            "account_id": "acct-1",
            "account_alias": "Schwab Equity Awards",
            "provider": "schwab",
            "trade_date": date(2025, 3, 10),
            "event_type": "sell",
            "ticker": "ACME",
            "name": "ACME Corp",
            "quantity": Decimal("5"),
            "unit_price": Decimal("72"),
            "gross_amount": Decimal("360"),
            "net_amount": Decimal("200"),
            "fees": Decimal("0"),
            "settlement_currency": "USD",
            "raw_payload": {"Action": "Exercise and Sell", "exercise_cost": "120"},
        },
        # FIFO Sale of 30 shares at $72 (FX 1.20) with $12 fee:
        # Consumes all 20 of Lot 1 (cost 1000 EUR) + 10 of Lot 2 (cost 500 EUR) = 1500 EUR cost
        # Proceeds = 30 * 72 = $2160 / 1.20 = 1800 EUR; Fees = $12 / 1.20 = 10 EUR
        # Method (a) Gain = 1800 - 10 - 1500 = +290.00 EUR
        # Method (b) Gain = (2160 - 12 - (1000 + 625)) / 1.20 = 523 / 1.20 = +435.83 EUR
        # FX Effect (a - b) = -145.83 EUR
        {
            "id": "e5",
            "account_id": "acct-1",
            "account_alias": "Schwab Equity Awards",
            "provider": "schwab",
            "trade_date": date(2025, 3, 10),
            "event_type": "sell",
            "ticker": "ACME",
            "name": "ACME Corp",
            "quantity": Decimal("30"),
            "unit_price": Decimal("72"),
            "gross_amount": Decimal("2160"),
            "net_amount": Decimal("2148"),
            "fees": Decimal("12"),
            "settlement_currency": "USD",
            "raw_payload": {"Action": "Sale"},
        },
    ]

    report = compute_fifo_ledger(events, fx_lookup=_fx)
    assert report.warnings == []

    sell_entries = [e for e in report.entries if e.kind == "sell"]
    assert len(sell_entries) == 1
    s = sell_entries[0]
    assert len(s.consumed_lots) == 2
    assert s.gross_eur == Decimal("1800.00")
    assert s.fees_eur == Decimal("10.00")
    assert s.cost_basis_eur == Decimal("1500.00")
    assert s.gain_loss_eur == Decimal("290.00")
    assert s.gain_loss_method_b_eur == Decimal("435.83")
    assert s.fx_effect_eur == Decimal("-145.83")
    assert s.running_qty == Decimal("10.00000000")

    # Remaining open position: 10 shares from Lot 2 (cost 500 EUR / $625)
    assert len(report.open_positions) == 1
    op = report.open_positions[0]
    assert op.open_qty == Decimal("10.00000000")
    assert op.cost_basis_native == Decimal("625.00")
    assert op.cost_basis_eur == Decimal("500.00")
    assert op.avg_cost_eur == Decimal("50.0000")

    # Annual summary matches
    assert len(report.annual_summary) == 1
    assert report.annual_summary[0].tax_year == 2025
    assert report.annual_summary[0].gain_loss_eur == Decimal("290.00")

    # Cross-check against latest broker position snapshots (exact match + mismatch + missing lot)
    checked_ok = compute_fifo_ledger(
        events,
        fx_lookup=_fx,
        latest_positions=[
            {
                "account_id": "acct-1",
                "account_alias": "Schwab Equity Awards",
                "provider": "schwab",
                "security_key": "ACME",
                "ticker": "ACME",
                "name": "ACME Corp",
                "quantity": Decimal("10.0000"),
                "market_value": Decimal("750.00"),
                "currency": "USD",
                "captured_at": "2026-12-27T12:00:00+00:00",
            }
        ],
    )
    assert checked_ok.warnings == []
    assert checked_ok.open_positions[0].reconciled is True
    assert checked_ok.open_positions[0].qty_diff == Decimal("0E-8")

    checked_diff = compute_fifo_ledger(
        events,
        fx_lookup=_fx,
        latest_positions=[
            {
                "account_id": "acct-1",
                "account_alias": "Schwab Equity Awards",
                "provider": "schwab",
                "security_key": "ACME",
                "ticker": "ACME",
                "name": "ACME Corp",
                "quantity": Decimal("12.0000"),
                "currency": "USD",
                "captured_at": "2026-12-27T12:00:00+00:00",
            },
            {
                "account_id": "acct-1",
                "account_alias": "Schwab Equity Awards",
                "provider": "schwab",
                "security_key": "OTHER",
                "ticker": "OTHER",
                "name": "Other Co",
                "quantity": Decimal("3.0000"),
                "currency": "USD",
                "captured_at": "2026-12-27T12:00:00+00:00",
            },
        ],
    )
    by_sec = {p.security_key: p for p in checked_diff.open_positions}
    assert by_sec["ACME"].reconciled is False
    assert by_sec["ACME"].qty_diff == Decimal("-2.00000000")
    assert by_sec["OTHER"].reconciled is False
    assert by_sec["OTHER"].broker_qty == Decimal("3.00000000")
    assert len(checked_diff.warnings) == 2

    # Anlage KAP combined summary with foreign USD dividends & 15% US withholding tax
    kap_rep = compute_fifo_ledger(
        events,
        fx_lookup=_fx,
        income_events=[
            {
                "id": "div-1",
                "account_id": "acct-1",
                "account_alias": "Schwab Equity Awards",
                "provider": "schwab",
                "institution_country": "US",
                "trade_date": date(2025, 3, 10),
                "event_type": "dividend",
                "ticker": "ACME",
                "name": "ACME Corp",
                "gross_amount": Decimal("120.00"),
                "net_amount": Decimal("120.00"),
                "settlement_currency": "USD",
                "tax_lines": [],
            },
            {
                "id": "wht-1",
                "account_id": "acct-1",
                "account_alias": "Schwab Equity Awards",
                "provider": "schwab",
                "institution_country": "US",
                "trade_date": date(2025, 3, 10),
                "event_type": "tax_adjustment",
                "ticker": "ACME",
                "name": "ACME Corp",
                "gross_amount": Decimal("18.00"),
                "net_amount": Decimal("-18.00"),
                "settlement_currency": "USD",
                "tax_lines": [
                    {
                        "tax_type": "withholding_tax",
                        "jurisdiction": "US",
                        "amount": Decimal("18.00"),
                        "currency": "USD",
                    }
                ],
            },
        ],
    )
    assert len(kap_rep.kap_summary) == 1
    kap = kap_rep.kap_summary[0]
    assert kap.is_foreign is True
    assert kap.stock_gains_eur == Decimal("290.00")
    assert kap.stock_losses_eur == Decimal("0.00")
    assert kap.dividends_eur == Decimal("100.00")  # $120 / 1.20
    assert kap.total_capital_income_eur == Decimal("390.00")  # Zeile 19 = 290 + 100
    assert kap.foreign_withholding_tax_eur == Decimal("15.00")  # Zeile 41 = $18 / 1.20

    # Render server-side Finanzamt Anlage KAP PDF and verify readable PDF output
    import io

    from pypdf import PdfReader

    pdf_bytes = render_anlage_kap_pdf(
        {
            "tax_year": 2025,
            "kap_rows": kap_rep.kap_summary,
            "sales": [e for e in kap_rep.entries if e.kind == "sell"],
            "incomes": kap_rep.income_entries,
            "totals": {
                "proceeds_eur": Decimal("1800.00"),
                "fees_eur": Decimal("10.00"),
                "cost_eur": Decimal("1500.00"),
                "gain_a_eur": Decimal("290.00"),
                "gain_b_eur": Decimal("435.83"),
                "dividends_eur": Decimal("100.00"),
                "interest_eur": Decimal("0.00"),
                "vorabpauschale_eur": Decimal("0.00"),
                "foreign_tax_eur": Decimal("15.00"),
                "german_tax_eur": Decimal("0.00"),
                "kap_z19_eur": Decimal("390.00"),
                "kap_z20_eur": Decimal("290.00"),
                "kap_z23_eur": Decimal("0.00"),
            },
        }
    )
    assert pdf_bytes.startswith(b"%PDF-")
    extracted = "\n".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(pdf_bytes)).pages)
    assert "Anlage KAP" in extracted
    assert "390,00 EUR" in extracted
    assert "15,00 EUR" in extracted
    assert "Dividende" in extracted
    assert "Ausl. Quellensteuer" in extracted
