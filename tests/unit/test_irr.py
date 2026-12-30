"""Unit tests for Excel-compatible ACT/365 XIRR and IRR vs. FIFO performance comparison."""

from __future__ import annotations

from datetime import date
from decimal import Decimal

import pytest

from app.ledger.fifo import compute_fifo_ledger, pick_best_security_name
from app.ledger.irr import compute_irr_vs_fifo, compute_xirr


def test_pick_best_security_name_filters_action_and_share_class_noise() -> None:
    assert pick_best_security_name("GOOG", ["RS", "Share Sale", "Restricted Stock"]) == "GOOG"
    assert (
        pick_best_security_name("DE0001030716", ["1 Ausbuchung Anleihe Okt. 2025"])
        == "Anleihe Okt. 2025"
    )
    assert (
        pick_best_security_name(
            "IE00B5BMR087", ["Reg. Shares USD (Acc) o.N.", "Core S&P 500 USD (Acc)"]
        )
        == "Core S&P 500 USD (Acc)"
    )


def test_compute_xirr_matches_exact_annualized_rates() -> None:
    # Exact 1-year +10% return: -1000 on 2025-01-01 -> +1100 on 2026-01-01 (365 days)
    r = compute_xirr([(date(2025, 1, 1), Decimal("-1000")), (date(2026, 1, 1), Decimal("1100"))])
    assert r is not None
    assert r == pytest.approx(0.10, abs=1e-6)

    # Exact 2-year compound +20%/yr: -1000 -> +1440 after 730 days
    r2 = compute_xirr([(date(2023, 1, 1), Decimal("-1000")), (date(2024, 12, 31), Decimal("1440"))])
    assert r2 is not None
    assert r2 == pytest.approx(0.20, abs=1e-5)

    # Exact negative return (-25% over 1 year)
    r_neg = compute_xirr([(date(2025, 1, 1), Decimal("-1000")), (date(2026, 1, 1), Decimal("750"))])
    assert r_neg is not None
    assert r_neg == pytest.approx(-0.25, abs=1e-6)

    # Multiple cashflows (Excel reference: -10000 on 2008-01-01, +2750 on 2008-03-01,
    # +4250 on 2008-10-30, +3250 on 2009-02-15, +2750 on 2009-04-01 -> ~37.3363%)
    excel_cfs = [
        (date(2008, 1, 1), Decimal("-10000")),
        (date(2008, 3, 1), Decimal("2750")),
        (date(2008, 10, 30), Decimal("4250")),
        (date(2009, 2, 15), Decimal("3250")),
        (date(2009, 4, 1), Decimal("2750")),
    ]
    r_excel = compute_xirr(excel_cfs)
    assert r_excel is not None
    assert r_excel == pytest.approx(0.37336253, abs=1e-5)

    # Short span (< 30 days) or one-sided cashflows -> None
    assert (
        compute_xirr([(date(2026, 1, 1), Decimal("-100")), (date(2026, 1, 15), Decimal("110"))])
        is None
    )
    assert compute_xirr([(date(2026, 1, 1), Decimal("-100"))]) is None


def test_compute_irr_vs_fifo_end_to_end() -> None:
    events = [
        {
            "id": "ev-buy-1",
            "account_id": "acct-1",
            "account_alias": "Test Depot",
            "provider": "trade_republic",
            "event_type": "buy",
            "isin": "IE00B5BMR087",
            "ticker": None,
            "name": "Core S&P 500",
            "quantity": Decimal("10"),
            "unit_price": Decimal("100.00"),
            "gross_amount": Decimal("1000.00"),
            "fees": Decimal("0.00"),
            "net_amount": Decimal("-1000.00"),
            "trade_currency": "EUR",
            "settlement_currency": "EUR",
            "trade_date": date(2024, 1, 1),
            "tax_year": 2024,
        },
        {
            "id": "ev-sell-1",
            "account_id": "acct-1",
            "account_alias": "Test Depot",
            "provider": "trade_republic",
            "event_type": "sell",
            "isin": "IE00B5BMR087",
            "ticker": None,
            "name": "Core S&P 500",
            "quantity": Decimal("5"),
            "unit_price": Decimal("120.00"),
            "gross_amount": Decimal("600.00"),
            "fees": Decimal("0.00"),
            "net_amount": Decimal("600.00"),
            "trade_currency": "EUR",
            "settlement_currency": "EUR",
            "trade_date": date(2025, 1, 1),
            "tax_year": 2025,
        },
    ]
    income_events = [
        {
            "id": "ev-div-1",
            "account_id": "acct-1",
            "account_alias": "Test Depot",
            "provider": "trade_republic",
            "institution_country": "DE",
            "event_type": "dividend",
            "isin": "IE00B5BMR087",
            "ticker": None,
            "name": "Core S&P 500",
            "gross_amount": Decimal("50.00"),
            "net_amount": Decimal("37.50"),
            "trade_currency": "EUR",
            "settlement_currency": "EUR",
            "trade_date": date(2025, 6, 1),
            "tax_year": 2025,
            "tax_lines": [
                {
                    "tax_type": "capital_gains_tax",
                    "jurisdiction": "DE",
                    "amount": Decimal("12.50"),
                    "currency": "EUR",
                }
            ],
        }
    ]
    positions = [
        {
            "account_id": "acct-1",
            "account_alias": "Test Depot",
            "provider": "trade_republic",
            "security_key": "IE00B5BMR087",
            "isin": "IE00B5BMR087",
            "ticker": None,
            "name": "Core S&P 500",
            "quantity": Decimal("5"),
            "market_value": Decimal("700.00"),
            "cost_basis": Decimal("500.00"),
            "currency": "EUR",
            "captured_at": None,
        }
    ]

    def _fx(ccy: str, d: date) -> tuple[Decimal, date]:
        return (Decimal("1"), d)

    fifo = compute_fifo_ledger(
        events,
        fx_lookup=_fx,
        income_events=income_events,
        latest_positions=positions,
    )
    irr = compute_irr_vs_fifo(fifo, fx_lookup=_fx, as_of_date=date(2026, 1, 1))
    assert len(irr.by_security) == 1
    row = irr.by_security[0]
    assert row.total_invested_eur == Decimal("1000.00")
    assert row.realized_proceeds_eur == Decimal("600.00")
    assert row.dividends_eur == Decimal("50.00")
    assert row.current_value_eur == Decimal("700.00")
    assert row.fifo_realized_gain_eur == Decimal("100.00")  # 600 - 500
    assert row.fifo_unrealized_gain_eur == Decimal("200.00")  # 700 - 500
    assert row.total_return_eur == Decimal("350.00")  # 100 + 200 + 50
    assert row.simple_return_pct == Decimal("35.00")
    assert row.xirr_pre_tax_pct is not None and row.xirr_pre_tax_pct > Decimal("20.00")
    assert row.xirr_post_tax_pct is not None and row.xirr_post_tax_pct < row.xirr_pre_tax_pct
    assert row.twr_cumulative_pct is not None and row.twr_cumulative_pct > Decimal("45.00")
    assert row.twr_annualized_pct is not None and row.twr_annualized_pct > Decimal("20.00")
    assert irr.portfolio is not None
    assert irr.portfolio.xirr_pre_tax_pct == row.xirr_pre_tax_pct
    assert irr.portfolio.twr_annualized_pct == row.twr_annualized_pct


def test_twr_timing_independence_and_stock_split_invariance() -> None:
    """TWR ignores deposit timing (unlike XIRR) and stays exact across a 20:1 stock split."""

    def _fx(ccy: str, d: date) -> tuple[Decimal, date]:
        return (Decimal("1"), d)

    # Scenario A: Half 1 +50% (100 -> 150), big deposit at 150, Half 2 -20% (150 -> 120).
    # True asset TWR = 1.50 * 0.80 - 1 = +20.00%, while XIRR is negative (big deposit lost 20%).
    ev_timing = [
        {
            "id": "b1",
            "account_id": "a1",
            "account_alias": "Depot",
            "provider": "trade_republic",
            "event_type": "buy",
            "isin": "IE00TEST0001",
            "ticker": None,
            "name": "Timing ETF",
            "quantity": Decimal("10"),
            "unit_price": Decimal("100.00"),
            "gross_amount": Decimal("1000.00"),
            "fees": Decimal("0"),
            "net_amount": Decimal("-1000.00"),
            "trade_currency": "EUR",
            "settlement_currency": "EUR",
            "trade_date": date(2025, 1, 1),
            "tax_year": 2025,
        },
        {
            "id": "b2",
            "account_id": "a1",
            "account_alias": "Depot",
            "provider": "trade_republic",
            "event_type": "buy",
            "isin": "IE00TEST0001",
            "ticker": None,
            "name": "Timing ETF",
            "quantity": Decimal("100"),
            "unit_price": Decimal("150.00"),
            "gross_amount": Decimal("15000.00"),
            "fees": Decimal("0"),
            "net_amount": Decimal("-15000.00"),
            "trade_currency": "EUR",
            "settlement_currency": "EUR",
            "trade_date": date(2025, 7, 2),
            "tax_year": 2025,
        },
    ]
    pos_timing = [
        {
            "account_id": "a1",
            "account_alias": "Depot",
            "provider": "trade_republic",
            "security_key": "IE00TEST0001",
            "isin": "IE00TEST0001",
            "ticker": None,
            "name": "Timing ETF",
            "quantity": Decimal("110"),
            "market_value": Decimal("13200.00"),  # 110 * 120 EUR
            "cost_basis": Decimal("16000.00"),
            "currency": "EUR",
            "captured_at": None,
        }
    ]
    fifo_t = compute_fifo_ledger(ev_timing, fx_lookup=_fx, latest_positions=pos_timing)
    res_t = compute_irr_vs_fifo(fifo_t, fx_lookup=_fx, as_of_date=date(2026, 1, 1))
    row_t = res_t.by_security[0]
    assert row_t.twr_cumulative_pct == Decimal("20.00")
    assert row_t.twr_annualized_pct == Decimal("20.00")
    assert row_t.xirr_pre_tax_pct is not None and row_t.xirr_pre_tax_pct < Decimal("-25.00")

    # Scenario B: 20:1 stock split (1 share @ 2000 -> +19 split shares -> 20 shares @ 110 = +10%)
    ev_split = [
        {
            "id": "s1",
            "account_id": "a2",
            "account_alias": "Schwab",
            "provider": "schwab",
            "event_type": "transfer_in",
            "isin": None,
            "ticker": "GOOG",
            "name": "Alphabet",
            "quantity": Decimal("1"),
            "unit_price": Decimal("2000.00"),
            "gross_amount": Decimal("2000.00"),
            "fees": Decimal("0"),
            "net_amount": Decimal("0"),
            "trade_currency": "EUR",
            "settlement_currency": "EUR",
            "trade_date": date(2022, 1, 1),
            "tax_year": 2022,
        },
        {
            "id": "s2",
            "account_id": "a2",
            "account_alias": "Schwab",
            "provider": "schwab",
            "event_type": "split",
            "isin": None,
            "ticker": "GOOG",
            "name": "Alphabet",
            "quantity": Decimal("19"),
            "unit_price": Decimal("20"),
            "gross_amount": None,
            "fees": Decimal("0"),
            "net_amount": None,
            "trade_currency": "EUR",
            "settlement_currency": "EUR",
            "trade_date": date(2022, 7, 15),
            "tax_year": 2022,
        },
    ]
    pos_split = [
        {
            "account_id": "a2",
            "account_alias": "Schwab",
            "provider": "schwab",
            "security_key": "GOOG",
            "isin": None,
            "ticker": "GOOG",
            "name": "Alphabet",
            "quantity": Decimal("20"),
            "market_value": Decimal("2200.00"),  # 20 * 110 EUR
            "cost_basis": Decimal("2000.00"),
            "currency": "EUR",
            "captured_at": None,
        }
    ]
    fifo_s = compute_fifo_ledger(ev_split, fx_lookup=_fx, latest_positions=pos_split)
    res_s = compute_irr_vs_fifo(fifo_s, fx_lookup=_fx, as_of_date=date(2023, 1, 1))
    row_s = res_s.by_security[0]
    assert row_s.twr_cumulative_pct == Decimal("10.00")
    assert row_s.twr_annualized_pct == Decimal("10.00")
    assert row_s.xirr_pre_tax_pct == Decimal("10.00")


def test_irr_across_depot_transfer_no_bogus_minus_99_or_plus_500() -> None:
    """Securities transferred via Depotübertrag combine into true lifetime XIRR/TWR."""

    def _fx(ccy: str, d: date) -> tuple[Decimal, date]:
        return (Decimal("1"), d)

    events = [
        # Bought 100 shares @ 100 EUR on Broker A (2020-01-01) -> 10,000 EUR
        {
            "id": "b1",
            "account_id": "a1",
            "account_alias": "Broker A",
            "provider": "flatex",
            "event_type": "buy",
            "isin": "IE00XFER0001",
            "name": "Example World ETF",
            "quantity": Decimal("100"),
            "unit_price": Decimal("100.00"),
            "gross_amount": Decimal("10000.00"),
            "fees": Decimal("0"),
            "net_amount": Decimal("-10000.00"),
            "trade_currency": "EUR",
            "settlement_currency": "EUR",
            "trade_date": date(2020, 1, 1),
            "tax_year": 2020,
        },
        # Tax-neutral Depotübertrag from Broker A -> Broker B on 2021-01-01
        {
            "id": "t_out",
            "account_id": "a1",
            "account_alias": "Broker A",
            "provider": "flatex",
            "event_type": "transfer_out",
            "isin": "IE00XFER0001",
            "name": "Example World ETF",
            "quantity": Decimal("100"),
            "settlement_currency": "EUR",
            "trade_date": date(2021, 1, 1),
            "tax_year": 2021,
            "raw_payload": {"transfer_kind": "depot_transfer"},
        },
        {
            "id": "t_in",
            "account_id": "a2",
            "account_alias": "Broker B",
            "provider": "comdirect",
            "event_type": "transfer_in",
            "isin": "IE00XFER0001",
            "name": "Example World ETF",
            "quantity": Decimal("100"),
            "settlement_currency": "EUR",
            "trade_date": date(2021, 1, 2),
            "tax_year": 2021,
            "raw_payload": {"transfer_kind": "depot_transfer"},
        },
        # Sold 100 shares @ 121 EUR on Broker B (2022-01-01) -> 12,100 EUR (+10% p.a. over 2 yrs)
        {
            "id": "s1",
            "account_id": "a2",
            "account_alias": "Broker B",
            "provider": "comdirect",
            "event_type": "sell",
            "isin": "IE00XFER0001",
            "name": "Example World ETF",
            "quantity": Decimal("100"),
            "unit_price": Decimal("121.00"),
            "gross_amount": Decimal("12100.00"),
            "fees": Decimal("0"),
            "net_amount": Decimal("12100.00"),
            "trade_currency": "EUR",
            "settlement_currency": "EUR",
            "trade_date": date(2022, 1, 1),
            "tax_year": 2022,
        },
    ]
    rep = compute_fifo_ledger(events, fx_lookup=_fx)
    irr = compute_irr_vs_fifo(rep, fx_lookup=_fx, as_of_date=date(2022, 1, 1))

    # Single unified cross-depot security row with exact ~+10% p.a. XIRR & TWR
    assert len(irr.by_security) == 1
    sec = irr.by_security[0]
    assert sec.account_alias == "Broker A → Broker B"
    assert sec.account_ids == ("a1", "a2")
    assert sec.total_invested_eur == Decimal("10000.00")
    assert sec.realized_proceeds_eur == Decimal("12100.00")
    assert sec.xirr_pre_tax_pct is not None
    assert Decimal("9.50") <= sec.xirr_pre_tax_pct <= Decimal("10.50")
    assert sec.twr_cumulative_pct == Decimal("21.00")

    # Per-account rows must NOT show bogus -99% on Broker A or infinite on Broker B
    by_acct = {r.account_alias: r for r in irr.by_account}
    assert by_acct["Broker A"].xirr_pre_tax_pct == Decimal("0.00")
    assert by_acct["Broker B"].xirr_pre_tax_pct is not None
    assert Decimal("20.00") <= by_acct["Broker B"].xirr_pre_tax_pct <= Decimal("22.00")

    # Portfolio matches unified lifetime XIRR
    assert irr.portfolio is not None
    assert irr.portfolio.xirr_pre_tax_pct == sec.xirr_pre_tax_pct
