"""Money-Weighted Annualized Return (XIRR) vs. German FIFO Performance Comparison.

Uses Excel/Google-Sheets-compatible ACT/365 XIRR:
    sum_i  CF_i / (1 + r)^((d_i - d_0) / 365) = 0

Cashflow sign convention (investor perspective, converted to EUR via Bundesbank ECB FX):
- Acquisitions (buys, RSU vests, transfer_in): negative cashflow (-cost_basis_eur)
- Sales (net of selling fees): positive cashflow (+proceeds_eur - fees_eur)
- Dividends, distributions, interest: positive cashflow (+gross_eur)
- Taxes (for post-tax XIRR): negative cashflow (-foreign_wht_eur - german_tax_eur)
- Current open position market value (as of valuation date): positive terminal cashflow
"""

from __future__ import annotations

import math
from bisect import bisect_right
from dataclasses import dataclass, field
from datetime import date
from decimal import ROUND_HALF_UP, Decimal

from app.ledger.fifo import (
    FifoLedgerReport,
    FxLookup,
    LedgerEntry,
    canonical_security_key,
    pick_best_security_name,
)

_Q2 = Decimal("0.01")
_MIN_ANNUALIZE_DAYS = 30
_MIN_TWR_SHORT_GUARD_DAYS = 90
_MAX_SHORT_TWR_ANN_RATE = 5.0  # > +500% annualized on <90d holding is misleading noise
_BRACKET_GRID: tuple[float, ...] = (
    -0.999,
    -0.99,
    -0.95,
    -0.8,
    -0.5,
    -0.25,
    -0.1,
    0.0,
    0.05,
    0.1,
    0.2,
    0.35,
    0.5,
    0.75,
    1.0,
    1.5,
    2.5,
    5.0,
    10.0,
    25.0,
    100.0,
)


def _r2(val: Decimal) -> Decimal:
    return val.quantize(_Q2, rounding=ROUND_HALF_UP)


def compute_xirr(cashflows: list[tuple[date, Decimal]]) -> float | None:
    """Compute exact ACT/365 annualized XIRR (as a decimal, e.g. 0.125 = +12.5%/yr).

    Returns ``None`` if cashflows lack both inflows and outflows, span fewer than 30 days,
    or have no real root in (-99.9%, +10,000%].
    """
    # Aggregate same-day cashflows and drop zeros
    by_day: dict[date, float] = {}
    for d, amt in cashflows:
        fval = float(amt)
        if fval != 0.0:
            by_day[d] = by_day.get(d, 0.0) + fval
    pts = sorted((d, v) for d, v in by_day.items() if abs(v) > 1e-9)
    if len(pts) < 2:
        return None
    if not (any(v < 0.0 for _, v in pts) and any(v > 0.0 for _, v in pts)):
        return None
    d0 = pts[0][0]
    span_days = (pts[-1][0] - d0).days
    if span_days < _MIN_ANNUALIZE_DAYS:
        return None

    t_cf = [((d - d0).days / 365.0, v) for d, v in pts]
    scale = max(abs(v) for _, v in t_cf)
    tol = max(1e-7, scale * 1e-10)

    def _npv(rate: float) -> float:
        base = 1.0 + rate
        if base <= 0.0:
            return float("inf")
        total = 0.0
        for t, cf in t_cf:
            total += cf / (base**t)
        return total

    def _dnpv(rate: float) -> float:
        base = 1.0 + rate
        if base <= 0.0:
            return float("inf")
        total = 0.0
        for t, cf in t_cf:
            if t != 0.0:
                total -= (t * cf) / (base ** (t + 1.0))
        return total

    # 1. Try damped Newton-Raphson from multiple sensible starting points
    for guess in (0.10, 0.0, 0.25, -0.15, 0.50):
        r = guess
        for _ in range(80):
            try:
                f = _npv(r)
                if abs(f) <= tol:
                    if -0.9999 < r <= 100.0:
                        return r
                    break
                df = _dnpv(r)
                if df == 0.0 or not (-1e300 < df < 1e300):
                    break
                step = f / df
                r_next = r - step
                if r_next <= -0.9999:
                    r_next = (r - 0.9999) / 2.0
                elif r_next > 100.0:
                    r_next = (r + 100.0) / 2.0
                if abs(r_next - r) < 1e-11 and abs(_npv(r_next)) <= tol * 100:
                    return r_next
                r = r_next
            except (OverflowError, ZeroDivisionError):
                break

    # 2. Fallback: bracketed bisection on grid (guaranteed convergence for any sign change)
    vals: list[tuple[float, float]] = []
    for g in _BRACKET_GRID:
        try:
            vals.append((g, _npv(g)))
        except (OverflowError, ZeroDivisionError):
            continue

    for (lo, flo), (hi, fhi) in zip(vals, vals[1:], strict=False):
        if abs(flo) <= tol:
            return lo
        if flo * fhi > 0:
            continue
        a, b, fa = lo, hi, flo
        for _ in range(100):
            mid = (a + b) / 2.0
            fmid = _npv(mid)
            if abs(fmid) <= tol or (b - a) < 1e-11:
                return mid
            if fa * fmid <= 0:
                b = mid
            else:
                a, fa = mid, fmid
        return (a + b) / 2.0

    return None


@dataclass(slots=True)
class IrrVsFifoRow:
    scope: str  # "security" | "account" | "portfolio"
    account_id: str
    account_alias: str
    security_key: str
    security_name: str
    first_date: date | None
    last_date: date | None
    holding_days: int
    total_invested_eur: Decimal
    realized_proceeds_eur: Decimal
    dividends_eur: Decimal
    taxes_paid_eur: Decimal
    current_value_eur: Decimal
    fifo_realized_gain_eur: Decimal
    fifo_open_cost_eur: Decimal
    fifo_unrealized_gain_eur: Decimal
    total_return_eur: Decimal  # realized + unrealized + dividends (pre-tax)
    simple_return_pct: Decimal | None
    xirr_pre_tax_pct: Decimal | None
    xirr_post_tax_pct: Decimal | None
    twr_cumulative_pct: Decimal | None = None
    twr_annualized_pct: Decimal | None = None
    partial_history: bool = False
    has_live_price: bool = True
    note: str = ""
    account_ids: tuple[str, ...] = ()


@dataclass(slots=True)
class IrrVsFifoReport:
    as_of_date: date
    portfolio: IrrVsFifoRow | None = None
    by_account: list[IrrVsFifoRow] = field(default_factory=list)
    by_security: list[IrrVsFifoRow] = field(default_factory=list)


def _pct2(rate: float | None) -> Decimal | None:
    if rate is None:
        return None
    return _r2(Decimal(str(rate * 100.0)))


@dataclass(slots=True)
class _SecuritySeries:
    """Split-adjusted quantity & EUR price timeline for one (account, security)."""

    price_points: list[tuple[date, float]] = field(default_factory=list)
    qty_deltas: dict[date, float] = field(default_factory=dict)
    ext_flows: dict[date, float] = field(default_factory=dict)
    dividends: dict[date, float] = field(default_factory=dict)

    def price_on(self, target: date) -> float | None:
        """Log-linear interpolation across observed split-adjusted trade & live EUR prices."""
        if not self.price_points:
            return None
        dates = [p[0] for p in self.price_points]
        idx = bisect_right(dates, target)
        if idx == 0:
            return self.price_points[0][1]
        if idx >= len(self.price_points):
            return self.price_points[-1][1]
        d0, p0 = self.price_points[idx - 1]
        d1, p1 = self.price_points[idx]
        if d0 == target:
            return p0
        if d1 == d0:
            return p1
        frac = (target - d0).days / (d1 - d0).days
        if p0 > 0.0 and p1 > 0.0:
            return math.exp(math.log(p0) + frac * (math.log(p1) - math.log(p0)))
        return p0 + frac * (p1 - p0)


def _build_security_series(
    entries: list[LedgerEntry],
    *,
    dividends_by_day: dict[date, float],
    terminal_date: date,
    terminal_qty: float,
    terminal_value_eur: float,
    include_transfers: bool = False,
) -> _SecuritySeries:
    """Build a split-adjusted share & EUR price timeline for exact sub-period TWR."""
    n = len(entries)
    future_mult = [1.0] * n
    cum = 1.0
    for i in range(n - 1, -1, -1):
        e = entries[i]
        if e.kind == "split":
            if e.unit_price_native is not None and e.unit_price_native > 0:
                cum *= float(e.unit_price_native)
            else:
                prev_qty = float(e.running_qty - e.quantity)
                new_qty = float(e.running_qty)
                if prev_qty > 1e-9 and new_qty > 1e-9:
                    cum *= new_qty / prev_qty
            future_mult[i] = 1.0
        else:
            future_mult[i] = cum

    series = _SecuritySeries(dividends=dict(dividends_by_day))
    raw_prices: dict[date, list[float]] = {}

    for i, e in enumerate(entries):
        if e.kind == "split":
            continue
        mult = future_mult[i]
        adj_qty = float(e.quantity) * mult
        if e.kind == "acquire" and e.cost_basis_eur is not None and e.cost_basis_eur > 0:
            cost = float(e.cost_basis_eur)
            series.qty_deltas[e.trade_date] = series.qty_deltas.get(e.trade_date, 0.0) + adj_qty
            series.ext_flows[e.trade_date] = series.ext_flows.get(e.trade_date, 0.0) + cost
            if adj_qty > 1e-9:
                raw_prices.setdefault(e.trade_date, []).append(cost / adj_qty)
        elif e.kind == "sell":
            net_proc = float((e.gross_eur or Decimal("0")) - (e.fees_eur or Decimal("0")))
            series.qty_deltas[e.trade_date] = series.qty_deltas.get(e.trade_date, 0.0) - adj_qty
            series.ext_flows[e.trade_date] = series.ext_flows.get(e.trade_date, 0.0) - net_proc
            if adj_qty > 1e-9 and net_proc > 0.0:
                raw_prices.setdefault(e.trade_date, []).append(net_proc / adj_qty)
        elif include_transfers and e.kind == "transfer_in" and e.cost_basis_eur:
            cost = float(e.cost_basis_eur)
            series.qty_deltas[e.trade_date] = series.qty_deltas.get(e.trade_date, 0.0) + adj_qty
            series.ext_flows[e.trade_date] = series.ext_flows.get(e.trade_date, 0.0) + cost
            if adj_qty > 1e-9 and cost > 0.0:
                raw_prices.setdefault(e.trade_date, []).append(cost / adj_qty)
        elif include_transfers and e.kind == "transfer_out" and e.cost_basis_eur:
            cost = float(e.cost_basis_eur)
            series.qty_deltas[e.trade_date] = series.qty_deltas.get(e.trade_date, 0.0) - adj_qty
            series.ext_flows[e.trade_date] = series.ext_flows.get(e.trade_date, 0.0) - cost
            if adj_qty > 1e-9 and cost > 0.0:
                raw_prices.setdefault(e.trade_date, []).append(cost / adj_qty)

    if terminal_qty > 1e-9 and terminal_value_eur > 0.0:
        raw_prices.setdefault(terminal_date, []).append(terminal_value_eur / terminal_qty)

    series.price_points = sorted((d, sum(ps) / len(ps)) for d, ps in raw_prices.items() if ps)
    return series


def compute_twr(
    series_list: list[_SecuritySeries],
    *,
    as_of_date: date,
) -> tuple[float | None, float | None]:
    """Compute True Time-Weighted Return (cumulative, annualized ACT/365) over holdings."""
    event_dates: set[date] = set()
    for s in series_list:
        event_dates.update(s.qty_deltas.keys())
        event_dates.update(s.dividends.keys())
    if not event_dates:
        return None, None
    sorted_dates = sorted(event_dates)
    if as_of_date > sorted_dates[-1]:
        sorted_dates.append(as_of_date)

    held: list[float] = [0.0] * len(series_list)
    prev_val_after = 0.0
    growth = 1.0
    active_days = 0
    prev_date: date | None = None
    had_return_period = False

    for d in sorted_dates:
        val_before = 0.0
        divs_today = 0.0
        for idx, s in enumerate(series_list):
            if held[idx] > 1e-9:
                px = s.price_on(d)
                if px is not None:
                    val_before += held[idx] * px
            divs_today += s.dividends.get(d, 0.0)

        if prev_date is not None and prev_val_after > 1e-6:
            sub_return = (val_before + divs_today) / prev_val_after
            if sub_return > 0.0:
                growth *= sub_return
                active_days += (d - prev_date).days
                had_return_period = True

        for idx, s in enumerate(series_list):
            if d in s.qty_deltas:
                held[idx] = max(0.0, held[idx] + s.qty_deltas[d])

        val_after = 0.0
        for idx, s in enumerate(series_list):
            if held[idx] > 1e-9:
                px = s.price_on(d)
                if px is not None:
                    val_after += held[idx] * px

        prev_val_after = val_after
        prev_date = d

    if not had_return_period or growth <= 0.0:
        return None, None

    cum_twr = growth - 1.0
    if active_days < _MIN_ANNUALIZE_DAYS:
        return cum_twr, None
    ann_twr = (growth ** (365.0 / active_days)) - 1.0
    if active_days < _MIN_TWR_SHORT_GUARD_DAYS and abs(ann_twr) > _MAX_SHORT_TWR_ANN_RATE:
        return cum_twr, None
    return cum_twr, ann_twr


def _build_row(
    *,
    scope: str,
    account_id: str,
    account_alias: str,
    security_key: str,
    security_name: str,
    as_of_date: date,
    pre_tax_cfs: list[tuple[date, Decimal]],
    post_tax_cfs: list[tuple[date, Decimal]],
    total_invested_eur: Decimal,
    realized_proceeds_eur: Decimal,
    dividends_eur: Decimal,
    taxes_paid_eur: Decimal,
    current_value_eur: Decimal,
    fifo_realized_gain_eur: Decimal,
    fifo_open_cost_eur: Decimal,
    partial_history: bool,
    has_live_price: bool,
    twr_series: list[_SecuritySeries],
    account_ids: tuple[str, ...] = (),
    extra_notes: list[str] | None = None,
) -> IrrVsFifoRow:
    dates = [d for d, amt in pre_tax_cfs if amt != 0]
    first_d = min(dates) if dates else None
    last_d = max(dates) if dates else None
    holding_days = (last_d - first_d).days if (first_d and last_d) else 0

    fifo_unrealized = (current_value_eur - fifo_open_cost_eur) if has_live_price else Decimal("0")
    total_ret = fifo_realized_gain_eur + fifo_unrealized + dividends_eur
    simple_pct = (
        _r2((total_ret / total_invested_eur) * Decimal("100")) if total_invested_eur > 0 else None
    )

    xirr_pre = compute_xirr(pre_tax_cfs)
    xirr_post = compute_xirr(post_tax_cfs)
    twr_cum, twr_ann = compute_twr(twr_series, as_of_date=as_of_date)

    notes: list[str] = list(extra_notes or ())
    if partial_history:
        notes.append("partial history (pre-history lots missing)")
    if not has_live_price and fifo_open_cost_eur > 0:
        notes.append("open position valued at cost basis")
    if first_d and last_d and holding_days < _MIN_ANNUALIZE_DAYS:
        notes.append("< 30d holding (not annualized)")
    elif twr_cum is not None and twr_ann is None and holding_days < _MIN_TWR_SHORT_GUARD_DAYS:
        notes.append("< 90d holding (cumulative TWR only)")

    return IrrVsFifoRow(
        scope=scope,
        account_id=account_id,
        account_alias=account_alias,
        security_key=security_key,
        security_name=security_name,
        first_date=first_d,
        last_date=last_d,
        holding_days=holding_days,
        total_invested_eur=_r2(total_invested_eur),
        realized_proceeds_eur=_r2(realized_proceeds_eur),
        dividends_eur=_r2(dividends_eur),
        taxes_paid_eur=_r2(taxes_paid_eur),
        current_value_eur=_r2(current_value_eur),
        fifo_realized_gain_eur=_r2(fifo_realized_gain_eur),
        fifo_open_cost_eur=_r2(fifo_open_cost_eur),
        fifo_unrealized_gain_eur=_r2(fifo_unrealized),
        total_return_eur=_r2(total_ret),
        simple_return_pct=simple_pct,
        xirr_pre_tax_pct=_pct2(xirr_pre),
        xirr_post_tax_pct=_pct2(xirr_post),
        twr_cumulative_pct=_pct2(twr_cum),
        twr_annualized_pct=_pct2(twr_ann),
        partial_history=partial_history,
        has_live_price=has_live_price,
        note="; ".join(notes),
        account_ids=account_ids or ((account_id,) if account_id else ()),
    )


def compute_irr_vs_fifo(
    report: FifoLedgerReport,
    *,
    fx_lookup: FxLookup,
    as_of_date: date | None = None,
) -> IrrVsFifoReport:
    """Compute XIRR (pre-tax & post-tax) vs. German FIFO gains per security, account & portfolio."""
    val_date = as_of_date or date.today()

    # Track per-(account_id, security_key) accumulators
    @dataclass
    class _Acc:
        account_id: str
        account_alias: str
        security_key: str
        security_name: str
        pre_cfs: list[tuple[date, Decimal]] = field(default_factory=list)
        post_cfs: list[tuple[date, Decimal]] = field(default_factory=list)
        invested: Decimal = Decimal("0")
        proceeds: Decimal = Decimal("0")
        dividends: Decimal = Decimal("0")
        taxes: Decimal = Decimal("0")
        current_val: Decimal = Decimal("0")
        fifo_realized: Decimal = Decimal("0")
        fifo_open_cost: Decimal = Decimal("0")
        open_qty: Decimal = Decimal("0")
        partial_history: bool = False
        has_live_price: bool = True
        ledger_entries: list[LedgerEntry] = field(default_factory=list)
        dividends_by_day: dict[date, float] = field(default_factory=dict)
        name_candidates: list[str] = field(default_factory=list)
        twr_series: _SecuritySeries | None = None
        # Account-scoped transfer adjustments (used ONLY for per-account rows so sending/receiving
        # depots don't show bogus -99% / +593% XIRR; excluded from cross-depot security & portfolio)
        acct_transfer_cfs: list[tuple[date, Decimal]] = field(default_factory=list)
        acct_transfer_in_cost: Decimal = Decimal("0")
        has_depot_transfer: bool = False
        first_event_date: date | None = None

    buckets: dict[tuple[str, str], _Acc] = {}
    transferred_securities: set[str] = set()

    def _get(aid: str, alias: str, sec: str, name: str) -> _Acc:
        key = (aid, sec)
        if key not in buckets:
            buckets[key] = _Acc(aid, alias, sec, sec)
        if name:
            buckets[key].name_candidates.append(name)
        return buckets[key]

    # 1. Acquisitions, sales & Depotübertrag transfers from FIFO ledger
    for e in report.entries:
        acc = _get(e.account_id, e.account_alias, e.security_key, e.security_name)
        acc.ledger_entries.append(e)
        if acc.first_event_date is None or e.trade_date < acc.first_event_date:
            acc.first_event_date = e.trade_date
        if e.unmatched_qty > 0:
            acc.partial_history = True
        if e.kind == "acquire" and e.cost_basis_eur is not None and e.cost_basis_eur > 0:
            acc.invested += e.cost_basis_eur
            acc.pre_cfs.append((e.trade_date, -e.cost_basis_eur))
            acc.post_cfs.append((e.trade_date, -e.cost_basis_eur))
        elif e.kind == "sell":
            net_proc = (e.gross_eur or Decimal("0")) - (e.fees_eur or Decimal("0"))
            if net_proc > 0:
                acc.proceeds += net_proc
                acc.pre_cfs.append((e.trade_date, net_proc))
                acc.post_cfs.append((e.trade_date, net_proc))
            if e.gain_loss_eur is not None:
                acc.fifo_realized += e.gain_loss_eur
        elif e.kind == "exercise_and_sell":
            cost = e.cost_basis_eur or Decimal("0")
            net_proc = (e.gross_eur or Decimal("0")) - (e.fees_eur or Decimal("0"))
            if cost > 0:
                acc.invested += cost
                acc.pre_cfs.append((e.trade_date, -cost))
                acc.post_cfs.append((e.trade_date, -cost))
            if net_proc > 0:
                acc.proceeds += net_proc
                acc.pre_cfs.append((e.trade_date, net_proc))
                acc.post_cfs.append((e.trade_date, net_proc))
            if e.gain_loss_eur is not None:
                acc.fifo_realized += e.gain_loss_eur
        elif e.kind == "transfer_out" and e.cost_basis_eur is not None and e.cost_basis_eur > 0:
            acc.has_depot_transfer = True
            transferred_securities.add(e.security_key)
            acc.acct_transfer_cfs.append((e.trade_date, e.cost_basis_eur))
        elif e.kind == "transfer_in" and e.cost_basis_eur is not None and e.cost_basis_eur > 0:
            acc.has_depot_transfer = True
            transferred_securities.add(e.security_key)
            acc.acct_transfer_cfs.append((e.trade_date, -e.cost_basis_eur))
            acc.acct_transfer_in_cost += e.cost_basis_eur

    # 2. Dividends, distributions, interest, and taxes (normalize legacy Clearstream DZ ISINs)
    for inc in report.income_entries:
        raw_sec = inc.security_key
        if not raw_sec or raw_sec == "CASH":
            continue
        sec_key = canonical_security_key(raw_sec)
        acc = _get(inc.account_id, inc.account_alias, sec_key, inc.security_name)
        if inc.gross_eur != 0:
            acc.dividends += inc.gross_eur
            acc.dividends_by_day[inc.trade_date] = acc.dividends_by_day.get(
                inc.trade_date, 0.0
            ) + float(inc.gross_eur)
            acc.pre_cfs.append((inc.trade_date, inc.gross_eur))
            acc.post_cfs.append((inc.trade_date, inc.gross_eur))
        tax_out = (inc.foreign_wht_eur or Decimal("0")) + (inc.german_tax_eur or Decimal("0"))
        if tax_out != 0:
            acc.taxes += tax_out
            acc.post_cfs.append((inc.trade_date, -tax_out))

    # 3. Current open positions (live market value in EUR via Bundesbank FX)
    for pos in report.open_positions:
        acc = _get(pos.account_id, pos.account_alias, pos.security_key, pos.security_name)
        acc.fifo_open_cost += pos.cost_basis_eur
        acc.open_qty += pos.open_qty
        if pos.reconciled is False:
            acc.partial_history = True
        if pos.open_qty <= 0 and (pos.broker_qty is None or pos.broker_qty <= 0):
            continue
        if pos.broker_market_value is not None and pos.broker_market_value > 0:
            if pos.currency == "EUR":
                mv_eur = pos.broker_market_value
            else:
                rate, _ = fx_lookup(pos.currency, val_date)
                mv_eur = pos.broker_market_value / rate
            # If FIFO is missing pre-history shares (broker_qty > open_qty), scale mv to open lots
            if (
                pos.reconciled is False
                and pos.broker_qty is not None
                and pos.broker_qty > 0
                and pos.open_qty > 0
                and pos.open_qty < pos.broker_qty
            ):
                mv_eur = mv_eur * (pos.open_qty / pos.broker_qty)
            acc.current_val += mv_eur
            acc.pre_cfs.append((val_date, mv_eur))
            acc.post_cfs.append((val_date, mv_eur))
        elif pos.cost_basis_eur > 0:
            acc.has_live_price = False
            acc.current_val += pos.cost_basis_eur
            acc.pre_cfs.append((val_date, pos.cost_basis_eur))
            acc.post_cfs.append((val_date, pos.cost_basis_eur))

    # 4. Build per-security rows:
    #    - Securities that stayed in one account -> per-(account, security) row
    #    - Securities that moved via Depotübertrag -> unified cross-depot lifetime row
    #      so true acquisition-to-sale/today XIRR & TWR are preserved without transfer distortion
    sec_rows: list[IrrVsFifoRow] = []
    acct_aggs: dict[str, list[_Acc]] = {}
    portfolio_pre_cfs: list[tuple[date, Decimal]] = []
    portfolio_post_cfs: list[tuple[date, Decimal]] = []
    portfolio_twr_series: list[_SecuritySeries] = []
    portfolio_items: list[_Acc] = []

    transferred_groups: dict[str, list[_Acc]] = {}
    standalone_accs: list[_Acc] = []

    for acc in sorted(buckets.values(), key=lambda a: (a.account_alias, a.security_key)):
        if (
            acc.invested == 0
            and acc.current_val == 0
            and acc.proceeds == 0
            and not acc.has_depot_transfer
        ):
            continue
        acc.security_name = pick_best_security_name(acc.security_key, acc.name_candidates)
        # Account-level TWR series includes internal Depotübertrag lot arrivals/departures
        acc.twr_series = _build_security_series(
            acc.ledger_entries,
            dividends_by_day=acc.dividends_by_day,
            terminal_date=val_date,
            terminal_qty=float(acc.open_qty),
            terminal_value_eur=float(acc.current_val),
            include_transfers=acc.has_depot_transfer,
        )
        acct_aggs.setdefault(acc.account_id, []).append(acc)
        portfolio_items.append(acc)

        if acc.security_key in transferred_securities:
            transferred_groups.setdefault(acc.security_key, []).append(acc)
        else:
            standalone_accs.append(acc)

    for acc in standalone_accs:
        assert acc.twr_series is not None
        portfolio_pre_cfs.extend(acc.pre_cfs)
        portfolio_post_cfs.extend(acc.post_cfs)
        portfolio_twr_series.append(acc.twr_series)
        sec_rows.append(
            _build_row(
                scope="security",
                account_id=acc.account_id,
                account_alias=acc.account_alias,
                security_key=acc.security_key,
                security_name=acc.security_name,
                as_of_date=val_date,
                pre_tax_cfs=acc.pre_cfs,
                post_tax_cfs=acc.post_cfs,
                total_invested_eur=acc.invested,
                realized_proceeds_eur=acc.proceeds,
                dividends_eur=acc.dividends,
                taxes_paid_eur=acc.taxes,
                current_value_eur=acc.current_val,
                fifo_realized_gain_eur=acc.fifo_realized,
                fifo_open_cost_eur=acc.fifo_open_cost,
                partial_history=acc.partial_history,
                has_live_price=acc.has_live_price,
                twr_series=[acc.twr_series],
                account_ids=(acc.account_id,),
            )
        )

    for sec_key, grp in sorted(transferred_groups.items()):
        grp.sort(key=lambda a: (a.first_event_date or date.max, a.account_alias))
        all_names = [n for a in grp for n in a.name_candidates]
        sec_name = pick_best_security_name(sec_key, all_names)
        chain_aliases: list[str] = []
        chain_ids: list[str] = []
        for a in grp:
            if a.account_alias not in chain_aliases:
                chain_aliases.append(a.account_alias)
            if a.account_id not in chain_ids:
                chain_ids.append(a.account_id)
        combined_entries = sorted(
            [e for a in grp for e in a.ledger_entries],
            key=lambda e: (e.trade_date, e.event_id),
        )
        combined_divs: dict[date, float] = {}
        for a in grp:
            for d, v in a.dividends_by_day.items():
                combined_divs[d] = combined_divs.get(d, 0.0) + v
        total_open_qty = sum((a.open_qty for a in grp), Decimal("0"))
        total_cur_val = sum((a.current_val for a in grp), Decimal("0"))
        unified_series = _build_security_series(
            combined_entries,
            dividends_by_day=combined_divs,
            terminal_date=val_date,
            terminal_qty=float(total_open_qty),
            terminal_value_eur=float(total_cur_val),
            include_transfers=False,
        )
        u_pre_cfs = [cf for a in grp for cf in a.pre_cfs]
        u_post_cfs = [cf for a in grp for cf in a.post_cfs]
        portfolio_pre_cfs.extend(u_pre_cfs)
        portfolio_post_cfs.extend(u_post_cfs)
        portfolio_twr_series.append(unified_series)

        # Primary account_id = currently holding depot (or last depot in transfer chain)
        primary_acct = next((a for a in reversed(grp) if a.open_qty > 0), grp[-1])
        sec_rows.append(
            _build_row(
                scope="security",
                account_id=primary_acct.account_id,
                account_alias=" → ".join(chain_aliases),
                security_key=sec_key,
                security_name=sec_name,
                as_of_date=val_date,
                pre_tax_cfs=u_pre_cfs,
                post_tax_cfs=u_post_cfs,
                total_invested_eur=sum((a.invested for a in grp), Decimal("0")),
                realized_proceeds_eur=sum((a.proceeds for a in grp), Decimal("0")),
                dividends_eur=sum((a.dividends for a in grp), Decimal("0")),
                taxes_paid_eur=sum((a.taxes for a in grp), Decimal("0")),
                current_value_eur=total_cur_val,
                fifo_realized_gain_eur=sum((a.fifo_realized for a in grp), Decimal("0")),
                fifo_open_cost_eur=sum((a.fifo_open_cost for a in grp), Decimal("0")),
                partial_history=any(a.partial_history for a in grp),
                has_live_price=all(a.has_live_price for a in grp),
                twr_series=[unified_series],
                account_ids=tuple(chain_ids),
                extra_notes=(["combined across Depotübertrag"] if len(chain_aliases) > 1 else []),
            )
        )

    sec_rows.sort(key=lambda r: (r.account_alias, r.security_key))

    # 5. Per-account rows (include internal Depotübertrag at carried cost basis)
    acct_rows: list[IrrVsFifoRow] = []
    for aid, items in sorted(acct_aggs.items(), key=lambda kv: kv[1][0].account_alias):
        pre_cfs: list[tuple[date, Decimal]] = []
        post_cfs: list[tuple[date, Decimal]] = []
        agg_series: list[_SecuritySeries] = []
        has_xfer = False
        for it in items:
            pre_cfs.extend(it.pre_cfs)
            post_cfs.extend(it.post_cfs)
            if it.acct_transfer_cfs:
                has_xfer = True
                pre_cfs.extend(it.acct_transfer_cfs)
                post_cfs.extend(it.acct_transfer_cfs)
            if it.twr_series is not None:
                agg_series.append(it.twr_series)
        acct_invested = sum((it.invested + it.acct_transfer_in_cost for it in items), Decimal("0"))
        acct_rows.append(
            _build_row(
                scope="account",
                account_id=aid,
                account_alias=items[0].account_alias,
                security_key="All Securities",
                security_name="All Securities",
                as_of_date=val_date,
                pre_tax_cfs=pre_cfs,
                post_tax_cfs=post_cfs,
                total_invested_eur=acct_invested,
                realized_proceeds_eur=sum((it.proceeds for it in items), Decimal("0")),
                dividends_eur=sum((it.dividends for it in items), Decimal("0")),
                taxes_paid_eur=sum((it.taxes for it in items), Decimal("0")),
                current_value_eur=sum((it.current_val for it in items), Decimal("0")),
                fifo_realized_gain_eur=sum((it.fifo_realized for it in items), Decimal("0")),
                fifo_open_cost_eur=sum((it.fifo_open_cost for it in items), Decimal("0")),
                partial_history=any(it.partial_history for it in items),
                has_live_price=all(it.has_live_price for it in items),
                twr_series=agg_series,
                account_ids=(aid,),
                extra_notes=(["Depotübertrag valued at cost basis"] if has_xfer else []),
            )
        )

    portfolio_row = (
        _build_row(
            scope="portfolio",
            account_id="",
            account_alias="All Brokerage Accounts",
            security_key="Total Portfolio",
            security_name="Total Portfolio",
            as_of_date=val_date,
            pre_tax_cfs=portfolio_pre_cfs,
            post_tax_cfs=portfolio_post_cfs,
            total_invested_eur=sum((it.invested for it in portfolio_items), Decimal("0")),
            realized_proceeds_eur=sum((it.proceeds for it in portfolio_items), Decimal("0")),
            dividends_eur=sum((it.dividends for it in portfolio_items), Decimal("0")),
            taxes_paid_eur=sum((it.taxes for it in portfolio_items), Decimal("0")),
            current_value_eur=sum((it.current_val for it in portfolio_items), Decimal("0")),
            fifo_realized_gain_eur=sum((it.fifo_realized for it in portfolio_items), Decimal("0")),
            fifo_open_cost_eur=sum((it.fifo_open_cost for it in portfolio_items), Decimal("0")),
            partial_history=any(it.partial_history for it in portfolio_items),
            has_live_price=all(it.has_live_price for it in portfolio_items),
            twr_series=portfolio_twr_series,
        )
        if portfolio_items
        else None
    )

    return IrrVsFifoReport(
        as_of_date=val_date,
        portfolio=portfolio_row,
        by_account=acct_rows,
        by_security=sec_rows,
    )
