"""Pure EUR-converted Spending & Cashflow analytics + Unclassified-by-Year ranking."""

from __future__ import annotations

import calendar
import contextlib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal
from typing import Any

FxLookup = Callable[[str, date], tuple[Decimal, date]]


@dataclass
class SpendingAnalytics:
    selected_year: int | None
    available_years: list[int] = field(default_factory=list)
    total_income_eur: Decimal = Decimal("0.00")
    total_net_spending_eur: Decimal = Decimal("0.00")
    total_gross_expense_eur: Decimal = Decimal("0.00")
    total_refunds_eur: Decimal = Decimal("0.00")
    total_fees_taxes_eur: Decimal = Decimal("0.00")
    total_savings_eur: Decimal = Decimal("0.00")
    savings_rate_pct: float | None = None
    total_investments_net_eur: Decimal = Decimal("0.00")
    unclassified_count: int = 0
    unclassified_out_count: int = 0
    unclassified_in_count: int = 0
    unclassified_out_eur: Decimal = Decimal("0.00")
    unclassified_in_eur: Decimal = Decimal("0.00")
    unclassified_abs_eur: Decimal = Decimal("0.00")
    by_year: list[dict[str, Any]] = field(default_factory=list)
    by_month: list[dict[str, Any]] = field(default_factory=list)
    categories: list[dict[str, Any]] = field(default_factory=list)
    unclassified_by_year: list[dict[str, Any]] = field(default_factory=list)
    top_unclassified: list[dict[str, Any]] = field(default_factory=list)
    top_unclassified_outflows: list[dict[str, Any]] = field(default_factory=list)
    top_unclassified_inflows: list[dict[str, Any]] = field(default_factory=list)


def _to_date(val: Any) -> date:
    if isinstance(val, datetime):
        return val.date()
    if isinstance(val, date):
        return val
    return date.fromisoformat(str(val)[:10])


def _to_eur(amount: Decimal, currency: str, tx_date: date, fx_lookup: FxLookup | None) -> Decimal:
    ccy = (currency or "EUR").strip().upper()
    if ccy == "EUR" or fx_lookup is None:
        return amount
    with contextlib.suppress(Exception):
        rate, _ = fx_lookup(ccy, tx_date)
        if rate > 0:
            return amount / rate
    return amount


def compute_spending_analytics(
    *,
    categories: list[dict[str, Any]],
    allocations: list[dict[str, Any]],
    unclassified: list[dict[str, Any]],
    fx_lookup: FxLookup | None = None,
    filter_year: int | None = None,
    top_unclassified_limit: int = 100,
) -> SpendingAnalytics:
    """Compute annual/monthly Income vs Spending, category rollups, and largest unclassified rows.

    Accounting rules:
    - Transfers (`transfer_internal`, `transfer_own_untracked`) are NEVER included in income/spend.
    - Brokerage trades (`investment_flow`) are tracked separately, never counted as expenses.
    - Refunds & PKV reimbursements (`refund_offset`) net cleanly against spending in their category.
    """
    cat_by_id = {str(c["id"]): c for c in categories}

    # Annual accumulators across ALL years
    year_stats: dict[int, dict[str, Any]] = {}
    all_years: set[int] = set()

    def _yr_bucket(yr: int) -> dict[str, Any]:
        all_years.add(yr)
        b = year_stats.get(yr)
        if b is None:
            b = {
                "year": yr,
                "income": Decimal("0"),
                "gross_expense": Decimal("0"),
                "fees_taxes": Decimal("0"),
                "refunds": Decimal("0"),
                "investments_net": Decimal("0"),
                "unclassified_count": 0,
                "unclassified_out_count": 0,
                "unclassified_in_count": 0,
                "unclassified_out_eur": Decimal("0"),
                "unclassified_in_eur": Decimal("0"),
                "unclassified_abs_eur": Decimal("0"),
            }
            year_stats[yr] = b
        return b

    # Filtered accumulators (either selected year or all years)
    month_stats: dict[str, dict[str, Any]] = {}
    cat_roots: dict[str, dict[str, Any]] = {}

    for al in allocations:
        ft = str(al.get("flow_type") or "")
        if ft in {"transfer_internal", "transfer_own_untracked", "adjustment"}:
            continue
        dt = _to_date(al.get("value_date") or al["booked_at"])
        yr = dt.year
        amt_eur = _to_eur(
            Decimal(str(al["amount"])), str(al.get("currency") or "EUR"), dt, fx_lookup
        )

        yb = _yr_bucket(yr)
        if ft == "income":
            yb["income"] += amt_eur
        elif ft == "expense":
            yb["gross_expense"] += -amt_eur  # positive spend magnitude
        elif ft == "fee_tax":
            yb["fees_taxes"] += -amt_eur
        elif ft == "refund_offset":
            yb["refunds"] += amt_eur  # positive reduces spending; negative refund pair nets to 0
        elif ft == "investment_flow":
            yb["investments_net"] += amt_eur

        if filter_year is not None and yr != filter_year:
            continue

        # Monthly rollup
        ym = f"{dt.year}-{dt.month:02d}"
        mb = month_stats.setdefault(
            ym,
            {
                "month": ym,
                "income": Decimal("0"),
                "net_spending": Decimal("0"),
                "investments_net": Decimal("0"),
            },
        )
        if ft == "income":
            mb["income"] += amt_eur
        elif ft in {"expense", "fee_tax", "refund_offset"}:
            mb["net_spending"] += -amt_eur
        elif ft == "investment_flow":
            mb["investments_net"] += amt_eur

        # Category rollup (spending side: expense, fee_tax, refund_offset)
        if ft in {"expense", "fee_tax", "refund_offset"}:
            cid = str(al["category_id"]) if al.get("category_id") else None
            cinfo = cat_by_id.get(cid) if cid else None
            if cinfo is not None:
                root_id = str(cinfo["root_id"])
                root_name = str(cinfo["root_name"])
                root_slug = str(cinfo["root_slug"])
                sub_id = str(cinfo["id"])
                sub_name = str(cinfo["name"])
            else:
                root_id = "uncategorized"
                root_name = "Uncategorized Spend"
                root_slug = "uncategorized"
                sub_id = "uncategorized"
                sub_name = "Uncategorized Spend"

            spend_delta = -amt_eur  # positive = net outflow
            rb = cat_roots.setdefault(
                root_id,
                {
                    "id": root_id,
                    "name": root_name,
                    "slug": root_slug,
                    "net_spending": Decimal("0"),
                    "tx_ids": set(),
                    "direct_net_spending": Decimal("0"),
                    "direct_tx_ids": set(),
                    "children": {},
                },
            )
            rb["net_spending"] += spend_delta
            rb["tx_ids"].add(str(al["transaction_id"]))
            if sub_id == root_id:
                rb["direct_net_spending"] += spend_delta
                rb["direct_tx_ids"].add(str(al["transaction_id"]))
            else:
                cb = rb["children"].setdefault(
                    sub_id,
                    {
                        "id": sub_id,
                        "name": sub_name,
                        "net_spending": Decimal("0"),
                        "tx_ids": set(),
                    },
                )
                cb["net_spending"] += spend_delta
                cb["tx_ids"].add(str(al["transaction_id"]))

    # Unclassified transactions (annual summary + ranked biggest-first list!)
    filtered_unclassified: list[dict[str, Any]] = []
    for tx in unclassified:
        dt = _to_date(tx.get("value_date") or tx["booked_at"])
        yr = dt.year
        raw_amt = Decimal(str(tx["amount"]))
        ccy = str(tx.get("currency") or "EUR").strip().upper()
        amt_eur = _to_eur(raw_amt, ccy, dt, fx_lookup)

        yb = _yr_bucket(yr)
        yb["unclassified_count"] += 1
        yb["unclassified_abs_eur"] += abs(amt_eur)
        if amt_eur < 0:
            yb["unclassified_out_count"] += 1
            yb["unclassified_out_eur"] += amt_eur
        else:
            yb["unclassified_in_count"] += 1
            yb["unclassified_in_eur"] += amt_eur

        if filter_year is not None and yr != filter_year:
            continue
        filtered_unclassified.append(
            {
                "id": str(tx["id"]),
                "date": dt.isoformat(),
                "year": yr,
                "account_alias": str(tx.get("account_alias") or ""),
                "counterparty": str(tx.get("counterparty_name") or tx.get("merchant_raw") or "—")[
                    :65
                ],
                "description": str(tx.get("description") or "")[:110],
                "amount": raw_amt.quantize(Decimal("0.01")),
                "currency": ccy,
                "amount_eur": amt_eur.quantize(Decimal("0.01")),
                "abs_eur": abs(amt_eur).quantize(Decimal("0.01")),
                "evidence_count": int(tx.get("evidence_count") or 0),
            }
        )

    # Sort unclassified strictly by largest EUR magnitude on top!
    filtered_unclassified.sort(key=lambda r: (-r["abs_eur"], r["date"], r["id"]))

    # Build annual table (newest year first)
    by_year_out: list[dict[str, Any]] = []
    unclassified_by_year_out: list[dict[str, Any]] = []
    for yr in sorted(all_years, reverse=True):
        b = year_stats[yr]
        net_spend = (b["gross_expense"] + b["fees_taxes"] - b["refunds"]).quantize(Decimal("0.01"))
        inc = b["income"].quantize(Decimal("0.01"))
        sav = (inc - net_spend).quantize(Decimal("0.01"))
        rate_pct = round(float((sav / inc) * Decimal("100")), 1) if inc > 0 else None
        by_year_out.append(
            {
                "year": yr,
                "income_eur": inc,
                "gross_expense_eur": b["gross_expense"].quantize(Decimal("0.01")),
                "fees_taxes_eur": b["fees_taxes"].quantize(Decimal("0.01")),
                "refunds_eur": b["refunds"].quantize(Decimal("0.01")),
                "net_spending_eur": net_spend,
                "net_savings_eur": sav,
                "savings_rate_pct": rate_pct,
                "investments_net_eur": b["investments_net"].quantize(Decimal("0.01")),
                "unclassified_count": b["unclassified_count"],
                "unclassified_out_count": b["unclassified_out_count"],
                "unclassified_in_count": b["unclassified_in_count"],
                "unclassified_out_eur": b["unclassified_out_eur"].quantize(Decimal("0.01")),
                "unclassified_in_eur": b["unclassified_in_eur"].quantize(Decimal("0.01")),
                "unclassified_abs_eur": b["unclassified_abs_eur"].quantize(Decimal("0.01")),
            }
        )
        if b["unclassified_count"] > 0:
            unclassified_by_year_out.append(
                {
                    "year": yr,
                    "count": b["unclassified_count"],
                    "out_count": b["unclassified_out_count"],
                    "in_count": b["unclassified_in_count"],
                    "outflows_eur": b["unclassified_out_eur"].quantize(Decimal("0.01")),
                    "inflows_eur": b["unclassified_in_eur"].quantize(Decimal("0.01")),
                    "abs_volume_eur": b["unclassified_abs_eur"].quantize(Decimal("0.01")),
                }
            )

    # Selected KPIs
    sel_years = [y for y in by_year_out if filter_year is None or y["year"] == filter_year]
    tot_inc = sum((y["income_eur"] for y in sel_years), Decimal("0.00"))
    tot_gross = sum((y["gross_expense_eur"] for y in sel_years), Decimal("0.00"))
    tot_fees = sum((y["fees_taxes_eur"] for y in sel_years), Decimal("0.00"))
    tot_ref = sum((y["refunds_eur"] for y in sel_years), Decimal("0.00"))
    tot_spend = sum((y["net_spending_eur"] for y in sel_years), Decimal("0.00"))
    tot_sav = (tot_inc - tot_spend).quantize(Decimal("0.01"))
    tot_inv = sum((y["investments_net_eur"] for y in sel_years), Decimal("0.00"))
    tot_unc_cnt = sum((int(y["unclassified_count"]) for y in sel_years), 0)
    tot_unc_out_cnt = sum((int(y["unclassified_out_count"]) for y in sel_years), 0)
    tot_unc_in_cnt = sum((int(y["unclassified_in_count"]) for y in sel_years), 0)
    tot_unc_out = sum((y["unclassified_out_eur"] for y in sel_years), Decimal("0.00"))
    tot_unc_in = sum((y["unclassified_in_eur"] for y in sel_years), Decimal("0.00"))
    tot_unc_abs = sum((y["unclassified_abs_eur"] for y in sel_years), Decimal("0.00"))
    sav_rate = round(float((tot_sav / tot_inc) * Decimal("100")), 1) if tot_inc > 0 else None

    # Monthly trend (newest first, up to 24 months when 'All Years', all 12 when single year)
    month_keys = sorted(month_stats.keys(), reverse=True)
    if filter_year is None:
        month_keys = month_keys[:24]
    max_month_val = max(
        (
            max(abs(month_stats[m]["income"]), abs(month_stats[m]["net_spending"]))
            for m in month_keys
        ),
        default=Decimal("1"),
    )
    if max_month_val <= 0:
        max_month_val = Decimal("1")
    by_month_out: list[dict[str, Any]] = []
    for ym in month_keys:
        m = month_stats[ym]
        y_int, m_int = int(ym[:4]), int(ym[5:7])
        last_day = calendar.monthrange(y_int, m_int)[1]
        m_inc = m["income"].quantize(Decimal("0.01"))
        m_sp = m["net_spending"].quantize(Decimal("0.01"))
        m_sav = (m_inc - m_sp).quantize(Decimal("0.01"))
        m_rate = round(float((m_sav / m_inc) * Decimal("100")), 1) if m_inc > 0 else None
        by_month_out.append(
            {
                "month": ym,
                "month_start": f"{ym}-01",
                "month_end": f"{ym}-{last_day:02d}",
                "income_eur": m_inc,
                "net_spending_eur": m_sp,
                "net_savings_eur": m_sav,
                "savings_rate_pct": m_rate,
                "investments_net_eur": m["investments_net"].quantize(Decimal("0.01")),
                "income_bar_pct": round(float(max(Decimal("0"), m_inc) / max_month_val * 100), 1),
                "spend_bar_pct": round(float(max(Decimal("0"), m_sp) / max_month_val * 100), 1),
            }
        )

    # Category tree sorted by highest net spending EUR on top!
    total_pos_spend = sum(
        (r["net_spending"] for r in cat_roots.values() if r["net_spending"] > 0),
        Decimal("0"),
    )
    cats_out: list[dict[str, Any]] = []
    for r in sorted(cat_roots.values(), key=lambda x: (-x["net_spending"], x["name"])):
        net_val = r["net_spending"].quantize(Decimal("0.01"))
        if net_val == 0 and not r["children"]:
            continue
        share = (
            round(float((net_val / total_pos_spend) * Decimal("100")), 1)
            if total_pos_spend > 0 and net_val > 0
            else 0.0
        )
        kids: list[dict[str, Any]] = [
            {
                "id": ch["id"],
                "name": ch["name"],
                "net_spending_eur": ch["net_spending"].quantize(Decimal("0.01")),
                "tx_count": len(ch["tx_ids"]),
                "direct_only": False,
            }
            for ch in sorted(r["children"].values(), key=lambda x: (-x["net_spending"], x["name"]))
            if ch["net_spending"].quantize(Decimal("0.01")) != 0
        ]
        # When a parent category has both subcategories AND transactions assigned directly to the
        # parent itself, expose a "Direct / Other" child row so the listed subcategories always
        # sum up to 100% of the parent category total.
        direct_val = r["direct_net_spending"].quantize(Decimal("0.01"))
        if kids and (direct_val != 0 or r["direct_tx_ids"]):
            kids.append(
                {
                    "id": r["id"],
                    "name": f"Direct / Other ({r['name']})",
                    "net_spending_eur": direct_val,
                    "tx_count": len(r["direct_tx_ids"]),
                    "direct_only": True,
                }
            )
            kids.sort(key=lambda x: (-x["net_spending_eur"], x["name"]))
        cats_out.append(
            {
                "id": r["id"],
                "name": r["name"],
                "slug": r["slug"],
                "net_spending_eur": net_val,
                "tx_count": len(r["tx_ids"]),
                "share_pct": share,
                "children": kids,
            }
        )

    return SpendingAnalytics(
        selected_year=filter_year,
        available_years=sorted(all_years, reverse=True),
        total_income_eur=tot_inc,
        total_net_spending_eur=tot_spend,
        total_gross_expense_eur=tot_gross,
        total_refunds_eur=tot_ref,
        total_fees_taxes_eur=tot_fees,
        total_savings_eur=tot_sav,
        savings_rate_pct=sav_rate,
        total_investments_net_eur=tot_inv,
        unclassified_count=tot_unc_cnt,
        unclassified_out_count=tot_unc_out_cnt,
        unclassified_in_count=tot_unc_in_cnt,
        unclassified_out_eur=tot_unc_out,
        unclassified_in_eur=tot_unc_in,
        unclassified_abs_eur=tot_unc_abs,
        by_year=by_year_out,
        by_month=by_month_out,
        categories=cats_out,
        unclassified_by_year=unclassified_by_year_out,
        top_unclassified=filtered_unclassified[:top_unclassified_limit],
        top_unclassified_outflows=[r for r in filtered_unclassified if r["amount_eur"] < 0][
            :top_unclassified_limit
        ],
        top_unclassified_inflows=[r for r in filtered_unclassified if r["amount_eur"] >= 0][
            :top_unclassified_limit
        ],
    )
