"""First-class Vacation / Trip analytics: accrual vs cashflow year matrix & clustering."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal
from typing import Any, Literal

YearMode = Literal["trip_year", "payment_year"]
ClusterBy = Literal["trip_type", "region", "country", "duration", "tag"]
FxLookup = Callable[[str, date], tuple[Decimal, date]]

_ZERO = Decimal("0.00")
_CENT = Decimal("0.01")


def duration_bucket(days: int) -> str:
    if days <= 4:
        return "Weekend (1–4d)"
    if days <= 10:
        return "Short Trip (5–10d)"
    if days <= 18:
        return "2-Week Trip (11–18d)"
    return "Extended (19d+)"


def _to_date(val: Any) -> date:
    if isinstance(val, datetime):
        return val.date()
    if isinstance(val, date):
        return val
    return date.fromisoformat(str(val)[:10])


def _q2(val: Decimal) -> Decimal:
    return val.quantize(_CENT)


def _convert_spend_eur(
    *,
    raw_amount: Decimal,
    currency: str,
    booked_date: date,
    fx_lookup: FxLookup | None,
) -> tuple[Decimal | None, Decimal]:
    """Convert signed allocation amount to positive EUR cost (refunds reduce cost)."""
    cost_native = -raw_amount
    ccy = currency.strip().upper() or "EUR"
    if ccy == "EUR":
        return cost_native, cost_native
    if fx_lookup is None:
        return None, cost_native
    try:
        rate, _ = fx_lookup(ccy, booked_date)
    except Exception:
        return None, cost_native
    if rate <= 0:
        return None, cost_native
    return cost_native / rate, cost_native


@dataclass
class TripSummary:
    trip_id: str
    slug: str
    name: str
    start_date: date
    end_date: date
    duration_days: int
    trip_year: int
    destination: str
    country: str
    region: str
    trip_type: str
    travelers_count: int
    tags: list[str]
    notes: str
    duration_bucket: str
    tx_count: int = 0
    allocation_count: int = 0
    total_eur: Decimal = _ZERO
    pre_trip_eur: Decimal = _ZERO
    on_trip_eur: Decimal = _ZERO
    post_trip_eur: Decimal = _ZERO
    cost_per_day_eur: Decimal = _ZERO
    cost_per_person_day_eur: Decimal = _ZERO
    by_subcategory_eur: dict[str, Decimal] = field(default_factory=dict)
    unconverted_native: dict[str, Decimal] = field(default_factory=dict)
    payment_years: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "trip_id": self.trip_id,
            "slug": self.slug,
            "name": self.name,
            "start_date": self.start_date.isoformat(),
            "end_date": self.end_date.isoformat(),
            "duration_days": self.duration_days,
            "trip_year": self.trip_year,
            "destination": self.destination,
            "country": self.country,
            "region": self.region,
            "trip_type": self.trip_type,
            "travelers_count": self.travelers_count,
            "tags": self.tags,
            "notes": self.notes,
            "duration_bucket": self.duration_bucket,
            "tx_count": self.tx_count,
            "allocation_count": self.allocation_count,
            "total_eur": str(self.total_eur),
            "pre_trip_eur": str(self.pre_trip_eur),
            "on_trip_eur": str(self.on_trip_eur),
            "post_trip_eur": str(self.post_trip_eur),
            "cost_per_day_eur": str(self.cost_per_day_eur),
            "cost_per_person_day_eur": str(self.cost_per_person_day_eur),
            "by_subcategory_eur": {k: str(v) for k, v in self.by_subcategory_eur.items()},
            "unconverted_native": {k: str(v) for k, v in self.unconverted_native.items()},
            "payment_years": self.payment_years,
        }


@dataclass
class YearSummary:
    year: int
    trip_count: int
    total_days: int
    total_eur: Decimal
    cost_per_day_eur: Decimal
    by_subcategory_eur: dict[str, Decimal]
    segments: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "year": self.year,
            "trip_count": self.trip_count,
            "total_days": self.total_days,
            "total_eur": str(self.total_eur),
            "cost_per_day_eur": str(self.cost_per_day_eur),
            "by_subcategory_eur": {k: str(v) for k, v in self.by_subcategory_eur.items()},
        }


@dataclass
class ClusterSummary:
    label: str
    trip_count: int
    total_days: int
    total_eur: Decimal
    avg_per_trip_eur: Decimal
    avg_per_day_eur: Decimal
    share_pct: float
    color_idx: int
    by_subcategory_eur: dict[str, Decimal]

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "trip_count": self.trip_count,
            "total_days": self.total_days,
            "total_eur": str(self.total_eur),
            "avg_per_trip_eur": str(self.avg_per_trip_eur),
            "avg_per_day_eur": str(self.avg_per_day_eur),
            "share_pct": self.share_pct,
            "by_subcategory_eur": {k: str(v) for k, v in self.by_subcategory_eur.items()},
        }


@dataclass
class TripAnalyticsReport:
    year_mode: YearMode
    cluster_by: ClusterBy
    trips: list[TripSummary]
    years: list[YearSummary]
    clusters: list[ClusterSummary]
    subcategories: list[str]
    subcategory_colors: dict[str, int]
    available_years: list[int]
    total_spend_eur: Decimal
    total_trips: int
    total_days: int
    avg_per_trip_eur: Decimal
    avg_per_day_eur: Decimal
    cross_year_trips: int
    max_year_spend_eur: Decimal

    def to_dict(self) -> dict[str, Any]:
        return {
            "year_mode": self.year_mode,
            "cluster_by": self.cluster_by,
            "total_spend_eur": str(self.total_spend_eur),
            "total_trips": self.total_trips,
            "total_days": self.total_days,
            "avg_per_trip_eur": str(self.avg_per_trip_eur),
            "avg_per_day_eur": str(self.avg_per_day_eur),
            "cross_year_trips": self.cross_year_trips,
            "subcategories": self.subcategories,
            "available_years": self.available_years,
            "trips": [t.to_dict() for t in self.trips],
            "years": [y.to_dict() for y in self.years],
            "clusters": [c.to_dict() for c in self.clusters],
        }


def compute_trip_analytics(
    trips_rows: list[dict[str, Any]],
    alloc_rows: list[dict[str, Any]],
    *,
    fx_lookup: FxLookup | None = None,
    year_mode: YearMode = "trip_year",
    cluster_by: ClusterBy = "trip_type",
    filter_year: int | None = None,
) -> TripAnalyticsReport:
    """Aggregate trips, multi-year subcategory matrix, and flexible clusters in EUR."""
    trip_map: dict[str, TripSummary] = {}
    tx_sets: dict[str, set[str]] = {}
    pay_year_sets: dict[str, set[int]] = {}

    for tr in trips_rows:
        tid = str(tr["id"])
        sd = _to_date(tr["start_date"])
        ed = _to_date(tr["end_date"])
        dur = max(1, (ed - sd).days + 1)
        trip_map[tid] = TripSummary(
            trip_id=tid,
            slug=str(tr["slug"]),
            name=str(tr["name"]),
            start_date=sd,
            end_date=ed,
            duration_days=dur,
            trip_year=sd.year,
            destination=str(tr.get("destination") or ""),
            country=str(tr.get("country") or ""),
            region=str(tr.get("region") or ""),
            trip_type=str(tr.get("trip_type") or ""),
            travelers_count=max(1, int(tr.get("travelers_count") or 1)),
            tags=[str(x) for x in (tr.get("tags") or [])],
            notes=str(tr.get("notes") or ""),
            duration_bucket=duration_bucket(dur),
        )
        tx_sets[tid] = set()
        pay_year_sets[tid] = set()

    # Keep per-allocation EUR figures so payment_year mode is exact even when a trip spans years
    converted_allocs: list[dict[str, Any]] = []
    all_years_seen: set[int] = {ts.trip_year for ts in trip_map.values()}

    for al in alloc_rows:
        tid = str(al["trip_id"])
        ts = trip_map.get(tid)
        if ts is None:
            continue
        booked_d = _to_date(al["booked_at"])
        pyear = booked_d.year
        all_years_seen.add(pyear)
        raw_amt = Decimal(str(al["amount"]))
        ccy = str(al.get("currency") or "EUR").strip().upper()
        cat_label = str(al.get("category_name") or al.get("flow_type") or "Uncategorized").strip()
        eur_cost, native_cost = _convert_spend_eur(
            raw_amount=raw_amt,
            currency=ccy,
            booked_date=booked_d,
            fx_lookup=fx_lookup,
        )
        converted_allocs.append(
            {
                "trip_id": tid,
                "transaction_id": str(al["transaction_id"]),
                "booked_date": booked_d,
                "trip_year": ts.trip_year,
                "payment_year": pyear,
                "category": cat_label,
                "eur_cost": eur_cost,
                "native_cost": native_cost,
                "currency": ccy,
            }
        )

    # Apply year filter cleanly according to selected year_mode
    active_trip_ids: set[str] = set()
    if filter_year is None:
        active_trip_ids = set(trip_map.keys())
    elif year_mode == "trip_year":
        active_trip_ids = {tid for tid, ts in trip_map.items() if ts.trip_year == filter_year}
    else:
        active_trip_ids = {
            a["trip_id"] for a in converted_allocs if a["payment_year"] == filter_year
        }

    # Accumulate per-trip totals and year × subcategory matrix
    subcat_totals: dict[str, Decimal] = {}
    year_subcats: dict[int, dict[str, Decimal]] = {}
    year_trip_ids: dict[int, set[str]] = {}

    for a in converted_allocs:
        tid = a["trip_id"]
        if tid not in active_trip_ids:
            continue
        if (
            filter_year is not None
            and year_mode == "payment_year"
            and a["payment_year"] != filter_year
        ):
            continue

        ts = trip_map[tid]
        ts.allocation_count += 1
        tx_sets[tid].add(a["transaction_id"])
        pay_year_sets[tid].add(a["payment_year"])

        cat = a["category"]
        alloc_eur: Decimal | None = a["eur_cost"]
        if alloc_eur is None:
            ccy = a["currency"]
            ts.unconverted_native[ccy] = _q2(
                ts.unconverted_native.get(ccy, _ZERO) + a["native_cost"]
            )
            continue

        ts.total_eur += alloc_eur
        if a["booked_date"] < ts.start_date:
            ts.pre_trip_eur += alloc_eur
        elif a["booked_date"] > ts.end_date:
            ts.post_trip_eur += alloc_eur
        else:
            ts.on_trip_eur += alloc_eur
        ts.by_subcategory_eur[cat] = ts.by_subcategory_eur.get(cat, _ZERO) + alloc_eur

        subcat_totals[cat] = subcat_totals.get(cat, _ZERO) + alloc_eur
        yr_bucket = a["trip_year"] if year_mode == "trip_year" else a["payment_year"]
        year_subcats.setdefault(yr_bucket, {})
        year_subcats[yr_bucket][cat] = year_subcats[yr_bucket].get(cat, _ZERO) + alloc_eur
        year_trip_ids.setdefault(yr_bucket, set()).add(tid)

    # Also ensure trips with 0 transactions still appear in trip_year rows
    if year_mode == "trip_year":
        for tid in active_trip_ids:
            ts = trip_map[tid]
            year_trip_ids.setdefault(ts.trip_year, set()).add(tid)
            year_subcats.setdefault(ts.trip_year, {})

    # Finalize TripSummary objects
    final_trips: list[TripSummary] = []
    for tid in active_trip_ids:
        ts = trip_map[tid]
        ts.tx_count = len(tx_sets[tid])
        ts.payment_years = sorted(pay_year_sets[tid])
        ts.total_eur = _q2(ts.total_eur)
        ts.pre_trip_eur = _q2(ts.pre_trip_eur)
        ts.on_trip_eur = _q2(ts.on_trip_eur)
        ts.post_trip_eur = _q2(ts.post_trip_eur)
        ts.cost_per_day_eur = _q2(ts.total_eur / Decimal(ts.duration_days))
        ts.cost_per_person_day_eur = _q2(
            ts.total_eur / Decimal(ts.duration_days * ts.travelers_count)
        )
        ts.by_subcategory_eur = {
            k: _q2(v)
            for k, v in sorted(ts.by_subcategory_eur.items(), key=lambda kv: kv[1], reverse=True)
        }
        final_trips.append(ts)

    final_trips.sort(key=lambda t: t.start_date, reverse=True)

    ordered_subcats = [
        k for k, _ in sorted(subcat_totals.items(), key=lambda kv: kv[1], reverse=True)
    ]
    subcat_colors = {cat: (idx % 7) + 1 for idx, cat in enumerate(ordered_subcats)}

    # Build multi-year rows
    year_rows: list[YearSummary] = []
    max_yr_spend = _ZERO
    for yr in sorted(year_trip_ids.keys(), reverse=True):
        tids = year_trip_ids[yr]
        sc_map = {k: _q2(v) for k, v in year_subcats.get(yr, {}).items()}
        yr_tot = _q2(sum(sc_map.values(), _ZERO))
        yr_days = sum(trip_map[t].duration_days for t in tids)
        if yr_tot > max_yr_spend:
            max_yr_spend = yr_tot
        pos_tot = sum((max(v, _ZERO) for v in sc_map.values()), _ZERO)
        segs: list[dict[str, Any]] = []
        if pos_tot > 0:
            for sc in ordered_subcats:
                val = sc_map.get(sc, _ZERO)
                if val > 0:
                    segs.append(
                        {
                            "label": sc,
                            "value_eur": val,
                            "pct": round(float((val / pos_tot) * Decimal("100")), 1),
                            "color_idx": subcat_colors[sc],
                        }
                    )
        year_rows.append(
            YearSummary(
                year=yr,
                trip_count=len(tids),
                total_days=yr_days,
                total_eur=yr_tot,
                cost_per_day_eur=_q2(yr_tot / Decimal(yr_days)) if yr_days > 0 else _ZERO,
                by_subcategory_eur=sc_map,
                segments=segs,
            )
        )

    # Build flexible cluster summaries
    cluster_buckets: dict[str, list[TripSummary]] = {}
    for ts in final_trips:
        if cluster_by == "trip_type":
            keys = [ts.trip_type.title() if ts.trip_type else "Unspecified"]
        elif cluster_by == "region":
            keys = [ts.region or "Unspecified"]
        elif cluster_by == "country":
            keys = [ts.country or "Unspecified"]
        elif cluster_by == "duration":
            keys = [ts.duration_bucket]
        else:  # tag
            keys = ts.tags if ts.tags else ["Untagged"]
        for k in keys:
            cluster_buckets.setdefault(k, []).append(ts)

    total_spend = _q2(sum((t.total_eur for t in final_trips), _ZERO))
    total_days = sum(t.duration_days for t in final_trips)
    cluster_total_denom = sum(
        (
            max(sum((t.total_eur for t in items), _ZERO), _ZERO)
            for items in cluster_buckets.values()
        ),
        _ZERO,
    )
    cluster_rows: list[ClusterSummary] = []
    sorted_clusters = sorted(
        cluster_buckets.items(),
        key=lambda kv: sum((t.total_eur for t in kv[1]), _ZERO),
        reverse=True,
    )
    for idx, (label, items) in enumerate(sorted_clusters):
        c_tot = _q2(sum((t.total_eur for t in items), _ZERO))
        c_days = sum(t.duration_days for t in items)
        c_sub: dict[str, Decimal] = {}
        for t in items:
            for sc, val in t.by_subcategory_eur.items():
                c_sub[sc] = _q2(c_sub.get(sc, _ZERO) + val)
        share = (
            round(float((max(c_tot, _ZERO) / cluster_total_denom) * Decimal("100")), 1)
            if cluster_total_denom > 0
            else 0.0
        )
        cluster_rows.append(
            ClusterSummary(
                label=label,
                trip_count=len(items),
                total_days=c_days,
                total_eur=c_tot,
                avg_per_trip_eur=_q2(c_tot / Decimal(len(items))) if items else _ZERO,
                avg_per_day_eur=_q2(c_tot / Decimal(c_days)) if c_days > 0 else _ZERO,
                share_pct=share,
                color_idx=(idx % 7) + 1,
                by_subcategory_eur=c_sub,
            )
        )

    cross_year = sum(1 for t in final_trips if any(py != t.trip_year for py in t.payment_years))
    return TripAnalyticsReport(
        year_mode=year_mode,
        cluster_by=cluster_by,
        trips=final_trips,
        years=year_rows,
        clusters=cluster_rows,
        subcategories=ordered_subcats,
        subcategory_colors=subcat_colors,
        available_years=sorted(all_years_seen, reverse=True),
        total_spend_eur=total_spend,
        total_trips=len(final_trips),
        total_days=total_days,
        avg_per_trip_eur=_q2(total_spend / Decimal(len(final_trips))) if final_trips else _ZERO,
        avg_per_day_eur=_q2(total_spend / Decimal(total_days)) if total_days > 0 else _ZERO,
        cross_year_trips=cross_year,
        max_year_spend_eur=max_yr_spend,
    )
