"""Unit tests for first-class Trips / Vacations analytics, FX conversion & clustering."""

from __future__ import annotations

from datetime import UTC, date, datetime
from decimal import Decimal

import pytest

from app.domain.models import TripUpsertRequest
from app.ledger.trips import compute_trip_analytics


def _stub_fx(ccy: str, dt: date) -> tuple[Decimal, date]:
    rates = {"USD": Decimal("1.10"), "JPY": Decimal("160.00")}
    if ccy not in rates:
        raise KeyError(ccy)
    return rates[ccy], dt


def test_trip_upsert_request_validates_dates_and_normalizes_tags() -> None:
    req = TripUpsertRequest(
        slug="2026-alps-ski",
        name="Alps Ski Week",
        start_date=date(2026, 2, 14),
        end_date=date(2026, 2, 21),
        trip_type="  Ski ",
        travelers_count=2,
        tags=["Family", " winter ", "family"],
    )
    assert req.trip_type == "ski"
    assert req.tags == ["family", "winter"]

    with pytest.raises(ValueError, match="end_date"):
        TripUpsertRequest(
            slug="bad-dates",
            name="Bad",
            start_date=date(2026, 5, 10),
            end_date=date(2026, 5, 1),
        )


def test_cross_year_accrual_vs_cashflow_and_clustering() -> None:
    trips = [
        {
            "id": "trip-japan",
            "slug": "2026-japan",
            "name": "Japan Spring 2026",
            "start_date": date(2026, 4, 1),
            "end_date": date(2026, 4, 14),  # 14 days
            "destination": "Tokyo & Kyoto",
            "country": "Japan",
            "region": "Asia",
            "trip_type": "long-haul",
            "travelers_count": 2,
            "tags": ["family", "cherry-blossom"],
            "notes": "",
        },
        {
            "id": "trip-alps",
            "slug": "2025-alps-ski",
            "name": "Alps Ski 2025",
            "start_date": date(2025, 2, 10),
            "end_date": date(2025, 2, 16),  # 7 days
            "destination": "Tyrol",
            "country": "Austria",
            "region": "Alps",
            "trip_type": "ski",
            "travelers_count": 2,
            "tags": ["family", "winter"],
            "notes": "",
        },
    ]
    allocs = [
        # Pre-trip flight booked in Oct 2025 for Apr 2026 Japan trip
        {
            "trip_id": "trip-japan",
            "transaction_id": "tx-1",
            "booked_at": datetime(2025, 10, 15, tzinfo=UTC),
            "currency": "EUR",
            "amount": Decimal("-1800.00"),
            "flow_type": "expense",
            "category_name": "Flights & Rail",
        },
        # On-trip food in USD ($220 / 1.10 = 200 EUR)
        {
            "trip_id": "trip-japan",
            "transaction_id": "tx-2",
            "booked_at": datetime(2026, 4, 5, tzinfo=UTC),
            "currency": "USD",
            "amount": Decimal("-220.00"),
            "flow_type": "expense",
            "category_name": "Food & Dining",
        },
        # Post-trip partial refund (+100 EUR reduces cost)
        {
            "trip_id": "trip-japan",
            "transaction_id": "tx-3",
            "booked_at": datetime(2026, 5, 2, tzinfo=UTC),
            "currency": "EUR",
            "amount": Decimal("100.00"),
            "flow_type": "refund_offset",
            "category_name": "Lodging & Rentals",
        },
        # Unsupported currency stays in unconverted_native without crashing
        {
            "trip_id": "trip-japan",
            "transaction_id": "tx-4",
            "booked_at": datetime(2026, 4, 8, tzinfo=UTC),
            "currency": "AED",
            "amount": Decimal("-50.00"),
            "flow_type": "expense",
            "category_name": "Food & Dining",
        },
        # 2025 Alps ski lodging
        {
            "trip_id": "trip-alps",
            "transaction_id": "tx-5",
            "booked_at": datetime(2025, 2, 11, tzinfo=UTC),
            "currency": "EUR",
            "amount": Decimal("-1400.00"),
            "flow_type": "expense",
            "category_name": "Lodging & Rentals",
        },
    ]

    # 1. Accrual (by trip_year): 2026 Japan gets all €1,900 (1800 + 200 - 100); 2025 gets €1,400
    accrual = compute_trip_analytics(
        trips, allocs, fx_lookup=_stub_fx, year_mode="trip_year", cluster_by="trip_type"
    )
    assert accrual.total_spend_eur == Decimal("3300.00")
    assert accrual.cross_year_trips == 1
    jp = next(t for t in accrual.trips if t.slug == "2026-japan")
    assert jp.total_eur == Decimal("1900.00")
    assert jp.pre_trip_eur == Decimal("1800.00")
    assert jp.on_trip_eur == Decimal("200.00")
    assert jp.post_trip_eur == Decimal("-100.00")
    assert jp.payment_years == [2025, 2026]
    assert jp.unconverted_native == {"AED": Decimal("50.00")}
    assert jp.cost_per_day_eur == Decimal("135.71")
    assert jp.cost_per_person_day_eur == Decimal("67.86")

    yr_map_accrual = {y.year: y.total_eur for y in accrual.years}
    assert yr_map_accrual == {2026: Decimal("1900.00"), 2025: Decimal("1400.00")}

    # 2. Cashflow (by payment_year): 2025 gets €1,800 (Japan flight) + €1,400 (Alps) = €3,200;
    # 2026 gets €200 - €100 = €100!
    cashflow = compute_trip_analytics(
        trips, allocs, fx_lookup=_stub_fx, year_mode="payment_year", cluster_by="region"
    )
    yr_map_cash = {y.year: y.total_eur for y in cashflow.years}
    assert yr_map_cash == {2026: Decimal("100.00"), 2025: Decimal("3200.00")}
    assert {c.label for c in cashflow.clusters} == {"Asia", "Alps"}

    # 3. Tag clustering: both trips carry 'family' tag -> totals roll up cleanly
    by_tag = compute_trip_analytics(
        trips, allocs, fx_lookup=_stub_fx, year_mode="trip_year", cluster_by="tag"
    )
    fam = next(c for c in by_tag.clusters if c.label == "family")
    assert fam.trip_count == 2
    assert fam.total_eur == Decimal("3300.00")
