"""Unit tests for Amazon GDPR CSV/ZIP backfill, Gmail date+amount fallback & Spending analytics."""

from __future__ import annotations

import io
import zipfile
from datetime import UTC, date, datetime
from decimal import Decimal
from pathlib import Path
from uuid import uuid4

import pytest

from app.evidence.amazon_gdpr import (
    match_amazon_orders_to_transactions,
    parse_amazon_gdpr_upload,
)
from app.evidence.kv_store import EvidenceKVStore
from app.evidence.matcher import EvidenceService
from app.ledger.spending import compute_spending_analytics
from app.ledger.static_matcher import build_static_match_plan


def test_amazon_gdpr_csv_zip_parsing_matching_and_static_evidence() -> None:
    retail_csv = (
        "Website,Order ID,Order Date,Currency,Unit Price,Total Owed,Shipment Item Subtotal,"
        "Quantity,Order Status,Ship Date,ASIN,Product Name\n"
        "Amazon.de,304-1111111-2222222,2026-05-01T10:00:00Z,EUR,14.99,14.99,14.99,1,"
        "Closed,2026-05-02T12:00:00Z,B000001,Bio Espresso Crema 1kg\n"
        "Amazon.de,304-3333333-4444444,2026-05-10T10:00:00Z,EUR,20.00,20.00,20.00,1,"
        "Closed,2026-05-11T09:00:00Z,B000002,USB C Ladegerät 65W\n"
        "Amazon.de,304-3333333-4444444,2026-05-10T10:00:00Z,EUR,15.50,15.50,15.50,1,"
        "Closed,2026-05-12T09:00:00Z,B000003,LEGO City Starter Set\n"
        "Amazon.de,304-9999999-8888888,2026-05-05T10:00:00Z,EUR,99.00,99.00,99.00,1,"
        "Cancelled,,B000009,Cancelled Item\n"
    )
    digital_csv = (
        "Order ID,Order Date,Product Name,Our Price,Our Price Currency,ASIN,Marketplace\n"
        "D01-5555555-6666666,2026-05-15T08:00:00Z,Prime Video Ad Free,2.99,EUR,B00DIG1,Amazon.de\n"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("Your Amazon Orders/Order History.csv", retail_csv)
        zf.writestr("Your Amazon Orders/Digital Content Orders.csv", digital_csv)
        zf.writestr("Your Amazon Orders/Digital Returns.csv", digital_csv)
        zf.writestr("Additional Data/Retail.TransactionalInvoicing.1.csv", retail_csv)
        zf.writestr("Unrelated/Addresses.csv", "Name,City\nTest,Berlin\n")

    orders = parse_amazon_gdpr_upload(buf.getvalue(), filename="Your_Orders.zip")
    # Cancelled order excluded -> 3 valid orders (2 retail + 1 digital)
    assert len(orders) == 3
    by_id = {o.order_id: o for o in orders}
    assert by_id["304-3333333-4444444"].total_owed == Decimal("35.50")
    assert len(by_id["304-3333333-4444444"].shipment_totals) == 2
    assert by_id["D01-5555555-6666666"].total_owed == Decimal("2.99")

    # Match against: (1) Visa card debit WITHOUT Order ID, (2) D01 digital order, (3) split shipment
    tx_card_single = uuid4()
    tx_digital = uuid4()
    tx_card_split = uuid4()
    txs = [
        {
            "id": str(tx_card_single),
            "account_id": str(uuid4()),
            "account_alias": "DKB Giro",
            "booked_at": datetime(2026, 5, 4, tzinfo=UTC),
            "amount": Decimal("-14.99"),
            "currency": "EUR",
            "counterparty_name": "AMAZON..ABC123456/LUXEMBOURG",
            "description": "VISA Debitkartenumsatz vom 02.05.2026",
        },
        {
            "id": str(tx_digital),
            "account_id": str(uuid4()),
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 5, 16, tzinfo=UTC),
            "amount": Decimal("-2.99"),
            "currency": "EUR",
            "counterparty_name": "AMAZON DIGITAL GERMANY GMBH",
            "description": "D01-5555555-6666666 Ad free",
        },
        {
            "id": str(tx_card_split),
            "account_id": str(uuid4()),
            "account_alias": "DKB Giro",
            "booked_at": datetime(2026, 5, 13, tzinfo=UTC),
            "amount": Decimal("-15.50"),
            "currency": "EUR",
            "counterparty_name": "AMZN.Mktp.DE.XYZ987654/AMZN.COM.BILL",
            "description": "VISA Debitkartenumsatz vom 12.05.2026",
        },
    ]

    links = match_amazon_orders_to_transactions(orders, txs)
    link_map = {(tid, k): kind for tid, k, kind in links}
    assert link_map[(tx_card_single, "amazon_csv:304-1111111-2222222")] == "amount_date"
    assert link_map[(tx_digital, "amazon_csv:D01-5555555-6666666")] == "order_id"
    assert link_map[(tx_card_split, "amazon_csv:304-3333333-4444444")] == "amount_date"

    # Stage 5 amazon_evidence classifies single-item CSV order, leaves multi-item CSV for LLM!
    ev_by_tx = {
        str(tx_card_single): [by_id["304-1111111-2222222"].to_kv_payload()],
        str(tx_card_split): [by_id["304-3333333-4444444"].to_kv_payload()],
    }
    cat_groc = uuid4()
    plan = build_static_match_plan(
        unclassified_txs=txs,
        all_paypal_outflows=[],
        accounts=[
            {
                "id": txs[0]["account_id"],
                "alias": "DKB Giro",
                "account_type": "checking",
                "currency": "EUR",
            }
        ],
        rules=[],
        stages=["amazon_evidence"],
        category_ids_by_slug={"groceries_household": cat_groc},
        evidence_by_tx_id=ev_by_tx,
    )
    matched_ids = {str(it.tx_id): it.allocations[0] for it in plan.items}
    assert str(tx_card_single) in matched_ids
    assert matched_ids[str(tx_card_single)].category_id == cat_groc
    assert matched_ids[str(tx_card_single)].evidence_keys == ["amazon_csv:304-1111111-2222222"]
    # Multi-item CSV order MUST remain unclassified so LLM splits exact line items!
    assert str(tx_card_split) not in matched_ids


@pytest.mark.asyncio
async def test_gmail_date_amount_fallback_and_mixed_kv_lookup(tmp_path: Path) -> None:
    kv = EvidenceKVStore(tmp_path / "ev.sqlite")
    # Pre-cache 1 Gmail email and 1 Amazon CSV item
    kv.put(
        "gmail:main:cached1",
        {
            "evidence_key": "gmail:main:cached1",
            "source_type": "gmail_receipt",
            "account_alias": "main",
            "date": "Mon, 15 Dec 2026 10:00:00 +0000",
            "from": "auto-confirm@amazon.de",
            "subject": "Bestellt: „Kaffee Bohnen“",
            "snippet": "Gesamtbetrag: 14,47 EUR",
            "text_body": "Gesamtbetrag: 14,47 EUR",
        },
    )
    kv.put(
        "amazon_csv:304-1111111-2222222",
        {
            "evidence_key": "amazon_csv:304-1111111-2222222",
            "source_type": "amazon_order_csv",
            "account_alias": "amazon_gdpr",
            "subject": "Amazon Order CSV: „Test“",
            "text_body": "Line Items",
        },
    )

    gmail_calls: list[str] = []

    class _StubGmail:
        def list_account_aliases(self) -> list[str]:
            return ["main"]

        async def search_and_fetch(
            self,
            *,
            account_alias: str,
            query: str,
            max_results: int = 6,
            skip_keys: set[str] | None = None,
            per_msg_pause: float = 0.0,
        ) -> list[dict[str, object]]:
            gmail_calls.append(query)
            return [
                {
                    "evidence_key": "gmail:main:remote1",
                    "source_type": "gmail_receipt",
                    "account_alias": account_alias,
                    "date": "Tue, 16 Dec 2026 11:00:00 +0000",
                    "from": "auto-confirm@amazon.de",
                    "subject": "Bestellt: „Kopfhörer“",
                    "snippet": "Gesamtbetrag: 89,95 EUR",
                    "text_body": "Gesamtbetrag: 89,95 EUR",
                }
            ]

    svc = EvidenceService(_StubGmail(), kv)  # type: ignore[arg-type]
    # get_evidence_items returns BOTH gmail:* and amazon_csv:*
    mixed = svc.get_evidence_items(["gmail:main:cached1", "amazon_csv:304-1111111-2222222"])
    assert {m["evidence_key"] for m in mixed} == {
        "gmail:main:cached1",
        "amazon_csv:304-1111111-2222222",
    }

    tx_local = uuid4()
    tx_remote = uuid4()
    res = await svc.backfill_amazon_by_date_amount(
        [
            {
                "id": str(tx_local),
                "booked_at": datetime(2026, 12, 16, tzinfo=UTC),
                "amount": Decimal("-14.47"),
                "description": "VISA Debitkartenumsatz vom 15.12.2026",
            },
            {
                "id": str(tx_remote),
                "booked_at": datetime(2026, 12, 17, tzinfo=UTC),
                "amount": Decimal("-89.95"),
                "description": "VISA Debitkartenumsatz vom 16.12.2026",
            },
        ],
        pause_seconds=0.0,
        per_msg_pause=0.0,
    )
    # tx_local hit KV cache (0 Gmail calls); tx_remote triggered 1 Gmail query
    assert res["local_matches"] == 1
    assert res["gmail_queries"] == 1
    assert res["matched_txs"] == 2
    assert len(gmail_calls) == 1
    assert '"89,95"' in gmail_calls[0] and '"amazon"' in gmail_calls[0]


def test_spending_analytics_excludes_transfers_and_ranks_biggest_unclassified() -> None:
    cat_food = str(uuid4())
    cat_health = str(uuid4())
    cat_med = str(uuid4())
    categories = [
        {
            "id": cat_food,
            "slug": "groceries",
            "name": "Groceries",
            "parent_id": None,
            "root_id": cat_food,
            "root_name": "Groceries",
            "root_slug": "groceries",
            "depth": 0,
        },
        {
            "id": cat_health,
            "slug": "health",
            "name": "Health",
            "parent_id": None,
            "root_id": cat_health,
            "root_name": "Health",
            "root_slug": "health",
            "depth": 0,
        },
        {
            "id": cat_med,
            "slug": "health_med",
            "name": "Medical",
            "parent_id": cat_health,
            "root_id": cat_health,
            "root_name": "Health",
            "root_slug": "health",
            "depth": 1,
        },
    ]
    allocations = [
        # Income: +5000
        {
            "transaction_id": str(uuid4()),
            "amount": Decimal("5000.00"),
            "flow_type": "income",
            "category_id": None,
            "booked_at": date(2026, 3, 1),
            "value_date": date(2026, 3, 1),
            "currency": "EUR",
        },
        # Groceries: -800
        {
            "transaction_id": str(uuid4()),
            "amount": Decimal("-800.00"),
            "flow_type": "expense",
            "category_id": cat_food,
            "booked_at": date(2026, 3, 5),
            "value_date": date(2026, 3, 5),
            "currency": "EUR",
        },
        # Medical bill -300 + PKV reimbursement +300 -> nets to 0!
        {
            "transaction_id": str(uuid4()),
            "amount": Decimal("-300.00"),
            "flow_type": "expense",
            "category_id": cat_med,
            "booked_at": date(2026, 3, 6),
            "value_date": date(2026, 3, 6),
            "currency": "EUR",
        },
        {
            "transaction_id": str(uuid4()),
            "amount": Decimal("300.00"),
            "flow_type": "refund_offset",
            "category_id": cat_med,
            "booked_at": date(2026, 3, 12),
            "value_date": date(2026, 3, 12),
            "currency": "EUR",
        },
        # Huge internal transfer (-100,000) + ETF buy (-50,000) -> MUST NOT affect spending!
        {
            "transaction_id": str(uuid4()),
            "amount": Decimal("-100000.00"),
            "flow_type": "transfer_internal",
            "category_id": None,
            "booked_at": date(2026, 3, 10),
            "value_date": date(2026, 3, 10),
            "currency": "EUR",
        },
        {
            "transaction_id": str(uuid4()),
            "amount": Decimal("-50000.00"),
            "flow_type": "investment_flow",
            "category_id": None,
            "booked_at": date(2026, 3, 11),
            "value_date": date(2026, 3, 11),
            "currency": "EUR",
        },
    ]
    unclassified = [
        {
            "id": str(uuid4()),
            "booked_at": date(2026, 3, 2),
            "value_date": date(2026, 3, 2),
            "amount": Decimal("-25.00"),
            "currency": "EUR",
            "counterparty_name": "Small Shop",
            "merchant_raw": None,
            "description": "",
            "account_alias": "Giro",
            "evidence_count": 0,
        },
        {
            "id": str(uuid4()),
            "booked_at": date(2026, 3, 3),
            "value_date": date(2026, 3, 3),
            "amount": Decimal("-12500.00"),
            "currency": "EUR",
            "counterparty_name": "Big Purchase",
            "merchant_raw": None,
            "description": "",
            "account_alias": "Giro",
            "evidence_count": 1,
        },
        {
            "id": str(uuid4()),
            "booked_at": date(2026, 3, 4),
            "value_date": date(2026, 3, 4),
            "amount": Decimal("1500.00"),
            "currency": "EUR",
            "counterparty_name": "Tax Refund",
            "merchant_raw": None,
            "description": "",
            "account_alias": "Giro",
            "evidence_count": 0,
        },
        {
            "id": str(uuid4()),
            "booked_at": date(2025, 11, 1),
            "value_date": date(2025, 11, 1),
            "amount": Decimal("-4000.00"),
            "currency": "EUR",
            "counterparty_name": "Last Year Item",
            "merchant_raw": None,
            "description": "",
            "account_alias": "Giro",
            "evidence_count": 0,
        },
    ]

    an = compute_spending_analytics(
        categories=categories,
        allocations=allocations,
        unclassified=unclassified,
        filter_year=2026,
    )
    assert an.total_income_eur == Decimal("5000.00")
    assert an.total_net_spending_eur == Decimal("800.00")
    assert an.total_savings_eur == Decimal("4200.00")
    assert an.savings_rate_pct == 84.0
    assert an.total_investments_net_eur == Decimal("-50000.00")
    assert an.unclassified_out_count == 2
    assert an.unclassified_in_count == 1
    assert an.unclassified_out_eur == Decimal("-12525.00")
    assert an.unclassified_in_eur == Decimal("1500.00")
    assert [u["counterparty"] for u in an.top_unclassified_outflows] == [
        "Big Purchase",
        "Small Shop",
    ]
    assert [u["counterparty"] for u in an.top_unclassified_inflows] == ["Tax Refund"]
    # Biggest unclassified in 2026 comes FIRST (-12,500 before +1,500 before -25; 2025 excluded!)
    assert [u["counterparty"] for u in an.top_unclassified] == [
        "Big Purchase",
        "Tax Refund",
        "Small Shop",
    ]
    assert len(an.unclassified_by_year) == 2


def test_amazon_order_record_kv_roundtrip() -> None:
    from app.evidence.amazon_gdpr import AmazonOrderItem, AmazonOrderRecord

    orig = AmazonOrderRecord(
        order_id="304-1111111-2222222",
        order_date=date(2023, 5, 10),
        currency="EUR",
        website="Amazon.de",
        source_file="Order History.csv",
        items=[
            AmazonOrderItem(
                product_name="Example Coffee Beans 1kg",
                quantity=2,
                unit_price=Decimal("14.99"),
                total_owed=Decimal("29.98"),
                asin="B000000001",
                ship_date=date(2023, 5, 11),
                currency="EUR",
            )
        ],
    )
    orig.finalize()
    payload = orig.to_kv_payload(account_alias="amazon_main")
    restored = AmazonOrderRecord.from_kv_payload(payload)
    assert restored is not None
    assert restored.order_id == orig.order_id
    assert restored.order_date == orig.order_date
    assert restored.total_owed == Decimal("29.98")
    assert restored.ship_dates == [date(2023, 5, 11)]
    assert restored.shipment_totals == [(date(2023, 5, 11), Decimal("29.98"))]
    assert len(restored.items) == 1
    assert restored.items[0].product_name == "Example Coffee Beans 1kg"


def test_spending_parent_direct_other_child_rollup_and_exact_month_bounds() -> None:
    """Parent category with both direct & child spend emits Direct/Other so children sum to 100%."""
    cat_root = str(uuid4())
    cat_sub = str(uuid4())
    categories = [
        {
            "id": cat_root,
            "slug": "groceries",
            "name": "Groceries",
            "parent_id": None,
            "root_id": cat_root,
            "root_name": "Groceries",
            "root_slug": "groceries",
            "depth": 0,
        },
        {
            "id": cat_sub,
            "slug": "groceries_super",
            "name": "Supermarkets",
            "parent_id": cat_root,
            "root_id": cat_root,
            "root_name": "Groceries",
            "root_slug": "groceries",
            "depth": 1,
        },
    ]
    allocations = [
        # Direct parent allocation in Feb 2026 (28 days)
        {
            "transaction_id": str(uuid4()),
            "amount": Decimal("-120.50"),
            "flow_type": "expense",
            "category_id": cat_root,
            "booked_at": date(2026, 2, 10),
            "value_date": date(2026, 2, 10),
            "currency": "EUR",
        },
        # Child allocation in Feb 2024 (leap year, 29 days)
        {
            "transaction_id": str(uuid4()),
            "amount": Decimal("-300.00"),
            "flow_type": "expense",
            "category_id": cat_sub,
            "booked_at": date(2024, 2, 15),
            "value_date": date(2024, 2, 15),
            "currency": "EUR",
        },
    ]

    an = compute_spending_analytics(
        categories=categories,
        allocations=allocations,
        unclassified=[],
        filter_year=None,
    )
    assert len(an.categories) == 1
    parent = an.categories[0]
    assert parent["net_spending_eur"] == Decimal("420.50")
    assert parent["tx_count"] == 2
    assert len(parent["children"]) == 2
    assert sum((ch["net_spending_eur"] for ch in parent["children"]), Decimal("0")) == Decimal(
        "420.50"
    )
    by_direct = {ch["direct_only"]: ch for ch in parent["children"]}
    assert by_direct[False]["name"] == "Supermarkets"
    assert by_direct[False]["net_spending_eur"] == Decimal("300.00")
    assert by_direct[True]["name"] == "Direct / Other (Groceries)"
    assert by_direct[True]["id"] == cat_root
    assert by_direct[True]["net_spending_eur"] == Decimal("120.50")

    by_m = {m["month"]: (m["month_start"], m["month_end"]) for m in an.by_month}
    assert by_m["2026-02"] == ("2026-02-01", "2026-02-28")
    assert by_m["2024-02"] == ("2024-02-01", "2024-02-29")
