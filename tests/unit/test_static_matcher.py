"""Unit tests for the deterministic static matching pipeline."""

from __future__ import annotations

from datetime import UTC, date, datetime
from decimal import Decimal
from uuid import uuid4

import pytest

from app.domain.models import ClassificationRuleUpsertRequest, FlowType
from app.ledger.static_matcher import STARTER_RULES, build_static_match_plan


def _stub_fx(ccy: str, dt: date) -> tuple[Decimal, date]:
    if ccy == "USD":
        return Decimal("1.10"), dt
    raise KeyError(ccy)


def test_rule_upsert_request_validates_regex_and_requires_condition() -> None:
    with pytest.raises(ValueError, match="Invalid regex"):
        ClassificationRuleUpsertRequest(
            slug="bad_rx",
            name="Bad",
            flow_type=FlowType.EXPENSE,
            full_text_regex="[unclosed",
        )
    with pytest.raises(ValueError, match="at least one match condition"):
        ClassificationRuleUpsertRequest(
            slug="empty_cond",
            name="Empty",
            flow_type=FlowType.EXPENSE,
        )


def test_static_matcher_all_four_stages_and_false_positive_guard() -> None:
    acct_giro = str(uuid4())
    acct_visa = str(uuid4())
    acct_dkb = str(uuid4())
    acct_pp = str(uuid4())
    acct_schwab = str(uuid4())

    accounts = [
        {
            "id": acct_giro,
            "alias": "Comdirect Giro",
            "provider": "enable_banking",
            "institution_name": "Comdirect",
            "external_id": "DE11111111111111111111",
            "account_type": "checking",
            "currency": "EUR",
        },
        {
            "id": acct_visa,
            "alias": "Comdirect Visa",
            "provider": "comdirect",
            "institution_name": "comdirect",
            "external_id": "VISA-0001",
            "account_type": "credit_card",
            "currency": "EUR",
        },
        {
            "id": acct_dkb,
            "alias": "DKB Giro",
            "provider": "enable_banking",
            "institution_name": "DKB",
            "external_id": "DE22222222222222222222",
            "account_type": "checking",
            "currency": "EUR",
        },
        {
            "id": acct_pp,
            "alias": "PayPal",
            "provider": "enable_banking",
            "institution_name": "PayPal",
            "external_id": "PP-1",
            "account_type": "checking",
            "currency": "EUR",
        },
        {
            "id": acct_schwab,
            "alias": "Schwab Equity",
            "provider": "schwab",
            "institution_name": "Charles Schwab",
            "external_id": "SCHWAB-1",
            "account_type": "brokerage",
            "currency": "USD",
        },
    ]

    tx_visa_out = str(uuid4())
    tx_visa_in = str(uuid4())
    tx_pp_real = str(uuid4())
    tx_pp_bank = str(uuid4())
    tx_wire_usd = str(uuid4())
    tx_wire_eur = str(uuid4())
    tx_salary = str(uuid4())
    tx_schwab_div = str(uuid4())
    tx_fp_a = str(uuid4())
    tx_fp_b = str(uuid4())

    unclassified = [
        # 1. Credit card settlement pair
        {
            "id": tx_visa_out,
            "account_id": acct_giro,
            "account_alias": "Comdirect Giro",
            "booked_at": datetime(2026, 3, 28, tzinfo=UTC),
            "amount": Decimal("-850.00"),
            "currency": "EUR",
            "counterparty_name": "comdirect",
            "description": "Visa-Abrechnung 03/2026",
        },
        {
            "id": tx_visa_in,
            "account_id": acct_visa,
            "account_alias": "Comdirect Visa",
            "booked_at": datetime(2026, 3, 28, tzinfo=UTC),
            "amount": Decimal("850.00"),
            "currency": "EUR",
            "counterparty_name": "",
            "description": "Abbuchung vom Girokonto",
        },
        # 2. PayPal purchase + bank pass-through debit (same sign!)
        {
            "id": tx_pp_real,
            "account_id": acct_pp,
            "account_alias": "PayPal",
            "booked_at": datetime(2026, 4, 2, tzinfo=UTC),
            "amount": Decimal("-17.99"),
            "currency": "EUR",
            "counterparty_name": "Netflix.com",
            "description": "Netflix subscription",
        },
        {
            "id": tx_pp_bank,
            "account_id": acct_dkb,
            "account_alias": "DKB Giro",
            "booked_at": datetime(2026, 4, 4, tzinfo=UTC),
            "amount": Decimal("-17.99"),
            "currency": "EUR",
            "counterparty_name": "PayPal Europe S.a.r.l.",
            "description": "PP.1234.PP NETFLIX.COM",
        },
        # 3. Cross-currency Schwab wire ($11,000 -> €9,950 within 4% of €10,000)
        {
            "id": tx_wire_usd,
            "account_id": acct_schwab,
            "account_alias": "Schwab Equity",
            "booked_at": datetime(2026, 5, 1, tzinfo=UTC),
            "amount": Decimal("-11000.00"),
            "currency": "USD",
            "counterparty_name": "",
            "description": "Wire Transfer: Wire",
        },
        {
            "id": tx_wire_eur,
            "account_id": acct_giro,
            "account_alias": "Comdirect Giro",
            "booked_at": datetime(2026, 5, 3, tzinfo=UTC),
            "amount": Decimal("9950.00"),
            "currency": "EUR",
            "counterparty_name": "CHARLES SCHWAB & CO",
            "description": "Auslandsueberweisung USD Wire",
        },
        # 4. Built-in rules: Salary + Schwab dividend
        {
            "id": tx_salary,
            "account_id": acct_dkb,
            "account_alias": "DKB Giro",
            "booked_at": datetime(2026, 4, 30, tzinfo=UTC),
            "amount": Decimal("5200.00"),
            "currency": "EUR",
            "counterparty_name": "ACME GmbH",
            "description": "Lohn/Gehalt 04/2026",
        },
        {
            "id": tx_schwab_div,
            "account_id": acct_schwab,
            "account_alias": "Schwab Equity",
            "booked_at": datetime(2026, 6, 15, tzinfo=UTC),
            "amount": Decimal("250.00"),
            "currency": "USD",
            "counterparty_name": "GOOG",
            "description": "Dividend: Credit",
        },
        # 5. Unrelated equal-amount pair with ZERO transfer cues -> MUST NOT false-match!
        {
            "id": tx_fp_a,
            "account_id": acct_giro,
            "account_alias": "Comdirect Giro",
            "booked_at": datetime(2026, 7, 1, tzinfo=UTC),
            "amount": Decimal("-12.50"),
            "currency": "EUR",
            "counterparty_name": "Bakery Alpha",
            "description": "Bread",
        },
        {
            "id": tx_fp_b,
            "account_id": acct_dkb,
            "account_alias": "DKB Giro",
            "booked_at": datetime(2026, 7, 1, tzinfo=UTC),
            "amount": Decimal("12.50"),
            "currency": "EUR",
            "counterparty_name": "Friend Bob",
            "description": "Lunch split",
        },
    ]

    rules = [{**r, "enabled": True, "category_id": None} for r in STARTER_RULES]
    plan = build_static_match_plan(
        unclassified_txs=unclassified,
        all_paypal_outflows=[unclassified[2]],
        accounts=accounts,
        rules=rules,
        stages=["transfers", "paypal_passthrough", "fx_wires", "rules"],
        fx_lookup=_stub_fx,
    )

    by_id = {str(item.tx_id): item.allocations[0] for item in plan.items}
    assert plan.stage_counts == {
        "transfers": 2,
        "paypal_passthrough": 1,
        "fx_wires": 2,
        "rules": 2,
    }
    # Visa pair linked via shared transfer_group_id
    assert by_id[tx_visa_out].flow_type == FlowType.TRANSFER_INTERNAL
    assert by_id[tx_visa_out].transfer_group_id == by_id[tx_visa_in].transfer_group_id
    # PayPal bank leg marked transfer_internal; real PayPal tx stays unclassified for rules
    assert by_id[tx_pp_bank].flow_type == FlowType.TRANSFER_INTERNAL
    assert tx_pp_real not in by_id
    # FX wire pair linked
    assert by_id[tx_wire_usd].flow_type == FlowType.TRANSFER_INTERNAL
    assert by_id[tx_wire_usd].transfer_group_id == by_id[tx_wire_eur].transfer_group_id
    # Rules matched salary & dividend
    assert by_id[tx_salary].flow_type == FlowType.INCOME
    assert by_id[tx_schwab_div].flow_type == FlowType.INCOME
    # False positive rejected
    assert tx_fp_a not in by_id and tx_fp_b not in by_id


def test_opaque_merchant_and_vacation_candidate_discovery() -> None:
    from app.ledger.discovery import discover_vacation_candidates, is_opaque_merchant

    assert is_opaque_merchant("AMAZON DIGITAL GERMANY GMBH") is True
    assert is_opaque_merchant("PayPal Europe S.a.r.l.") is True
    assert is_opaque_merchant("EDEKA Markt") is False
    assert is_opaque_merchant("SWM Versorgungs GmbH") is False

    acct_visa = str(uuid4())
    acct_broker = str(uuid4())
    accounts = [
        {"id": acct_visa, "alias": "Visa", "account_type": "credit_card"},
        {"id": acct_broker, "alias": "Schwab", "account_type": "brokerage"},
    ]
    txs = [
        # Pre-trip airline booking in Oct 2025
        {
            "id": str(uuid4()),
            "account_id": acct_visa,
            "booked_at": datetime(2025, 10, 12, tzinfo=UTC),
            "amount": Decimal("-1450.00"),
            "currency": "EUR",
            "counterparty_name": "Lufthansa",
            "description": "LH Ticket MUC-DXB",
            "evidence_count": 1,
        },
        # On-trip foreign currency burst in Apr 2026
        {
            "id": str(uuid4()),
            "account_id": acct_visa,
            "booked_at": datetime(2026, 4, 15, tzinfo=UTC),
            "amount": Decimal("-220.00"),
            "currency": "AED",
            "counterparty_name": "Desert Resort",
            "description": "Dubai Hotel",
            "evidence_count": 0,
        },
        {
            "id": str(uuid4()),
            "account_id": acct_visa,
            "booked_at": datetime(2026, 4, 17, tzinfo=UTC),
            "amount": Decimal("-85.00"),
            "currency": "AED",
            "counterparty_name": "Marina Cafe",
            "description": "Dinner",
            "evidence_count": 0,
        },
        # Brokerage USD debit MUST be ignored by vacation discovery
        {
            "id": str(uuid4()),
            "account_id": acct_broker,
            "booked_at": datetime(2026, 4, 16, tzinfo=UTC),
            "amount": Decimal("-500.00"),
            "currency": "USD",
            "counterparty_name": "GOOG",
            "description": "Tax Withholding",
            "evidence_count": 0,
        },
    ]
    res = discover_vacation_candidates(txs, accounts, gap_days=5)
    assert res["candidate_trips_count"] == 1
    assert res["candidate_trips"][0]["start_date"] == "2026-04-15"
    assert res["candidate_trips"][0]["end_date"] == "2026-04-17"
    assert res["candidate_trips"][0]["currencies"] == ["AED"]
    assert res["standalone_bookings_count"] == 1
    assert res["standalone_bookings"][0]["counterparty"] == "Lufthansa"
    assert res["standalone_bookings"][0]["evidence_count"] == 1


def test_paypal_credit_card_dedup_holiday_visa_and_amazon_order_id() -> None:
    from app.evidence.matcher import build_deterministic_gmail_query
    from app.ledger.discovery import is_opaque_merchant

    # Named PayPal merchant is a valid rule candidate; bare PayPal Europe remains opaque
    assert is_opaque_merchant("PAYPAL..ACME.SHOP.A123/12345678901") is False
    assert is_opaque_merchant("PayPal (Europe) S.a.r.l. et Cie, S.C.A.") is True

    # Amazon split-shipment order ID is included in server-derived Gmail anchor
    q = build_deterministic_gmail_query(
        booked_date=date(2026, 4, 10),
        amount=Decimal("-32.12"),
        merchant_text="AMAZON EU S.A R.L.",
        description="304-0000001-1234567 Amazon.de",
    )
    assert '"304-0000001-1234567"' in q and '"amazon"' in q

    # PayPal -> Visa card leg without 'PAYPAL' in Visa description + 6-day holiday Visa settlement
    acct_giro = str(uuid4())
    acct_visa = str(uuid4())
    acct_pp = str(uuid4())
    accounts = [
        {
            "id": acct_giro,
            "alias": "Comdirect Giro",
            "provider": "enable_banking",
            "institution_name": "Comdirect",
            "account_type": "checking",
            "currency": "EUR",
        },
        {
            "id": acct_visa,
            "alias": "Comdirect Visa",
            "provider": "comdirect",
            "institution_name": "comdirect",
            "account_type": "credit_card",
            "currency": "EUR",
        },
        {
            "id": acct_pp,
            "alias": "PayPal",
            "provider": "enable_banking",
            "institution_name": "PayPal",
            "account_type": "checking",
            "currency": "EUR",
        },
    ]
    tx_pp_lh = str(uuid4())
    tx_visa_lh = str(uuid4())
    tx_visa_settle = str(uuid4())
    tx_giro_settle = str(uuid4())
    unclassified = [
        {
            "id": tx_pp_lh,
            "account_id": acct_pp,
            "account_alias": "PayPal",
            "booked_at": datetime(2026, 1, 11, tzinfo=UTC),
            "amount": Decimal("-1234.50"),
            "currency": "EUR",
            "counterparty_name": "Deutsche Lufthansa AG",
            "description": "Deutsche Lufthansa AG",
        },
        {
            "id": tx_visa_lh,
            "account_id": acct_visa,
            "account_alias": "Comdirect Visa",
            "booked_at": datetime(2026, 1, 13, tzinfo=UTC),
            "value_date": date(2026, 1, 11),
            "amount": Decimal("-1234.50"),
            "currency": "EUR",
            "counterparty_name": "LUFTHANSA ABC123",
            "description": "LUFTHANSA ABC123",
        },
        {
            "id": tx_visa_settle,
            "account_id": acct_visa,
            "account_alias": "Comdirect Visa",
            "booked_at": datetime(2022, 9, 30, tzinfo=UTC),
            "amount": Decimal("102.00"),
            "currency": "EUR",
            "counterparty_name": "",
            "description": "SUMME MONATSABRECHNUNG VISA",
        },
        {
            "id": tx_giro_settle,
            "account_id": acct_giro,
            "account_alias": "Comdirect Giro",
            "booked_at": datetime(2022, 10, 6, tzinfo=UTC),
            "amount": Decimal("-102.00"),
            "currency": "EUR",
            "counterparty_name": "comdirect",
            "description": "SUMME MONATSABRECHNUNG VISA",
        },
    ]
    plan = build_static_match_plan(
        unclassified_txs=unclassified,
        all_paypal_outflows=[unclassified[0]],
        accounts=accounts,
        rules=[],
        stages=["transfers", "paypal_passthrough"],
    )
    by_id = {str(item.tx_id): item.allocations[0] for item in plan.items}
    assert by_id[tx_visa_lh].flow_type == FlowType.TRANSFER_INTERNAL
    assert tx_pp_lh not in by_id  # real PayPal Lufthansa row preserved
    assert by_id[tx_giro_settle].flow_type == FlowType.TRANSFER_INTERNAL
    assert by_id[tx_giro_settle].transfer_group_id == by_id[tx_visa_settle].transfer_group_id
