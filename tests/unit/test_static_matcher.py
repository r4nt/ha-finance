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
        "rules": 3,
    }
    # Visa pair linked via shared transfer_group_id
    assert by_id[tx_visa_out].flow_type == FlowType.TRANSFER_INTERNAL
    assert by_id[tx_visa_out].transfer_group_id == by_id[tx_visa_in].transfer_group_id
    # PayPal bank leg -> transfer_internal; real PayPal tx -> expense via starter rule
    assert by_id[tx_pp_bank].flow_type == FlowType.TRANSFER_INTERNAL
    assert by_id[tx_pp_real].flow_type == FlowType.EXPENSE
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


def test_paypal_inner_merchant_extractor_and_unclassified_aggregation() -> None:
    from app.ledger.discovery import (
        aggregate_unclassified_counterparties,
        extract_effective_counterparty,
        is_opaque_merchant,
    )

    # DKB Visa Debit wrapper
    assert extract_effective_counterparty(
        "PAYPAL..STREAMING.COM/4029357733", None, "VISA Debitkartenumsatz"
    ) == ("STREAMING.COM", True)

    # Comdirect Visa wrapper with phone & trailing counter (and hyphenated phone numbers)
    assert extract_effective_counterparty(
        "PAYPAL ACMEWIDGETS 35314369001 007", None, "PAYPAL ACMEWIDGETS 35314369001 007"
    ) == ("ACMEWIDGETS", True)
    assert extract_effective_counterparty(
        "PAYPAL STREAMING.COM 402-935-7733400", None, "PAYPAL STREAMING.COM 402-935-7733400"
    ) == ("STREAMING.COM", True)

    # PayPal deferred-payment wrapper ('Später zahlen') stays opaque even after unwrapping
    cp_bnpl, unwrapped_bnpl = extract_effective_counterparty(
        "PAYPAL..SPAETER.ZAHLEN/35314369001", None, "VISA Debitkartenumsatz"
    )
    assert (cp_bnpl, unwrapped_bnpl) == ("SPAETER.ZAHLEN", True)
    assert is_opaque_merchant(cp_bnpl) is True

    # SEPA Direct Debit wrapper with 27-char wrap splits in BOTH copies -> healed deterministically!
    assert extract_effective_counterparty(
        "PayPal Europe S.a.r.l. et Cie S.C.A",
        None,
        "1012345678/PP.8268.PP/. Acme Tech nologies, Inc, Ihr Einkauf bei Acm e Technologies, Inc "
        "End-to-End-Ref.: 1012345678 CORE / Mandatsref.: ABC123",
    ) == ("Acme Technologies, Inc", True)

    # SEPA wrap inside separator ('Ihr Ei nkauf bei') + semicolon artifact ('Streaming.; com')
    assert extract_effective_counterparty(
        "PayPal Europe S.a.r.l. et Cie S.C.A",
        None,
        "1012345678/PP.8268.PP/. Streaming.; com, Ihr Ei nkauf bei Streaming.com "
        "Lastschrift / Belastung",
    ) == ("Streaming.com", True)

    # Bare / empty PayPal memo & PayPal self-wrapper stay un-unwrapped and opaque
    cp_empty, unwrapped_empty = extract_effective_counterparty(
        "PayPal Europe S.a.r.l. et Cie S.C.A",
        None,
        "1012345678/PP.3389.PP/. , Ihr Einkauf bei",
    )
    assert unwrapped_empty is False
    assert is_opaque_merchant(cp_empty) is True

    cp_self, unwrapped_self = extract_effective_counterparty(
        "PayPal (Europe) S.a r.l. et Cie, S. C.A.",
        None,
        "1012345678 PP.8268.PP . PayPal ( Europe) S.a r.l. et Cie, SCA, "
        "Ihr E inkauf bei PayPal (Europe) S.a r.l. et Cie, SCA",
    )
    assert unwrapped_self is False
    assert is_opaque_merchant(cp_self) is True

    # Aggregation merges DKB Visa + Comdirect SEPA PayPal-wrapped rows for same merchant,
    # marks single-purpose merchant non-opaque, and keeps PayPal-wrapped Amazon opaque!
    rows = [
        {
            "booked_at": datetime(2026, 1, 10, tzinfo=UTC),
            "amount": Decimal("-19.99"),
            "currency": "EUR",
            "counterparty_name": "PAYPAL..STREAMING.COM/4029357733",
            "merchant_raw": None,
            "description": "VISA Debitkartenumsatz",
            "has_evidence": False,
        },
        {
            "booked_at": datetime(2026, 2, 10, tzinfo=UTC),
            "amount": Decimal("-19.99"),
            "currency": "EUR",
            "counterparty_name": "PayPal Europe S.a.r.l. et Cie S.C.A",
            "merchant_raw": None,
            "description": (
                "1012345678/PP.8268.PP/. Streaming.; com, Ihr Einkauf bei Streaming.com "
                "Lastschrift / Belastung"
            ),
            "has_evidence": False,
        },
        {
            "booked_at": datetime(2026, 1, 12, tzinfo=UTC),
            "amount": Decimal("-45.00"),
            "currency": "EUR",
            "counterparty_name": "PAYPAL..AMAZON.DE/35314369001",
            "merchant_raw": None,
            "description": "VISA Debitkartenumsatz",
            "has_evidence": True,
        },
        {
            "booked_at": datetime(2026, 2, 12, tzinfo=UTC),
            "amount": Decimal("-55.00"),
            "currency": "EUR",
            "counterparty_name": "PAYPAL..AMAZON.DE/35314369001",
            "merchant_raw": None,
            "description": "VISA Debitkartenumsatz",
            "has_evidence": False,
        },
    ]
    grouped = aggregate_unclassified_counterparties(rows, limit=20, min_count=2)
    by_name = {g["counterparty"].lower(): g for g in grouped}
    assert by_name["streaming.com"]["tx_count"] == 2
    assert by_name["streaming.com"]["paypal_wrapped_count"] == 2
    assert by_name["streaming.com"]["is_opaque_hint"] is False
    assert by_name["amazon.de"]["tx_count"] == 2
    assert by_name["amazon.de"]["paypal_wrapped_count"] == 2
    assert by_name["amazon.de"]["is_opaque_hint"] is True


def test_static_matcher_same_account_refunds_and_false_positive_guards() -> None:
    acct_giro = str(uuid4())
    accounts = [
        {
            "id": acct_giro,
            "alias": "Main Giro",
            "provider": "enable_banking",
            "institution_name": "Main Bank",
            "account_type": "checking",
            "currency": "EUR",
        }
    ]

    # 1. Exact 1-to-1 PayPal-unwrapped inner merchant refund -> MUST MATCH
    tx_pp_out = str(uuid4())
    tx_pp_in = str(uuid4())
    # 2. Exact 1-to-1 Amazon Order ID refund -> MUST MATCH
    tx_amz_out = str(uuid4())
    tx_amz_in = str(uuid4())
    # 3. Same-day bank Storno reversal -> MUST MATCH
    tx_storno_out = str(uuid4())
    tx_storno_in = str(uuid4())
    # 4. Invoice-ref duplicate payment refund -> MUST MATCH
    tx_inv_out = str(uuid4())
    tx_inv_in = str(uuid4())
    # 5. Unambiguous 2-to-1 split refund from same travel operator -> MUST MATCH
    tx_split_out = str(uuid4())
    tx_split_in1 = str(uuid4())
    tx_split_in2 = str(uuid4())
    # 6. False positive A: PayPal DIFFERENT inner merchants -> MUST REJECT
    tx_fp_pp_out = str(uuid4())
    tx_fp_pp_in = str(uuid4())
    # 7. False positive B: Amazon DIFFERENT order IDs -> MUST REJECT
    tx_fp_amz_out = str(uuid4())
    tx_fp_amz_in = str(uuid4())
    # 8. False positive C: Doctor bill vs Health Insurance reimbursement -> MUST REJECT
    tx_fp_doc_out = str(uuid4())
    tx_fp_ins_in = str(uuid4())
    # 9. False positive D: Credit BEFORE debit -> MUST REJECT
    tx_fp_rev_in = str(uuid4())
    tx_fp_rev_out = str(uuid4())
    # 10. False positive E: Two different people sharing a surname -> MUST REJECT
    tx_fp_fam_out = str(uuid4())
    tx_fp_fam_in = str(uuid4())

    unclassified = [
        # 1. PayPal inner-merchant match
        {
            "id": tx_pp_out,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 3, 1, tzinfo=UTC),
            "amount": Decimal("-299.00"),
            "currency": "EUR",
            "counterparty_name": "PayPal Europe S.a.r.l. et Cie S.C.A",
            "description": "1012345678/PP.8268.PP/. AcmeBoutique, Ihr Einkauf bei AcmeBoutique",
        },
        {
            "id": tx_pp_in,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 3, 15, tzinfo=UTC),
            "amount": Decimal("299.00"),
            "currency": "EUR",
            "counterparty_name": "PayPal Europe S.a.r.l. et Cie S.C.A",
            "description": (
                ". AcmeBoutique, Ihr Einkauf bei AcmeBoutique ABBUCHUNG VOM PAYPAL-KONTO"
            ),
        },
        # 2. Amazon Order ID match
        {
            "id": tx_amz_out,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 4, 1, tzinfo=UTC),
            "amount": Decimal("-499.00"),
            "currency": "EUR",
            "counterparty_name": "AMAZON PAYMENTS EUROPE S.C.A.",
            "description": "301-1111111-2222222 AMZN Mktp DE",
        },
        {
            "id": tx_amz_in,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 4, 25, tzinfo=UTC),
            "amount": Decimal("499.00"),
            "currency": "EUR",
            "counterparty_name": "AMAZON PAYMENTS EUROPE S.C.A.",
            "description": "301-1111111-2222222 AMZN Mktp DE Refund",
        },
        # 3. Bank Storno reversal
        {
            "id": tx_storno_out,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 5, 2, tzinfo=UTC),
            "amount": Decimal("-265.50"),
            "currency": "EUR",
            "counterparty_name": "Contractor Alpha",
            "description": "RechnungNr RE-2026-0042",
        },
        {
            "id": tx_storno_in,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 5, 2, tzinfo=UTC),
            "amount": Decimal("265.50"),
            "currency": "EUR",
            "counterparty_name": None,
            "description": "Storno Echtzeitüberweisung RechnungNr RE-2026-0042",
        },
        # 4. Shared invoice ref + duplicate payment cue
        {
            "id": tx_inv_out,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 5, 10, tzinfo=UTC),
            "amount": Decimal("-180.00"),
            "currency": "EUR",
            "counterparty_name": "Clinic West",
            "description": "ReNr CLINIC-99120",
        },
        {
            "id": tx_inv_in,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 5, 20, tzinfo=UTC),
            "amount": Decimal("180.00"),
            "currency": "EUR",
            "counterparty_name": "Dr. Example",
            "description": "CLINIC-99120 doppelt bezahlt",
        },
        # 5. Unambiguous 2-to-1 split refund
        {
            "id": tx_split_out,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 6, 1, tzinfo=UTC),
            "amount": Decimal("-1000.00"),
            "currency": "EUR",
            "counterparty_name": "Alpine Travel GmbH",
            "description": "Booking 998877",
        },
        {
            "id": tx_split_in1,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 6, 10, tzinfo=UTC),
            "amount": Decimal("620.00"),
            "currency": "EUR",
            "counterparty_name": "Alpine Travel GmbH",
            "description": "Partial refund flight",
        },
        {
            "id": tx_split_in2,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 6, 12, tzinfo=UTC),
            "amount": Decimal("380.00"),
            "currency": "EUR",
            "counterparty_name": "Alpine Travel GmbH",
            "description": "Partial refund hotel",
        },
        # 6. FP: PayPal different inner merchants
        {
            "id": tx_fp_pp_out,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 7, 1, tzinfo=UTC),
            "amount": Decimal("-395.89"),
            "currency": "EUR",
            "counterparty_name": "PayPal Europe S.a.r.l. et Cie S.C.A",
            "description": "1012345678 PP.8268.PP . AlphaTech AG, Ihr Einkauf bei AlphaTech AG",
        },
        {
            "id": tx_fp_pp_in,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 7, 5, tzinfo=UTC),
            "amount": Decimal("395.89"),
            "currency": "EUR",
            "counterparty_name": "PayPal Europe S.a.r.l. et Cie S.C.A",
            "description": ". BetaStore GmbH, Ihr Einkauf bei BetaStore GmbH ABBUCHUNG VOM PAYPAL",
        },
        # 7. FP: Amazon different order IDs
        {
            "id": tx_fp_amz_out,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 7, 10, tzinfo=UTC),
            "amount": Decimal("-59.99"),
            "currency": "EUR",
            "counterparty_name": "AMAZON PAYMENTS EUROPE S.C.A.",
            "description": "301-1111111-3333333 AMZN Mktp DE",
        },
        {
            "id": tx_fp_amz_in,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 7, 14, tzinfo=UTC),
            "amount": Decimal("59.99"),
            "currency": "EUR",
            "counterparty_name": "AMAZON PAYMENTS EUROPE S.C.A.",
            "description": "301-9999999-8888888 AMZN Mktp DE",
        },
        # 8. Option 4A: Medical bill -> Private Health Insurance (PKV) reimbursement (SEPA-wrapped)
        {
            "id": tx_fp_doc_out,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 8, 1, tzinfo=UTC),
            "amount": Decimal("-337.30"),
            "currency": "EUR",
            "counterparty_name": "Medical Billing Factoring GmbH",
            "description": "ReNr MED-10020",
        },
        {
            "id": tx_fp_ins_in,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 8, 10, tzinfo=UTC),
            "amount": Decimal("337.30"),
            "currency": "EUR",
            "counterparty_name": "PRIVATE KRANKEN 12.345/999 LEISTUN",
            "description": "GSABRECHNUNG VOM 09.08.2026",
        },
        # 9. FP: Credit booked BEFORE debit
        {
            "id": tx_fp_rev_in,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 9, 1, tzinfo=UTC),
            "amount": Decimal("88.00"),
            "currency": "EUR",
            "counterparty_name": "Nordic Apparel GmbH",
            "description": "Credit",
        },
        {
            "id": tx_fp_rev_out,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 9, 5, tzinfo=UTC),
            "amount": Decimal("-88.00"),
            "currency": "EUR",
            "counterparty_name": "Nordic Apparel GmbH",
            "description": "Purchase",
        },
        # 10. FP: Different people sharing a surname (e.g. family gift vs transfer)
        {
            "id": tx_fp_fam_out,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 12, 1, tzinfo=UTC),
            "amount": Decimal("-1500.00"),
            "currency": "EUR",
            "counterparty_name": "Alice Exampleton",
            "description": "Private transfer",
        },
        {
            "id": tx_fp_fam_in,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 12, 20, tzinfo=UTC),
            "amount": Decimal("1500.00"),
            "currency": "EUR",
            "counterparty_name": "Bob Exampleton Happy Holidays",
            "description": "Holiday gift",
        },
    ]

    cat_health_med = uuid4()
    plan = build_static_match_plan(
        unclassified_txs=unclassified,
        all_paypal_outflows=[],
        accounts=accounts,
        rules=[],
        stages=["refunds"],
        category_ids_by_slug={"health_medical": cat_health_med},
    )
    by_id = {str(item.tx_id): item.allocations[0] for item in plan.items}

    # 4 exact 1-to-1 refunds (8) + 1 split 2-to-1 (3) + 1 PKV 4A pair (2) = 13 txs
    assert plan.stage_counts == {"refunds": 13}
    for out_id, in_id in [
        (tx_pp_out, tx_pp_in),
        (tx_amz_out, tx_amz_in),
        (tx_storno_out, tx_storno_in),
        (tx_inv_out, tx_inv_in),
    ]:
        assert by_id[out_id].flow_type == FlowType.REFUND_OFFSET
        assert by_id[in_id].flow_type == FlowType.REFUND_OFFSET
        assert by_id[out_id].transfer_group_id == by_id[in_id].transfer_group_id

    assert by_id[tx_split_out].flow_type == FlowType.REFUND_OFFSET
    assert (
        by_id[tx_split_out].transfer_group_id
        == by_id[tx_split_in1].transfer_group_id
        == by_id[tx_split_in2].transfer_group_id
    )

    # Option 4A: Medical bill = EXPENSE, PKV reimbursement = REFUND_OFFSET, same category & group
    assert by_id[tx_fp_doc_out].flow_type == FlowType.EXPENSE
    assert by_id[tx_fp_ins_in].flow_type == FlowType.REFUND_OFFSET
    assert by_id[tx_fp_doc_out].category_id == cat_health_med
    assert by_id[tx_fp_ins_in].category_id == cat_health_med
    assert by_id[tx_fp_doc_out].transfer_group_id == by_id[tx_fp_ins_in].transfer_group_id

    # All false positives MUST remain unclassified!
    for fp_id in [
        tx_fp_pp_out,
        tx_fp_pp_in,
        tx_fp_amz_out,
        tx_fp_amz_in,
        tx_fp_rev_in,
        tx_fp_rev_out,
        tx_fp_fam_out,
        tx_fp_fam_in,
    ]:
        assert fp_id not in by_id


def test_bidirectional_paypal_passthrough_amazon_evidence_and_sepa_healed_rules() -> None:
    acct_giro = str(uuid4())
    acct_visa = str(uuid4())
    acct_pp = str(uuid4())
    accounts = [
        {
            "id": acct_giro,
            "alias": "Main Giro",
            "provider": "enable_banking",
            "institution_name": "Main Bank",
            "account_type": "checking",
            "currency": "EUR",
        },
        {
            "id": acct_visa,
            "alias": "Main Visa",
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

    cat_groceries = uuid4()
    cat_shopping = uuid4()
    cat_subs = uuid4()
    cat_trades = uuid4()
    cats = {
        "groceries_household": cat_groceries,
        "shopping": cat_shopping,
        "subscriptions_digital": cat_subs,
        "investments_trades": cat_trades,
    }

    # 1. Bidirectional PayPal refund pass-through (+250 on PayPal AND +250 on Visa)
    tx_pp_refund = str(uuid4())
    tx_visa_refund = str(uuid4())
    # 2. Amazon single-item shipment email (plus multi-item order email -> must pick shipment!)
    tx_amz_single = str(uuid4())
    # 3. Amazon multi-item shipment ONLY -> MUST stay unclassified for LLM!
    tx_amz_multi = str(uuid4())
    # 4. Amazon digital Prime Video email -> subscriptions_digital
    tx_amz_prime = str(uuid4())
    # 5. Amazon Order-ID disambiguation across 2 conflicting single-item emails
    tx_amz_disambig = str(uuid4())
    # 6. SEPA-wrapped PayPal debit with 27-char wrap split ('Knuspr .de') -> everyday starter rule
    tx_sepa_groceries = str(uuid4())
    # 7. Trade Republic Limit-Buy-Order & IPO Zuteilung -> securities trades starter rule
    tx_tr_limit = str(uuid4())
    tx_tr_ipo = str(uuid4())

    unclassified = [
        {
            "id": tx_pp_refund,
            "account_id": acct_pp,
            "account_alias": "PayPal",
            "booked_at": datetime(2026, 3, 8, tzinfo=UTC),
            "amount": Decimal("250.00"),
            "currency": "EUR",
            "counterparty_name": "TRAVELPORT.DE",
            "description": "Refund",
        },
        {
            "id": tx_visa_refund,
            "account_id": acct_visa,
            "account_alias": "Main Visa",
            "booked_at": datetime(2026, 3, 9, tzinfo=UTC),
            "amount": Decimal("250.00"),
            "currency": "EUR",
            "counterparty_name": "PAYPAL TRAVELPORT.COM",
            "description": "PAYPAL TRAVELPORT.COM",
        },
        {
            "id": tx_amz_single,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 11, 24, tzinfo=UTC),
            "amount": Decimal("-14.33"),
            "currency": "EUR",
            "counterparty_name": "AMAZON EU S.A R.L.",
            "description": "304-1111111-2222222 Amazon.de",
        },
        {
            "id": tx_amz_multi,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 11, 24, tzinfo=UTC),
            "amount": Decimal("-42.49"),
            "currency": "EUR",
            "counterparty_name": "AMAZON EU S.A R.L.",
            "description": "304-3333333-4444444 Amazon.de",
        },
        {
            "id": tx_amz_prime,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 10, 27, tzinfo=UTC),
            "amount": Decimal("-6.99"),
            "currency": "EUR",
            "counterparty_name": "AMAZON DIGITAL",
            "description": "AMZN Digital DE",
        },
        {
            "id": tx_amz_disambig,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 11, 6, tzinfo=UTC),
            "amount": Decimal("-10.99"),
            "currency": "EUR",
            "counterparty_name": "AMAZON PAYMENTS EUROPE S.C.A.",
            "description": "304-5555555-6666666 AMZN Mktp DE",
        },
        {
            "id": tx_sepa_groceries,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 5, 1, tzinfo=UTC),
            "amount": Decimal("-89.40"),
            "currency": "EUR",
            "counterparty_name": "PayPal Europe S.a.r.l. et Cie S.C.A",
            "description": (
                "1012345678/PP.8268.PP/. Knuspr .; de, Ihr Einkauf bei Knuspr .de End-to-End-Ref."
            ),
        },
        {
            "id": tx_tr_limit,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 5, 2, tzinfo=UTC),
            "amount": Decimal("-5000.00"),
            "currency": "EUR",
            "counterparty_name": "Global ETF EUR",
            "description": "Global ETF EUR — Limit-Buy-Order",
        },
        {
            "id": tx_tr_ipo,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 5, 3, tzinfo=UTC),
            "amount": Decimal("-300.00"),
            "currency": "EUR",
            "counterparty_name": "Tech Corp",
            "description": "Tech Corp — IPO Zuteilung",
        },
    ]

    evidence_by_tx_id = {
        tx_amz_single: [
            {
                "evidence_key": "gmail:ev1",
                "subject": "Bestellt: „USB-C Ladegerät“ und 1 mehr Artikel",
                "snippet": "",
                "text_body": "",
            },
            {
                "evidence_key": "gmail:ev2",
                "subject": "Versendet: „Bio Espresso Crema Bohnen 1kg...“",
                "snippet": "",
                "text_body": "",
            },
        ],
        tx_amz_multi: [
            {
                "evidence_key": "gmail:ev3",
                "subject": "Versendet: „Vitamin D3 Tropfen...“ und 2 weitere Artikel",
                "snippet": "",
                "text_body": "",
            },
        ],
        tx_amz_prime: [
            {
                "evidence_key": "gmail:ev4",
                "subject": "Du hast Beispiel-Kanal bei Prime Video gebucht",
                "snippet": "",
                "text_body": "",
            },
        ],
        tx_amz_disambig: [
            {
                "evidence_key": "gmail:ev5",
                "subject": "Versendet: „Trockenkehrtücher 50er Pack...“",
                "snippet": "Bestellung 304-5555555-6666666",
                "text_body": "",
            },
            {
                "evidence_key": "gmail:ev6",
                "subject": "Versendet: „LEGO Stadt Feuerwehr...“",
                "snippet": "Bestellung 304-9999999-0000000",
                "text_body": "",
            },
        ],
    }

    rules = [
        {
            **r,
            "enabled": True,
            "category_id": cats.get(str(r.get("category_slug") or "")),
        }
        for r in STARTER_RULES
    ]
    plan = build_static_match_plan(
        unclassified_txs=unclassified,
        all_paypal_outflows=[unclassified[0]],
        accounts=accounts,
        rules=rules,
        stages=["paypal_passthrough", "amazon_evidence", "rules"],
        category_ids_by_slug=cats,
        evidence_by_tx_id=evidence_by_tx_id,
    )
    by_id = {str(item.tx_id): item.allocations[0] for item in plan.items}

    # 1. Bidirectional PayPal refund pass-through deduplicated on Visa, preserved on PayPal
    assert by_id[tx_visa_refund].flow_type == FlowType.TRANSFER_INTERNAL
    assert "paypal_refund_passthrough" in by_id[tx_visa_refund].tags
    assert tx_pp_refund not in by_id

    # 2-5. Amazon single-item receipts matched, multi-item rejected, Order-ID disambiguated
    assert by_id[tx_amz_single].category_id == cat_groceries
    assert by_id[tx_amz_single].evidence_keys == ["gmail:ev2"]
    assert "Bio Espresso Crema" in (by_id[tx_amz_single].note or "")
    assert tx_amz_multi not in by_id  # multi-item shipment stays unclassified!
    assert by_id[tx_amz_prime].category_id == cat_subs
    assert by_id[tx_amz_disambig].category_id == cat_groceries
    assert by_id[tx_amz_disambig].evidence_keys == ["gmail:ev5"]

    # 6-7. SEPA-wrapped PayPal groceries & TR Limit-Buy/IPO matched by starter rules
    assert by_id[tx_sepa_groceries].category_id == cat_groceries
    assert by_id[tx_tr_limit].category_id == cat_trades
    assert by_id[tx_tr_ipo].category_id == cat_trades


def test_pkv_two_bill_bundle_catchall_rule_and_starter_roundout() -> None:
    acct_giro = str(uuid4())
    accounts = [
        {
            "id": acct_giro,
            "alias": "Main Giro",
            "provider": "enable_banking",
            "institution_name": "Main Bank",
            "account_type": "checking",
            "currency": "EUR",
        }
    ]
    cat_med = uuid4()
    cat_pets = uuid4()
    cat_cult = uuid4()
    cat_util = uuid4()
    cats = {
        "health_medical": cat_med,
        "pets": cat_pets,
        "entertainment_culture": cat_cult,
        "housing_utilities": cat_util,
    }

    tx_b1 = str(uuid4())
    tx_b2 = str(uuid4())
    tx_pkv_bundle = str(uuid4())
    tx_pkv_partial = str(uuid4())
    tx_zooplus = str(uuid4())
    tx_books = str(uuid4())
    tx_energy = str(uuid4())

    unclassified = [
        # 2-bill PKV bundle: 120.50 + 84.30 == 204.80
        {
            "id": tx_b1,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 2, 1, tzinfo=UTC),
            "amount": Decimal("-120.50"),
            "currency": "EUR",
            "counterparty_name": "Dr. Example One",
            "description": "ReNr 101",
        },
        {
            "id": tx_b2,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 2, 5, tzinfo=UTC),
            "amount": Decimal("-84.30"),
            "currency": "EUR",
            "counterparty_name": "Labor Example",
            "description": "ReNr 202",
        },
        {
            "id": tx_pkv_bundle,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 2, 20, tzinfo=UTC),
            "amount": Decimal("204.80"),
            "currency": "EUR",
            "counterparty_name": "PRIVATE KRANKEN LEISTUN",
            "description": "GSABRECHNUNG VOM 19.02.2026",
        },
        # Partial 80% PKV reimbursement (no matching outflow sum) -> catch-all rule
        {
            "id": tx_pkv_partial,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 3, 15, tzinfo=UTC),
            "amount": Decimal("76.12"),
            "currency": "EUR",
            "counterparty_name": "PRIVATE KRANKEN LEISTUN",
            "description": "GSABRECHNUNG VOM 14.03.2026",
        },
        # Starter round-out: Pets, Books/Culture, Energy
        {
            "id": tx_zooplus,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 3, 1, tzinfo=UTC),
            "amount": Decimal("-59.90"),
            "currency": "EUR",
            "counterparty_name": "PAYPAL..ZOOPLUS.SE/35314369001",
            "description": "VISA Debitkartenumsatz",
        },
        {
            "id": tx_books,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 3, 2, tzinfo=UTC),
            "amount": Decimal("-24.50"),
            "currency": "EUR",
            "counterparty_name": "Buchhandlung Mitte GmbH",
            "description": "Books",
        },
        {
            "id": tx_energy,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 3, 3, tzinfo=UTC),
            "amount": Decimal("-145.00"),
            "currency": "EUR",
            "counterparty_name": "Octopus Energy Germany GmbH",
            "description": "Abschlag Strom",
        },
    ]

    rules = [
        {**r, "enabled": True, "category_id": cats.get(str(r.get("category_slug") or ""))}
        for r in STARTER_RULES
    ]
    plan = build_static_match_plan(
        unclassified_txs=unclassified,
        all_paypal_outflows=[],
        accounts=accounts,
        rules=rules,
        stages=["refunds", "rules"],
        category_ids_by_slug=cats,
    )
    by_id = {str(item.tx_id): item.allocations[0] for item in plan.items}

    # 2-bill PKV bundle linked under health_medical
    assert by_id[tx_b1].flow_type == FlowType.EXPENSE
    assert by_id[tx_b2].flow_type == FlowType.EXPENSE
    assert by_id[tx_pkv_bundle].flow_type == FlowType.REFUND_OFFSET
    assert (
        by_id[tx_b1].transfer_group_id
        == by_id[tx_b2].transfer_group_id
        == by_id[tx_pkv_bundle].transfer_group_id
    )
    assert by_id[tx_pkv_bundle].category_id == cat_med

    # Unmatched partial PKV reimbursement -> refund_offset under health_medical
    assert by_id[tx_pkv_partial].flow_type == FlowType.REFUND_OFFSET
    assert by_id[tx_pkv_partial].category_id == cat_med

    # Starter round-out categories
    assert by_id[tx_zooplus].category_id == cat_pets
    assert by_id[tx_books].category_id == cat_cult
    assert by_id[tx_energy].category_id == cat_util


@pytest.mark.asyncio
async def test_amazon_order_id_batch_query_and_backfill(tmp_path) -> None:
    from app.evidence.kv_store import EvidenceKVStore
    from app.evidence.matcher import EvidenceService, build_amazon_order_batch_query

    q = build_amazon_order_batch_query(
        ["304-1111111-2222222", "bad-injection; OR from:boss", "304-1111111-2222222"]
    )
    assert q == '("304-1111111-2222222") -category:promotions -category:social'
    with pytest.raises(ValueError, match="valid Amazon Order ID"):
        build_amazon_order_batch_query(["not-an-order-id"])

    class _StubGmail:
        def list_account_aliases(self) -> list[str]:
            return ["primary"]

        async def search_and_fetch(
            self,
            *,
            account_alias: str,
            query: str,
            max_results: int = 6,
            skip_keys: set[str] | None = None,
            per_msg_pause: float = 0.0,
        ) -> list[dict[str, object]]:
            return [
                {
                    "evidence_key": "gmail:primary:m1",
                    "source_type": "gmail_receipt",
                    "account_alias": account_alias,
                    "subject": "Versendet: „Bio Espresso Crema“",
                    "snippet": "Bestellung 304-1111111-2222222",
                    "text_body": "Order 304-1111111-2222222",
                },
                {
                    "evidence_key": "gmail:primary:m2",
                    "source_type": "gmail_receipt",
                    "account_alias": account_alias,
                    "subject": "Unrelated email",
                    "snippet": "Order 999-9999999-9999999",
                    "text_body": "",
                },
            ]

    kv = EvidenceKVStore(tmp_path / "ev.sqlite")
    svc = EvidenceService(_StubGmail(), kv)  # type: ignore[arg-type]
    tx1, tx2, tx3 = uuid4(), uuid4(), uuid4()
    res = await svc.backfill_amazon_orders(
        {
            "304-1111111-2222222": [tx1, tx2],  # split shipment sharing 1 order ID
            "305-3333333-4444444": [tx3],
        },
        chunk_size=8,
        pause_seconds=0.0,
    )
    assert res["orders_scanned"] == 2
    assert res["matched_orders"] == 1
    assert len(res["matched_links"]) == 2
    assert {(tid, k) for tid, k, _ in res["matched_links"]} == {
        (tx1, "gmail:primary:m1"),
        (tx2, "gmail:primary:m1"),
    }
    assert len(svc.get_evidence_items(["gmail:primary:m1"])) == 1


def test_overwrite_agent_preserves_trips_drops_noops_and_upgrades_evidence() -> None:
    acct_giro = str(uuid4())
    acct_pp = str(uuid4())
    accounts = [
        {
            "id": acct_giro,
            "alias": "Main Giro",
            "provider": "enable_banking",
            "institution_name": "Main Bank",
            "account_type": "checking",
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

    cat_groceries = uuid4()
    cat_shopping = uuid4()
    cat_dining = uuid4()
    trip_alps = uuid4()

    tx_amz_upgrade = str(uuid4())
    tx_amz_same_cat_new_ev = str(uuid4())
    tx_rule_upgrade_trip = str(uuid4())
    tx_rule_protect_vac = str(uuid4())
    tx_rule_noop = str(uuid4())
    tx_pp_bank_drop_trip = str(uuid4())
    tx_pp_real = str(uuid4())

    unclassified = [
        {
            "id": tx_amz_upgrade,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 6, 1, tzinfo=UTC),
            "amount": Decimal("-24.90"),
            "currency": "EUR",
            "counterparty_name": "AMAZON PAYMENTS EUROPE",
            "description": "304-1111111-2222222",
        },
        {
            "id": tx_amz_same_cat_new_ev,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 6, 2, tzinfo=UTC),
            "amount": Decimal("-18.50"),
            "currency": "EUR",
            "counterparty_name": "AMAZON PAYMENTS EUROPE",
            "description": "304-3333333-4444444",
        },
        {
            "id": tx_rule_upgrade_trip,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 6, 3, tzinfo=UTC),
            "amount": Decimal("-42.00"),
            "currency": "EUR",
            "counterparty_name": "Alpine Bistro",
            "description": "Card payment",
        },
        {
            "id": tx_rule_protect_vac,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 6, 3, tzinfo=UTC),
            "amount": Decimal("-55.00"),
            "currency": "EUR",
            "counterparty_name": "Alpine Bistro",
            "description": "Dinner",
        },
        {
            "id": tx_rule_noop,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 6, 4, tzinfo=UTC),
            "amount": Decimal("-15.00"),
            "currency": "EUR",
            "counterparty_name": "Alpine Bistro",
            "description": "Lunch",
        },
        {
            "id": tx_pp_bank_drop_trip,
            "account_id": acct_giro,
            "account_alias": "Main Giro",
            "booked_at": datetime(2026, 6, 5, tzinfo=UTC),
            "amount": Decimal("-30.00"),
            "currency": "EUR",
            "counterparty_name": "PayPal Europe S.a.r.l.",
            "description": "PP.1234.PP",
        },
    ]

    pp_outflows = [
        {
            "id": tx_pp_real,
            "account_id": acct_pp,
            "account_alias": "PayPal",
            "booked_at": datetime(2026, 6, 4, tzinfo=UTC),
            "amount": Decimal("-30.00"),
            "currency": "EUR",
            "counterparty_name": "Cafe Example",
            "description": "Coffee",
        }
    ]

    rules = [
        {
            "slug": "rule_bistro",
            "name": "Alpine Bistro",
            "priority": 50,
            "enabled": True,
            "direction": "out",
            "counterparty_regex": r"Alpine Bistro",
            "flow_type": "expense",
            "category_id": cat_dining,
            "tags": ["bistro"],
        }
    ]

    evidence_by_tx_id = {
        tx_amz_upgrade: [
            {
                "evidence_key": "amazon_csv:304-1111111-2222222",
                "source_type": "amazon_order_csv",
                "subject": "Amazon Order CSV: „Bio Espresso Kaffeebohnen 1kg“",
                "text_body": (
                    "Amazon Order ID : 304-1111111-2222222\n1. 1x Bio Espresso Kaffeebohnen 1kg"
                ),
            }
        ],
        tx_amz_same_cat_new_ev: [
            {
                "evidence_key": "amazon_csv:304-3333333-4444444",
                "source_type": "amazon_order_csv",
                "subject": "Amazon Order CSV: „Bio Filterkaffee Gemahlen 500g“",
                "text_body": (
                    "Amazon Order ID : 304-3333333-4444444\n1. 1x Bio Filterkaffee Gemahlen 500g"
                ),
            }
        ],
    }

    existing_agent = {
        tx_amz_upgrade: {
            "flow_type": "expense",
            "category_id": cat_shopping,
            "category_label": "Shopping",
            "trip_id": None,
            "alloc_count": 1,
            "has_evidence_keys": False,
        },
        tx_amz_same_cat_new_ev: {
            "flow_type": "expense",
            "category_id": cat_groceries,
            "category_label": "Groceries",
            "trip_id": None,
            "alloc_count": 1,
            "has_evidence_keys": False,
        },
        tx_rule_upgrade_trip: {
            "flow_type": "expense",
            "category_id": cat_shopping,
            "category_slug": "shopping",
            "category_label": "Shopping",
            "trip_id": trip_alps,
            "alloc_count": 1,
            "has_evidence_keys": False,
        },
        tx_rule_protect_vac: {
            "flow_type": "expense",
            "category_id": uuid4(),
            "category_slug": "vacation_food",
            "category_label": "Food & Dining",
            "trip_id": trip_alps,
            "alloc_count": 1,
            "has_evidence_keys": False,
        },
        tx_rule_noop: {
            "flow_type": "expense",
            "category_id": cat_dining,
            "category_label": "Dining",
            "trip_id": None,
            "alloc_count": 1,
            "has_evidence_keys": False,
        },
        tx_pp_bank_drop_trip: {
            "flow_type": "expense",
            "category_id": cat_dining,
            "category_label": "Dining",
            "trip_id": trip_alps,
            "alloc_count": 1,
            "has_evidence_keys": False,
        },
    }

    plan = build_static_match_plan(
        unclassified_txs=unclassified,
        all_paypal_outflows=pp_outflows,
        accounts=accounts,
        rules=rules,
        stages=["paypal_passthrough", "amazon_evidence", "rules"],
        category_ids_by_slug={"groceries_household": cat_groceries},
        evidence_by_tx_id=evidence_by_tx_id,
        existing_agent_by_tx_id=existing_agent,
    )
    by_id = {str(it.tx_id): it.allocations[0] for it in plan.items}

    # 4 upgrades kept; pure no-op and vacation-specific expense both protected/dropped!
    assert plan.overwritten_agent_count == 4
    assert tx_rule_noop not in by_id
    assert tx_rule_protect_vac not in by_id
    assert plan.stage_counts == {"paypal_passthrough": 1, "amazon_evidence": 2, "rules": 1}
    assert plan.rule_hit_counts == {"Alpine Bistro (rule_bistro)": 1}

    # Amazon receipt upgrades category AND attaches evidence_keys even when category matches
    assert by_id[tx_amz_upgrade].category_id == cat_groceries
    assert by_id[tx_amz_upgrade].evidence_keys == ["amazon_csv:304-1111111-2222222"]
    assert by_id[tx_amz_same_cat_new_ev].category_id == cat_groceries
    assert by_id[tx_amz_same_cat_new_ev].evidence_keys == ["amazon_csv:304-3333333-4444444"]

    # Upgraded expense preserves trip_id; internal transfer drops trip_id
    assert by_id[tx_rule_upgrade_trip].category_id == cat_dining
    assert by_id[tx_rule_upgrade_trip].trip_id == trip_alps
    assert by_id[tx_pp_bank_drop_trip].flow_type == FlowType.TRANSFER_INTERNAL
    assert by_id[tx_pp_bank_drop_trip].trip_id is None

    # Samples annotated with [Replaces LLM: ...] and dropped no-op excluded
    rule_samples = plan.samples_by_stage["rules"]
    assert len(rule_samples) == 1
    assert rule_samples[0]["tx_id"] == tx_rule_upgrade_trip
    assert rule_samples[0]["reason"].startswith("[Replaces LLM: Shopping]")
