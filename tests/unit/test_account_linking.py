"""Unit tests for multi-source account linking, merge suggestions, and cross-source dedup."""

from __future__ import annotations

from datetime import UTC, date, datetime
from decimal import Decimal

from app.ledger.account_linking import (
    extract_card_last4,
    find_cross_source_duplicate,
    normalize_iban,
    normalize_institution_family,
    suggest_account_merges,
)


def test_iban_card_and_institution_normalization() -> None:
    assert normalize_iban("de89 3704 0044 0532 0130 00") == "DE89370400440532013000"
    assert normalize_iban("not-an-iban") is None
    assert normalize_iban("eb:7c8ff123") is None

    assert (
        extract_card_last4(
            explicit_last4=None,
            external_id="comdirect:visa:9184",
            alias="comdirect Visa-Karte 9184",
            account_type="credit_card",
        )
        == "9184"
    )
    assert (
        extract_card_last4(
            explicit_last4="4930********1234",
            external_id="x",
            alias="Card",
            account_type="credit_card",
        )
        == "1234"
    )
    assert (
        extract_card_last4(
            explicit_last4=None,
            external_id="eb:1234",
            alias="Giro (1234)",
            account_type="checking",
        )
        is None
    )

    assert normalize_institution_family("Deutsche Kreditbank AG") == "dkb"
    assert normalize_institution_family("DKB") == "dkb"
    assert normalize_institution_family("Comdirect Bank") == "comdirect"


def test_cross_source_duplicate_matching_respects_multiset_and_same_provider() -> None:
    existing = [
        {
            "booked_at": datetime(2026, 5, 2, tzinfo=UTC),
            "value_date": date(2026, 5, 1),
            "amount": Decimal("-4.50"),
            "currency": "EUR",
            "counterparty_name": "Bakery Alpha",
            "description": "Card payment",
            "source_provider": "enable_banking",
        },
        {
            "booked_at": datetime(2026, 5, 2, tzinfo=UTC),
            "value_date": date(2026, 5, 1),
            "amount": Decimal("-4.50"),
            "currency": "EUR",
            "counterparty_name": "Coffee Beta",
            "description": "Card payment",
            "source_provider": "enable_banking",
        },
    ]
    consumed: set[int] = set()

    # Same provider (enable_banking) MUST NOT be dropped as cross-source duplicate
    same_prov = {
        "booked_at": datetime(2026, 5, 2, tzinfo=UTC),
        "value_date": date(2026, 5, 1),
        "amount": Decimal("-4.50"),
        "currency": "EUR",
        "counterparty_name": "Bakery Alpha",
        "description": "Second coffee",
        "source_provider": "enable_banking",
    }
    assert find_cross_source_duplicate(same_prov, existing, consumed_indices=consumed) is None

    # FinTS reports same two charges 1 day earlier -> 1-to-1 match with token tiebreak
    fints_1 = {
        "booked_at": datetime(2026, 5, 1, tzinfo=UTC),
        "value_date": date(2026, 5, 1),
        "amount": Decimal("-4.50"),
        "currency": "EUR",
        "counterparty_name": "Coffee Beta",
        "description": "VISA",
        "source_provider": "fints",
    }
    idx1 = find_cross_source_duplicate(fints_1, existing, consumed_indices=consumed)
    assert idx1 == 1
    consumed.add(idx1)

    fints_2 = {
        "booked_at": datetime(2026, 5, 1, tzinfo=UTC),
        "value_date": date(2026, 5, 1),
        "amount": Decimal("-4.50"),
        "currency": "EUR",
        "counterparty_name": "Bakery Alpha",
        "description": "VISA",
        "source_provider": "fints",
    }
    idx2 = find_cross_source_duplicate(fints_2, existing, consumed_indices=consumed)
    assert idx2 == 0
    consumed.add(idx2)

    # A 3rd identical charge from FinTS has no unconsumed match left -> NOT dropped!
    assert find_cross_source_duplicate(fints_2, existing, consumed_indices=consumed) is None


def test_suggest_account_merges_detects_suffix_and_replaced_cards() -> None:
    accounts = [
        {
            "id": "a1",
            "provider": "enable_banking",
            "institution_name": "DKB",
            "alias": "DKB Girokonto (9876)",
            "account_type": "checking",
            "currency": "EUR",
            "is_tracked": True,
            "tx_count": 500,
            "merged_card_last4s": [],
            "sources": [{"provider": "enable_banking", "iban": None, "card_last4": None}],
        },
        {
            "id": "a2",
            "provider": "fints",
            "institution_name": "Deutsche Kreditbank",
            "alias": "DKB Giro (9876)",
            "account_type": "checking",
            "currency": "EUR",
            "is_tracked": True,
            "tx_count": 20,
            "merged_card_last4s": [],
            "sources": [
                {"provider": "fints", "iban": "DE89370400440532019876", "card_last4": None}
            ],
        },
        {
            "id": "c1",
            "provider": "comdirect",
            "institution_name": "comdirect",
            "alias": "comdirect Visa 1111",
            "account_type": "credit_card",
            "currency": "EUR",
            "is_tracked": True,
            "tx_count": 100,
            "merged_card_last4s": [],
            "sources": [{"provider": "comdirect", "iban": None, "card_last4": "1111"}],
        },
        {
            "id": "c2",
            "provider": "comdirect",
            "institution_name": "comdirect",
            "alias": "comdirect Visa 2222",
            "account_type": "credit_card",
            "currency": "EUR",
            "is_tracked": True,
            "tx_count": 10,
            "merged_card_last4s": [],
            "sources": [{"provider": "comdirect", "iban": None, "card_last4": "2222"}],
        },
    ]
    sugs = suggest_account_merges(accounts)
    assert len(sugs) == 2
    by_pair = {(s["source_id"], s["target_id"]): s["reason"] for s in sugs}
    # Higher tx_count account is recommended as the target!
    assert ("a2", "a1") in by_pair
    assert ("c2", "c1") in by_pair
