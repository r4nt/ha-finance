"""Unit tests for Decimal accounting invariants, transfer checks, and dedup keys."""

from __future__ import annotations

from decimal import Decimal

import pytest
from pydantic import ValidationError

from app.domain.models import (
    AccountType,
    AllocationInput,
    CanonicalAccount,
    FlowType,
    compute_tx_dedup_key,
    validate_allocation_sum,
    validate_transfer_pair,
)


def test_validate_allocation_sum_exact_splits() -> None:
    tx_amt = Decimal("-89.99")
    splits = [
        AllocationInput(amount=Decimal("-50.00"), flow_type=FlowType.EXPENSE, tags=["Household"]),
        AllocationInput(amount=Decimal("-39.99"), flow_type=FlowType.EXPENSE, tags=["electronics"]),
    ]
    validate_allocation_sum(tx_amt, splits)
    assert splits[0].tags == ["household"]


def test_allocation_rejects_excess_decimals_and_huge_exponents() -> None:
    """Regression test (SEC-12 / REL-13): prevent rounding drift and 1e1000 crashes."""
    with pytest.raises(ValidationError, match="at most 4 decimal places"):
        AllocationInput(amount=Decimal("-0.50005"), flow_type=FlowType.EXPENSE)

    with pytest.raises(ValidationError, match="NUMERIC\\(18,4\\)"):
        AllocationInput(amount=Decimal("1e1000"), flow_type=FlowType.EXPENSE)

    with pytest.raises(ValidationError):
        AllocationInput(amount=Decimal("NaN"), flow_type=FlowType.EXPENSE)


def test_validate_allocation_sum_rejects_mismatch() -> None:
    tx_amt = Decimal("-89.99")
    bad_splits = [
        AllocationInput(amount=Decimal("-50.00"), flow_type=FlowType.EXPENSE),
        AllocationInput(amount=Decimal("-39.98"), flow_type=FlowType.EXPENSE),
    ]
    with pytest.raises(ValueError, match="Allocation sum mismatch"):
        validate_allocation_sum(tx_amt, bad_splits)


def test_validate_transfer_pair_rules_with_negative_fees() -> None:
    """Regression test (REL-4): fee transactions are negative outflows; legs still reconcile."""
    validate_transfer_pair(Decimal("-500.00"), "EUR", Decimal("500.00"), "EUR")
    validate_transfer_pair(
        Decimal("-500.00"), "EUR", Decimal("500.00"), "EUR", fee_amount=Decimal("-5.00")
    )
    validate_transfer_pair(
        Decimal("-1000.00"), "EUR", Decimal("1085.20"), "USD", fee_amount=Decimal("-12.50")
    )

    with pytest.raises(ValueError, match="negative outflow"):
        validate_transfer_pair(
            Decimal("-500.00"), "EUR", Decimal("500.00"), "EUR", fee_amount=Decimal("5.00")
        )

    with pytest.raises(ValueError, match="reconcile to zero"):
        validate_transfer_pair(Decimal("-500.00"), "EUR", Decimal("499.00"), "EUR")

    with pytest.raises(ValueError, match="opposite signs"):
        validate_transfer_pair(Decimal("-100.00"), "EUR", Decimal("-100.00"), "EUR")


def test_currency_code_normalizes_to_upper() -> None:
    acct = CanonicalAccount(
        provider="enable_banking",
        institution_name="DKB",
        external_id="DE89370400440532013000",
        alias="Giro",
        account_type=AccountType.CHECKING,
        currency="eur",
    )
    assert acct.currency == "EUR"


def test_compute_tx_dedup_key_deterministic() -> None:
    k1 = compute_tx_dedup_key(
        provider="enable_banking",
        account_external_id="DE89370400440532013000",
        provider_tx_id=None,
        booked_date="2026-12-20",
        amount=Decimal("-19.99"),
        currency="EUR",
        description="  AMZN Mktp DE*1234  ",
        counterparty="Amazon EU",
    )
    k2 = compute_tx_dedup_key(
        provider="enable_banking",
        account_external_id="de89370400440532013000",
        provider_tx_id=None,
        booked_date="2026-12-20",
        amount=Decimal("-19.9900"),
        currency="eur",
        description="AMZN Mktp DE*1234",
        counterparty="amazon eu",
    )
    assert k1 == k2

    k_id = compute_tx_dedup_key(
        provider="enable_banking",
        account_external_id="DE89370400440532013000",
        provider_tx_id="REF-999",
        booked_date="2026-12-20",
        amount=Decimal("-19.99"),
        currency="EUR",
        description="AMZN",
    )
    assert k_id == "enable_banking:id:REF-999"
