"""Pydantic domain schemas and strict Decimal accounting invariants."""

from __future__ import annotations

import hashlib
import json
from datetime import date, datetime
from decimal import Decimal
from enum import StrEnum
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field, StringConstraints, field_validator, model_validator

CurrencyCode = Annotated[str, StringConstraints(min_length=3, max_length=3, to_upper=True)]
ClassifiedFilter = Literal["unclassified", "classified", "all"]

_MAX_MONEY_ABS = Decimal("99999999999999.9999")
_MAX_METADATA_JSON_BYTES = 8192


def _validate_metadata_size(value: dict[str, Any]) -> dict[str, Any]:
    encoded = json.dumps(value, separators=(",", ":"), default=str).encode("utf-8")
    if len(encoded) > _MAX_METADATA_JSON_BYTES:
        raise ValueError(f"metadata JSON exceeds maximum size of {_MAX_METADATA_JSON_BYTES} bytes")
    return value


class AccountType(StrEnum):
    CHECKING = "checking"
    SAVINGS = "savings"
    CREDIT_CARD = "credit_card"
    PAYMENT = "payment"
    BROKERAGE = "brokerage"
    UNTRACKED_OWN = "untracked_own"


class FlowType(StrEnum):
    EXPENSE = "expense"
    INCOME = "income"
    TRANSFER_INTERNAL = "transfer_internal"
    TRANSFER_OWN_UNTRACKED = "transfer_own_untracked"
    INVESTMENT_FLOW = "investment_flow"
    REFUND_OFFSET = "refund_offset"
    FEE_TAX = "fee_tax"
    ADJUSTMENT = "adjustment"


class TransactionStatus(StrEnum):
    BOOKED = "booked"
    PENDING = "pending"


class BrokerageEventType(StrEnum):
    BUY = "buy"
    SELL = "sell"
    DIVIDEND = "dividend"
    DISTRIBUTION = "distribution"
    INTEREST = "interest"
    VORABPAUSCHALE = "vorabpauschale"
    TAX_ADJUSTMENT = "tax_adjustment"
    SPLIT = "split"
    SPINOFF = "spinoff"
    MERGER = "merger"
    TRANSFER_IN = "transfer_in"
    TRANSFER_OUT = "transfer_out"
    FEE = "fee"
    FX_CONVERSION = "fx_conversion"


class BrokerageTaxType(StrEnum):
    WITHHOLDING_TAX = "withholding_tax"
    CAPITAL_GAINS_TAX = "capital_gains_tax"
    SOLIDARITY_SURCHARGE = "solidarity_surcharge"
    CHURCH_TAX = "church_tax"
    VORABPAUSCHALE_TAX = "vorabpauschale_tax"
    TAX_REFUND = "tax_refund"
    EXEMPTION_USED = "exemption_used"
    LOSS_POOL_DELTA = "loss_pool_delta"


class AuthState(StrEnum):
    NOT_CONFIGURED = "not_configured"
    OK = "ok"
    EXPIRING_SOON = "expiring_soon"
    AUTH_REQUIRED = "auth_required"


class AuthStatus(BaseModel):
    provider: str
    account_label: str = "default"
    state: AuthState
    valid_until: datetime | None = None
    days_remaining: int | None = None
    message: str = ""


class CanonicalAccount(BaseModel):
    provider: str
    institution_name: str
    institution_country: str | None = None
    external_id: str
    alias: str
    account_type: AccountType
    currency: CurrencyCode
    iban: str | None = None
    card_last4: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class CanonicalTransaction(BaseModel):
    provider: str
    account_external_id: str
    booked_at: datetime
    value_date: date | None = None
    amount: Decimal
    currency: CurrencyCode
    status: TransactionStatus = TransactionStatus.BOOKED
    counterparty_name: str | None = None
    counterparty_iban: str | None = None
    description: str = ""
    merchant_raw: str | None = None
    dedup_key: str
    raw_external_id: str
    raw_payload: dict[str, Any] = Field(default_factory=dict)


class BalanceSnapshot(BaseModel):
    captured_at: datetime
    account_external_id: str
    balance: Decimal
    available_balance: Decimal | None = None
    currency: CurrencyCode
    source: str


class PositionSnapshot(BaseModel):
    captured_at: datetime
    account_external_id: str
    security_key: str
    isin: str | None = None
    wkn: str | None = None
    ticker: str | None = None
    name: str
    quantity: Decimal
    unit_price: Decimal | None = None
    market_value: Decimal | None = None
    cost_basis: Decimal | None = None
    currency: CurrencyCode
    source: str


class CanonicalTaxLine(BaseModel):
    tax_type: BrokerageTaxType
    jurisdiction: Annotated[str, StringConstraints(min_length=2, max_length=2, to_upper=True)]
    amount: Decimal
    currency: CurrencyCode
    taxable_base: Decimal | None = None
    rate: Decimal | None = None
    teilfreistellung_rate: Decimal | None = None


class CanonicalBrokerageEvent(BaseModel):
    provider: str
    account_external_id: str
    event_type: BrokerageEventType
    isin: str | None = None
    wkn: str | None = None
    ticker: str | None = None
    name: str | None = None
    quantity: Decimal | None = None
    unit_price: Decimal | None = None
    gross_amount: Decimal | None = None
    net_amount: Decimal | None = None
    fees: Decimal | None = None
    trade_currency: CurrencyCode | None = None
    settlement_currency: CurrencyCode = "EUR"
    fx_rate: Decimal | None = None
    trade_date: date
    settlement_date: date | None = None
    tax_year: int
    realized_gain_loss: Decimal | None = None
    dedup_key: str
    raw_external_id: str
    source_doc_key: str | None = None
    tax_lines: list[CanonicalTaxLine] = Field(default_factory=list)
    raw_payload: dict[str, Any] = Field(default_factory=dict)


def quantize_money(value: Decimal) -> Decimal:
    """Reject non-finite values, oversized magnitudes, and >4 decimal places."""
    if not value.is_finite():
        raise ValueError("Monetary amount must be finite")
    if abs(value) > _MAX_MONEY_ABS:
        raise ValueError("Monetary amount exceeds NUMERIC(18,4) range")
    exp = value.as_tuple().exponent
    if isinstance(exp, int) and exp < -4:
        raise ValueError("Monetary amount may have at most 4 decimal places")
    return value.quantize(Decimal("0.0001"))


class AllocationInput(BaseModel):
    amount: Decimal
    flow_type: FlowType
    category_id: UUID | None = None
    category_slug: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9_\-]{0,99}$")
    trip_id: UUID | None = None
    trip_slug: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9_\-]{0,99}$")
    transfer_group_id: UUID | None = None
    counterparty_account_id: UUID | None = None
    tags: list[str] = Field(default_factory=list, max_length=25)
    note: str | None = Field(default=None, max_length=1000)
    evidence_keys: list[str] = Field(default_factory=list, max_length=20)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("amount")
    @classmethod
    def _check_amount(cls, value: Decimal) -> Decimal:
        return quantize_money(value)

    @field_validator("tags")
    @classmethod
    def _normalize_tags(cls, values: list[str]) -> list[str]:
        seen: list[str] = []
        for raw in values:
            cleaned = raw.strip().lower()
            if len(cleaned) > 64:
                raise ValueError("Each tag must be at most 64 characters")
            if cleaned and cleaned not in seen:
                seen.append(cleaned)
        return seen

    @field_validator("evidence_keys")
    @classmethod
    def _check_evidence_keys(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for raw in values:
            key = raw.strip()
            if len(key) > 160:
                raise ValueError("Each evidence_key must be at most 160 characters")
            if key:
                cleaned.append(key)
        return cleaned

    @field_validator("metadata")
    @classmethod
    def _check_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _validate_metadata_size(value)


class ClassifyItemInput(BaseModel):
    tx_id: UUID
    allocations: list[AllocationInput] = Field(min_length=1, max_length=50)


class ClassifyBatchRequest(BaseModel):
    batch_reason: str = Field(min_length=1, max_length=500)
    dry_run: bool = False
    items: list[ClassifyItemInput] = Field(min_length=1, max_length=500)


class LinkTransferRequest(BaseModel):
    tx_id_a: UUID
    tx_id_b: UUID
    fee_tx_id: UUID | None = None
    note: str | None = Field(default=None, max_length=500)
    dry_run: bool = False


class CategoryUpsertRequest(BaseModel):
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9_\-]{0,99}$")
    name: str = Field(min_length=1, max_length=120)
    parent_id: UUID | None = None
    default_flow_type: FlowType | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    dry_run: bool = False

    @field_validator("metadata")
    @classmethod
    def _check_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _validate_metadata_size(value)


class CategoryMoveRequest(BaseModel):
    new_parent_id: UUID | None = None
    dry_run: bool = False


class UntrackedAccountUpsertRequest(BaseModel):
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9_\-]{0,99}$")
    name: str = Field(min_length=1, max_length=120)
    currency: CurrencyCode = "EUR"
    metadata: dict[str, Any] = Field(default_factory=dict)
    dry_run: bool = False

    @field_validator("metadata")
    @classmethod
    def _check_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _validate_metadata_size(value)


class TripUpsertRequest(BaseModel):
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9_\-]{0,99}$")
    name: str = Field(min_length=1, max_length=160)
    start_date: date
    end_date: date
    destination: str = Field(default="", max_length=120)
    country: str = Field(default="", max_length=80)
    region: str = Field(default="", max_length=80)
    trip_type: str = Field(default="", max_length=64)
    travelers_count: int = Field(default=1, ge=1, le=50)
    tags: list[str] = Field(default_factory=list, max_length=25)
    notes: str = Field(default="", max_length=2000)
    metadata: dict[str, Any] = Field(default_factory=dict)
    dry_run: bool = False

    @field_validator("trip_type")
    @classmethod
    def _norm_trip_type(cls, value: str) -> str:
        return value.strip().lower()

    @field_validator("destination", "country", "region", "notes")
    @classmethod
    def _strip_text(cls, value: str) -> str:
        return value.strip()

    @field_validator("tags")
    @classmethod
    def _normalize_trip_tags(cls, values: list[str]) -> list[str]:
        seen: list[str] = []
        for raw in values:
            cleaned = raw.strip().lower()
            if len(cleaned) > 64:
                raise ValueError("Each tag must be at most 64 characters")
            if cleaned and cleaned not in seen:
                seen.append(cleaned)
        return seen

    @field_validator("metadata")
    @classmethod
    def _check_trip_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _validate_metadata_size(value)

    @model_validator(mode="after")
    def _check_dates(self) -> TripUpsertRequest:
        if self.end_date < self.start_date:
            raise ValueError("end_date must be on or after start_date")
        return self


RuleDirection = Literal["any", "in", "out"]
StaticStage = Literal[
    "transfers",
    "paypal_passthrough",
    "fx_wires",
    "refunds",
    "amazon_evidence",
    "rules",
]


def _validate_safe_regex(pattern: str | None) -> str | None:
    if pattern is None:
        return None
    cleaned = pattern.strip()
    if not cleaned:
        return None
    if len(cleaned) > 600:
        raise ValueError("Regex pattern must be at most 600 characters")
    import re

    try:
        re.compile(cleaned, re.IGNORECASE)
    except re.error as exc:
        raise ValueError(f"Invalid regex pattern: {exc}") from exc
    return cleaned


class ClassificationRuleUpsertRequest(BaseModel):
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9_\-]{0,99}$")
    name: str = Field(min_length=1, max_length=160)
    priority: int = Field(default=100, ge=1, le=10000)
    enabled: bool = True
    is_builtin: bool = False
    account_id: UUID | None = None
    provider: str | None = Field(default=None, max_length=64)
    account_type: AccountType | None = None
    direction: RuleDirection = "any"
    currency: CurrencyCode | None = None
    min_amount: Decimal | None = Field(default=None, ge=Decimal("0"))
    max_amount: Decimal | None = Field(default=None, ge=Decimal("0"))
    counterparty_regex: str | None = Field(default=None, max_length=600)
    description_regex: str | None = Field(default=None, max_length=600)
    full_text_regex: str | None = Field(default=None, max_length=600)
    flow_type: FlowType
    category_id: UUID | None = None
    category_slug: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9_\-]{0,99}$")
    tags: list[str] = Field(default_factory=list, max_length=25)
    note: str | None = Field(default=None, max_length=500)
    dry_run: bool = False

    @field_validator("provider")
    @classmethod
    def _clean_provider(cls, value: str | None) -> str | None:
        if value is None:
            return None
        c = value.strip().lower()
        return c or None

    @field_validator("counterparty_regex", "description_regex", "full_text_regex")
    @classmethod
    def _check_regex(cls, value: str | None) -> str | None:
        return _validate_safe_regex(value)

    @field_validator("min_amount", "max_amount")
    @classmethod
    def _check_bounds(cls, value: Decimal | None) -> Decimal | None:
        return quantize_money(value) if value is not None else None

    @field_validator("tags")
    @classmethod
    def _normalize_rule_tags(cls, values: list[str]) -> list[str]:
        seen: list[str] = []
        for raw in values:
            cleaned = raw.strip().lower()
            if len(cleaned) > 64:
                raise ValueError("Each tag must be at most 64 characters")
            if cleaned and cleaned not in seen:
                seen.append(cleaned)
        return seen

    @model_validator(mode="after")
    def _check_matcher_and_bounds(self) -> ClassificationRuleUpsertRequest:
        if (
            self.min_amount is not None
            and self.max_amount is not None
            and self.max_amount < self.min_amount
        ):
            raise ValueError("max_amount must be >= min_amount")
        if not any(
            [
                self.counterparty_regex,
                self.description_regex,
                self.full_text_regex,
                self.account_id,
                self.provider,
            ]
        ):
            raise ValueError(
                "Rule must specify at least one match condition (regex, account_id, or provider)"
            )
        return self


def _default_static_stages() -> list[StaticStage]:
    return ["transfers", "paypal_passthrough", "fx_wires", "refunds", "amazon_evidence", "rules"]


class StaticMatchRunRequest(BaseModel):
    stages: list[StaticStage] = Field(
        default_factory=_default_static_stages,
        min_length=1,
    )
    days_window: int = Field(default=5, ge=1, le=14)
    dry_run: bool = True
    include_starter_rules: bool = False
    overwrite_agent: bool = False
    sample_limit: int = Field(default=25, ge=1, le=100)


class ListTransactionsQuery(BaseModel):
    classified: ClassifiedFilter = "unclassified"
    since: datetime | None = None
    until: datetime | None = None
    account_id: UUID | None = None
    flow_type: FlowType | None = None
    category_id: UUID | None = None
    trip_id: UUID | None = None
    include_descendants: bool = True
    tag: str | None = Field(default=None, max_length=64)
    search: str | None = Field(default=None, max_length=200)
    limit: int = Field(default=100, ge=1, le=500)
    offset: int = Field(default=0, ge=0, le=100_000)

    @field_validator("since", "until", mode="before")
    @classmethod
    def _coerce_plain_date(cls, value: Any) -> Any:
        if isinstance(value, str) and len(value.strip()) == 10 and value.strip()[4] == "-":
            return f"{value.strip()}T00:00:00+00:00"
        return value


class ListBrokerageEventsQuery(BaseModel):
    account_id: UUID | None = None
    event_type: BrokerageEventType | None = None
    tax_year: int | None = Field(default=None, ge=1990, le=2100)
    isin: str | None = Field(default=None, max_length=20)
    limit: int = Field(default=100, ge=1, le=500)
    offset: int = Field(default=0, ge=0, le=100_000)


class TransferCandidatesQuery(BaseModel):
    days_window: int = Field(default=5, ge=1, le=30)
    amount_tolerance: Decimal = Field(default=Decimal("0.02"), ge=Decimal("0"))

    @field_validator("amount_tolerance")
    @classmethod
    def _check_tolerance(cls, value: Decimal) -> Decimal:
        return quantize_money(value)


class EvidenceSearchRequest(BaseModel):
    keywords: list[str] = Field(default_factory=list, max_length=5)
    days_before: int = Field(default=7, ge=0, le=14)
    days_after: int = Field(default=7, ge=0, le=14)
    max_per_account: int = Field(default=6, ge=1, le=10)

    @field_validator("keywords")
    @classmethod
    def _check_keywords(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for kw in values:
            s = kw.strip()
            if len(s) > 40:
                raise ValueError("Each search keyword must be at most 40 characters")
            if s:
                cleaned.append(s)
        return cleaned


def validate_allocation_sum(tx_amount: Decimal, allocations: list[AllocationInput]) -> None:
    """Enforce exact Decimal equality between a transaction amount and its split allocations."""
    if not allocations:
        raise ValueError("At least one allocation is required")
    total = sum((quantize_money(a.amount) for a in allocations), Decimal("0.0000"))
    expected = quantize_money(tx_amount)
    if total != expected:
        raise ValueError(
            f"Allocation sum mismatch: sum({total}) != transaction amount ({expected})"
        )


def validate_transfer_pair(
    amount_a: Decimal,
    currency_a: str,
    amount_b: Decimal,
    currency_b: str,
    fee_amount: Decimal | None = None,
) -> None:
    """Validate paired opposite-sign transfer legs and optional standalone negative fee debit."""
    qa = quantize_money(amount_a)
    qb = quantize_money(amount_b)
    if (qa > 0 and qb > 0) or (qa < 0 and qb < 0) or qa == 0 or qb == 0:
        raise ValueError(f"Transfer legs must be non-zero with opposite signs ({qa}, {qb})")

    if fee_amount is not None:
        qf = quantize_money(fee_amount)
        if qf >= Decimal("0.0000"):
            raise ValueError(f"Separate fee transaction must be a negative outflow (got {qf})")

    if currency_a.upper() == currency_b.upper():
        net = qa + qb
        if net != Decimal("0.0000"):
            raise ValueError(
                f"Same-currency transfer legs do not reconcile to zero: net={net} {currency_a}"
            )


def compute_tx_dedup_key(
    provider: str,
    account_external_id: str,
    provider_tx_id: str | None,
    booked_date: str,
    amount: Decimal,
    currency: str,
    description: str,
    counterparty: str | None = None,
) -> str:
    """Build a stable, deterministic deduplication key for a canonical transaction."""
    if provider_tx_id and provider_tx_id.strip():
        return f"{provider}:id:{provider_tx_id.strip()}"
    canonical = "|".join(
        [
            provider.strip().lower(),
            account_external_id.strip().upper(),
            booked_date.strip(),
            str(quantize_money(amount)),
            currency.strip().upper(),
            (counterparty or "").strip().lower(),
            " ".join(description.split()).lower(),
        ]
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]
    return f"{provider}:hash:{digest}"
