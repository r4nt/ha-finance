"""Banking4 (.sub) account matching, overlap verification, and safe historical merge."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from decimal import Decimal
from typing import Any

from app.connectors.banking4.sub_reader import Banking4Account, Banking4Booking
from app.domain.models import AccountType, CanonicalAccount, CanonicalTransaction, quantize_money

_BIC_INSTITUTION_HINTS: dict[str, tuple[str, ...]] = {
    "COBADEHD": ("comdirect",),
    "COBADE": ("comdirect", "commerzbank"),
    "BYLADEM1001": ("dkb", "deutsche kreditbank"),
    "BYLADE": ("dkb", "deutsche kreditbank", "sparkasse"),
    "TRBKDE": ("trade republic",),
    "INGDDE": ("ing",),
    "PPLXLU": ("paypal",),
    "BIWBDE": ("flatex",),
    "BMWBDE": ("bmw bank",),
}
# Public German Bankleitzahlen (BLZ, embedded at IBAN[4:12] for DE IBANs) -> institution name
_GERMAN_BLZ_NAMES: dict[str, str] = {
    "20041111": "comdirect",
    "20041133": "comdirect",
    "20041144": "comdirect",
    "20041155": "comdirect",
    "20041166": "comdirect",
    "20041177": "comdirect",
    "12030000": "DKB",
    "50010517": "ING",
    "10012345": "Trade Republic",
    "10130800": "flatex",
    "70220200": "BMW Bank",
    "70011110": "BMW Bank",
    "50050201": "1822direkt",
    "70150000": "Stadtsparkasse München",
    "70250150": "Kreissparkasse München",
    "70020270": "HypoVereinsbank",
    "70020001": "HypoVereinsbank",
    "10011001": "N26",
    "76030080": "Consorsbank",
    "50010060": "Postbank",
    "70010080": "Postbank",
    "10010010": "Postbank",
    "50070010": "Deutsche Bank",
    "70070010": "Deutsche Bank",
    "70070024": "Deutsche Bank",
    "20070024": "Deutsche Bank",
    "50040000": "Commerzbank",
    "70040041": "Commerzbank",
    "37040044": "Commerzbank",
    "70090500": "Sparda-Bank",
    "76090500": "Sparda-Bank Nürnberg",
    "20130600": "Barclays",
    "20120700": "Hanseatic Bank",
    "50010700": "Bank of Scotland",
    "50021120": "C24 Bank",
    "50210900": "C24 Bank",
    "30020900": "TARGOBANK",
    "76026000": "Norisbank",
    "10077777": "Norisbank",
    "10010111": "Solaris",
}
_BIC_DISPLAY_NAMES: tuple[tuple[str, str], ...] = (
    ("COBADEHD", "comdirect"),
    ("COBADE", "Commerzbank"),
    ("BYLADEM1001", "DKB"),
    ("INGDDE", "ING"),
    ("TRBKDE", "Trade Republic"),
    ("BIWBDE", "flatex"),
    ("BMWBDE", "BMW Bank"),
    ("PPLXLU", "PayPal"),
    ("SSKMDE", "Stadtsparkasse München"),
    ("BYLADE", "Sparkasse"),
    ("SOLADE", "Sparkasse"),
    ("HELADE", "Sparkasse"),
    ("MALADE", "Sparkasse"),
    ("WELADE", "Sparkasse"),
    ("BELADE", "Berliner Sparkasse"),
    ("HASPDE", "Haspa"),
    ("DEUTDE", "Deutsche Bank"),
    ("HYVEDE", "HypoVereinsbank"),
    ("PBNKDE", "Postbank"),
    ("NTSBDE", "N26"),
    ("CSDBDE", "Consorsbank"),
    ("GENODE", "Volksbank / Raiffeisen"),
    ("BARCDE", "Barclays"),
    ("HSTBDE", "Hanseatic Bank"),
    ("CMCIDEDD", "TARGOBANK"),
)
_KIND_DISPLAY_NAMES: dict[str, str] = {
    "bank": "Girokonto",
    "cash": "Cash",
    "credit_card": "Credit Card",
    "paypal": "PayPal",
    "portfolio": "Depot",
    "asset": "Savings",
    "crypto": "Crypto",
}
# Public 6-digit German card issuer BIN/IIN prefixes -> bank name (for IBAN-less credit cards)
_CARD_BIN_NAMES: dict[str, str] = {
    "426354": "comdirect",
    "414905": "1822direkt",
    "474843": "DKB",
    "493001": "DKB",
    "455623": "DKB",
}
# Banking4 PayPal pass-through funding & currency conversion legs (excluded by Enable Banking
# PayPal and redundant with the real bank/card debit on the funding account).
_PAYPAL_FUNDING_LABELS: frozenset[str] = frozenset(
    {
        "credit card",
        "bank account",
        "bank account (direct debit)",
        "bank account (instant)",
        "kreditkarte",
        "bankkonto",
        "bankkonto (lastschrift)",
        "lastschrift",
        "abbuchung von bankkonto",
        "abbuchung von kreditkarte",
    }
)
_PAYPAL_FX_LEG_RE = re.compile(
    r"^(?:(?:to|from)\s+(?:euro|u\.?s\.?\s*dollar|british\s+pound|swiss\s+franc|"
    r"canadian\s+dollar|australian\s+dollar|japanese\s+yen|polish\s+zloty|"
    r"swedish\s+krona|norwegian\s+krone|danish\s+krone|czech\s+koruna)|"
    r"(?:allgemeine\s+)?w[äa]hrungsumrechnung|general\s+currency\s+conversion|"
    r"currency\s+conversion)$",
    re.I,
)
_LAST4_RE = re.compile(r"(?:\(([A-Za-z0-9]{4})\)|(?:\*{2,}|[\s-])([0-9]{4})\b)")
_TOKEN_RE = re.compile(r"[a-z0-9]{3,}")
_KIND_TO_ACCOUNT_TYPE: dict[str, AccountType] = {
    "bank": AccountType.CHECKING,
    "cash": AccountType.CHECKING,
    "credit_card": AccountType.CREDIT_CARD,
    "paypal": AccountType.CHECKING,
    "portfolio": AccountType.BROKERAGE,
    "asset": AccountType.SAVINGS,
    "crypto": AccountType.BROKERAGE,
}


@dataclass(frozen=True, slots=True)
class ExistingTxView:
    booked_date: date
    value_date: date | None
    amount: Decimal
    currency: str
    counterparty_name: str
    description: str
    dedup_key: str


@dataclass(frozen=True, slots=True)
class UnmatchedTxSample:
    tx_date: date
    amount: Decimal
    currency: str
    counterparty: str
    description: str


@dataclass(slots=True)
class OverlapAnalysis:
    b4_account: Banking4Account
    b4_booked_count: int
    b4_pending_count: int
    b4_master_count: int
    b4_min_date: date | None
    b4_max_date: date | None
    target_account_id: str  # UUID str, "create_new", or "skip"
    target_label: str
    match_reason: str
    db_tx_count: int = 0
    db_min_date: date | None = None
    db_max_date: date | None = None
    status: str = "no_existing_data"
    # status values:
    #   "verified_exact"    - overlap exists, 100% of overlap items matched on both sides
    #   "verified_overlap"  - overlap exists, >=90% matched (or 0 B4-only unmatched)
    #   "overlap_mismatch"  - overlap exists, <90% matched (check mapping / missing items)
    #   "adjacent_no_gap"   - b4_max_date == db_min_date - 1 day (0-day gap, 0-day overlap)
    #   "gap_detected"      - missing window between b4_max_date and db_min_date!
    #   "no_existing_data"  - target account has no existing transactions yet (or new account)
    #   "no_b4_data"        - Banking4 account has 0 booked transactions
    gap_days: int = 0
    overlap_start: date | None = None
    overlap_end: date | None = None
    overlap_b4_count: int = 0
    overlap_db_count: int = 0
    overlap_matched_count: int = 0
    overlap_b4_sum: Decimal = Decimal("0.00")
    overlap_db_sum: Decimal = Decimal("0.00")
    overlap_b4_only: list[UnmatchedTxSample] = field(default_factory=list)
    overlap_db_only: list[UnmatchedTxSample] = field(default_factory=list)
    historical_to_import_count: int = 0
    historical_min_date: date | None = None
    historical_max_date: date | None = None
    already_imported_b4_count: int = 0
    # Internal indices (into b4_booked list) selected for safe merge
    historical_indices: list[int] = field(default_factory=list)
    overlap_unmatched_b4_indices: list[int] = field(default_factory=list)
    detected_bank: str = ""
    suggested_alias: str = ""
    sample_bookings: list[UnmatchedTxSample] = field(default_factory=list)


def _norm_iban(val: str | None) -> str:
    return "".join((val or "").split()).upper()


def resolve_bank_name_from_iban(iban: str | None) -> str:
    """Resolve a human-readable German bank name from a DE IBAN's embedded 8-digit BLZ."""
    norm = _norm_iban(iban)
    if len(norm) >= 12 and norm.startswith("DE") and norm[4:12].isdigit():
        return _GERMAN_BLZ_NAMES.get(norm[4:12], "")
    return ""


def _extract_blz(b4_acct: Banking4Account) -> str:
    iban = _norm_iban(b4_acct.iban)
    if len(iban) >= 12 and iban.startswith("DE") and iban[4:12].isdigit():
        return iban[4:12]
    bc = re.sub(r"\D+", "", b4_acct.bank_code or "")
    return bc if len(bc) == 8 else ""


def resolve_b4_institution(b4_acct: Banking4Account) -> str:
    """Resolve a human-readable bank/institution name from German BLZ (IBAN), BIC, or kind."""
    blz = _extract_blz(b4_acct)
    if blz and blz in _GERMAN_BLZ_NAMES:
        return _GERMAN_BLZ_NAMES[blz]
    bic = (b4_acct.bic or "").strip().upper()
    for prefix, label in _BIC_DISPLAY_NAMES:
        if bic.startswith(prefix):
            return label
    if b4_acct.kind_name == "paypal":
        return "PayPal"
    acct_digits = re.sub(r"\D+", "", b4_acct.account_number or "")
    if len(acct_digits) >= 6 and acct_digits[:6] in _CARD_BIN_NAMES:
        return _CARD_BIN_NAMES[acct_digits[:6]]
    # Fall back to scanning name/description for well-known bank keywords
    hay = f"{b4_acct.name} {b4_acct.description or ''}".lower()
    for kw, label in (
        ("comdirect", "comdirect"),
        ("dkb", "DKB"),
        ("trade republic", "Trade Republic"),
        ("flatex", "flatex"),
        ("bmw bank", "BMW Bank"),
        ("paypal", "PayPal"),
        ("ing-diba", "ING"),
        ("1822direkt", "1822direkt"),
        ("miles & more", "Miles & More"),
        ("american express", "American Express"),
        ("amex", "American Express"),
        ("barclay", "Barclays"),
        ("hanseatic", "Hanseatic Bank"),
        ("sparkasse", "Sparkasse"),
        ("deutsche bank", "Deutsche Bank"),
        ("commerzbank", "Commerzbank"),
        ("postbank", "Postbank"),
    ):
        if kw in hay:
            return label
    return ""


def _extract_acct_last4(b4_acct: Banking4Account) -> str:
    iban = _norm_iban(b4_acct.iban)
    if len(iban) >= 4:
        return iban[-4:]
    num = re.sub(r"[^A-Za-z0-9]", "", b4_acct.account_number or "")
    if len(num) >= 4:
        return num[-4:]
    return ""


def suggest_b4_account_alias(b4_acct: Banking4Account) -> str:
    """Build a clear, recognizable account alias from IBAN/BLZ, BIC, description, and last-4."""
    bank = resolve_b4_institution(b4_acct)
    raw_name = b4_acct.name.strip()
    desc = (b4_acct.description or "").strip()
    last4 = _extract_acct_last4(b4_acct)

    # Check if raw_name is just an account number / IBAN / cryptic placeholder
    digits_only = re.sub(r"[\s*xX_-]+", "", raw_name)
    is_numeric_name = bool(digits_only) and (
        digits_only.isdigit() or _norm_iban(raw_name) == _norm_iban(b4_acct.iban)
    )
    base_label = ""
    if desc and (is_numeric_name or len(raw_name) <= 4):
        base_label = desc
    elif not is_numeric_name:
        base_label = raw_name
    else:
        base_label = _KIND_DISPLAY_NAMES.get(b4_acct.kind_name, "Account")

    if bank and bank.lower() not in base_label.lower():
        label = f"{bank} {base_label}".strip()
    else:
        label = base_label or bank or f"Account {b4_acct.oid}"

    if last4 and last4.lower() not in label.lower():
        label = f"{label} ({last4})"
    return label[:120]


def _text_tokens(text: str) -> set[str]:
    return set(_TOKEN_RE.findall(text.lower()))


def _text_score(a: str, b: str) -> int:
    ta, tb = _text_tokens(a), _text_tokens(b)
    if not ta or not tb:
        return 0
    return len(ta & tb)


def make_b4_dedup_key(vault_guid: str, account_oid: int, booking_oid: int) -> str:
    short_guid = vault_guid.replace("-", "")[:12]
    return f"b4:{short_guid}:{account_oid}:{booking_oid}"


def make_b4_account_external_id(vault_guid: str, account_oid: int) -> str:
    short_guid = vault_guid.replace("-", "")[:12]
    return f"b4:{short_guid}:{account_oid}"


def suggest_target_account(
    b4_acct: Banking4Account,
    existing_accounts: list[dict[str, Any]],
    *,
    vault_guid: str = "",
) -> tuple[str, str, str]:
    """Return ``(target_id_or_skip, target_label, match_reason)`` for a Banking4 account."""
    # 0. Exact previous Banking4 vault+oid external_id match (covers IBAN-less re-uploads)
    if vault_guid:
        b4_ext_id = make_b4_account_external_id(vault_guid, b4_acct.oid)
        for ex in existing_accounts:
            if str(ex.get("external_id") or "") == b4_ext_id:
                return str(ex["id"]), str(ex["alias"]), "Previously imported Banking4 account"

    b4_iban = _norm_iban(b4_acct.iban)
    b4_last4 = _extract_acct_last4(b4_acct)
    b4_bank = resolve_b4_institution(b4_acct).lower()
    bic_upper = (b4_acct.bic or "").upper()
    inst_hints: tuple[str, ...] = ()
    for prefix, hints in _BIC_INSTITUTION_HINTS.items():
        if bic_upper.startswith(prefix):
            inst_hints = hints
            break
    if b4_bank and b4_bank not in inst_hints:
        inst_hints = (*inst_hints, b4_bank)
    b4_name_low = f"{b4_acct.name} {b4_acct.description or ''} {b4_bank}".lower()

    # 1. Exact IBAN match against external_id OR finance.account_sources.ibans
    if b4_iban:
        for ex in existing_accounts:
            src_ibans = [_norm_iban(x) for x in (ex.get("source_ibans") or ())]
            if _norm_iban(str(ex.get("external_id") or "")) == b4_iban or b4_iban in src_ibans:
                return str(ex["id"]), str(ex["alias"]), "Exact IBAN match"

    # 2. Last-4 digits match against account_sources.card_last4s or alias '(XXXX)' / ' XXXX'
    if b4_last4:
        candidates: list[tuple[int, dict[str, Any]]] = []
        for ex in existing_accounts:
            alias = str(ex.get("alias") or "")
            src_cards = {str(c).upper() for c in (ex.get("source_card_last4s") or ())}
            alias_last4s = {
                (m.group(1) or m.group(2) or "").upper() for m in _LAST4_RE.finditer(alias)
            }
            if b4_last4.upper() not in src_cards and b4_last4.upper() not in alias_last4s:
                continue
            score = 1
            inst_low = f"{ex.get('institution_name') or ''} {alias}".lower()
            if any(h in inst_low for h in inst_hints) or any(
                w in inst_low
                for w in ("dkb", "comdirect", "trade republic", "bmw bank", "ing")
                if w in b4_name_low
            ):
                score += 5
            if str(ex.get("currency") or "").upper() == b4_acct.currency.upper():
                score += 2
            candidates.append((score, ex))
        if candidates:
            candidates.sort(key=lambda pair: pair[0], reverse=True)
            best_score, best = candidates[0]
            if len(candidates) == 1 or best_score > candidates[1][0]:
                return str(best["id"]), str(best["alias"]), f"IBAN/card last-4 ({b4_last4}) match"

    # 3. Single PayPal account match
    if b4_acct.kind_name == "paypal" or "paypal" in b4_name_low:
        pp = [
            ex
            for ex in existing_accounts
            if "paypal" in f"{ex.get('institution_name') or ''} {ex.get('alias') or ''}".lower()
        ]
        if len(pp) == 1:
            return str(pp[0]["id"]), str(pp[0]["alias"]), "PayPal account match"

    return "skip", "Skip (do not import)", "No automatic match"


def _amt2(val: Decimal) -> Decimal:
    return val.quantize(Decimal("0.01"))


_CARD_ROLLOVER_RE = re.compile(r"^\s*(?:umbuchung|saldo[üu]bertrag|kartenumbuchung)\s*$", re.I)


def is_b4_paypal_passthrough_leg(booking: Banking4Booking) -> bool:
    """Return True for synthetic Banking4 PayPal bank/card funding & FX conversion legs.

    Enable Banking's PayPal feed returns only the merchant purchase/refund rows; Banking4 also
    stores offsetting '+Credit Card' / '+Bank Account (direct debit)' funding legs, negative
    '-Credit Card' / '-Bank Account' refund payouts, and 'To U.S. Dollar' / 'From Euro' FX
    conversion pairs. Excluding them prevents overlap noise and avoids fake transfer rows.
    """
    cp = (booking.counterparty_name or "").strip().lower()
    purp = (booking.purpose or "").strip().lower()
    btxt = (booking.booking_text or "").strip().lower()
    label = cp or purp
    if (
        label in _PAYPAL_FUNDING_LABELS
        or purp in _PAYPAL_FUNDING_LABELS
        or btxt in _PAYPAL_FUNDING_LABELS
    ):
        return True
    return bool(_PAYPAL_FX_LEG_RE.match(label) or (purp and _PAYPAL_FX_LEG_RE.match(purp)))


def analyze_account_overlap(
    *,
    vault_guid: str,
    b4_account: Banking4Account,
    b4_bookings: list[Banking4Booking],
    target_account_id: str,
    target_label: str,
    match_reason: str,
    existing_txs: list[ExistingTxView],
) -> OverlapAnalysis:
    """Compare Banking4 bookings vs. existing DB transactions to verify overlap & detect gaps."""
    is_paypal = b4_account.kind_name == "paypal" or "paypal" in b4_account.name.lower()
    booked = [
        b
        for b in b4_bookings
        if b.is_counted
        and b.is_booked
        and b.booking_date is not None
        and not (is_paypal and is_b4_paypal_passthrough_leg(b))
    ]
    pending_count = sum(1 for b in b4_bookings if b.is_counted and not b.is_booked)
    master_count = sum(1 for b in b4_bookings if not b.is_counted)

    b4_dates = [b.booking_date for b in booked if b.booking_date is not None]
    b4_min = min(b4_dates) if b4_dates else None
    b4_max = max(b4_dates) if b4_dates else None

    recent_booked = sorted(
        booked,
        key=lambda b: (b.booking_date or date.min, b.oid),
        reverse=True,
    )[:3]
    samples = [
        UnmatchedTxSample(
            tx_date=b.booking_date,
            amount=_amt2(b.amount),
            currency=b.currency,
            counterparty=(b.counterparty_name or "")[:60],
            description=(b.purpose or b.booking_text or "")[:80],
        )
        for b in recent_booked
        if b.booking_date is not None
    ]

    analysis = OverlapAnalysis(
        b4_account=b4_account,
        b4_booked_count=len(booked),
        b4_pending_count=pending_count,
        b4_master_count=master_count,
        b4_min_date=b4_min,
        b4_max_date=b4_max,
        target_account_id=target_account_id,
        target_label=target_label,
        match_reason=match_reason,
        db_tx_count=len(existing_txs),
        detected_bank=resolve_b4_institution(b4_account),
        suggested_alias=suggest_b4_account_alias(b4_account),
        sample_bookings=samples,
    )

    if not booked or b4_min is None or b4_max is None:
        analysis.status = "no_b4_data"
        return analysis

    existing_dedup_keys = {tx.dedup_key for tx in existing_txs}
    already_imported_indices: set[int] = set()
    for idx, b in enumerate(booked):
        dk = make_b4_dedup_key(vault_guid, b4_account.oid, b.oid)
        if dk in existing_dedup_keys:
            already_imported_indices.add(idx)
    analysis.already_imported_b4_count = len(already_imported_indices)

    if not existing_txs or target_account_id in ("skip", "create_new"):
        analysis.status = "no_existing_data"
        to_imp = [i for i in range(len(booked)) if i not in already_imported_indices]
        analysis.historical_indices = to_imp
        analysis.historical_to_import_count = len(to_imp)
        if to_imp:
            imp_dates = [d for i in to_imp if (d := booked[i].booking_date) is not None]
            analysis.historical_min_date = min(imp_dates)
            analysis.historical_max_date = max(imp_dates)
        return analysis

    db_dates = [tx.booked_date for tx in existing_txs]
    db_min = min(db_dates)
    db_max = max(db_dates)
    analysis.db_min_date = db_min
    analysis.db_max_date = db_max

    # Check if Banking4 ends before DB begins (potential gap!)
    if b4_max < db_min:
        gap = (db_min - b4_max).days - 1
        analysis.gap_days = max(0, gap)
        analysis.status = "adjacent_no_gap" if gap == 0 else "gap_detected"
        to_imp = [i for i in range(len(booked)) if i not in already_imported_indices]
        analysis.historical_indices = to_imp
        analysis.historical_to_import_count = len(to_imp)
        if to_imp:
            imp_dates = [d for i in to_imp if (d := booked[i].booking_date) is not None]
            analysis.historical_min_date = min(imp_dates)
            analysis.historical_max_date = max(imp_dates)
        return analysis

    # Overlap window exists!
    ov_start = max(b4_min, db_min)
    ov_end = min(b4_max, db_max)
    analysis.overlap_start = ov_start
    analysis.overlap_end = ov_end

    b4_ov_indices = [
        i
        for i, b in enumerate(booked)
        if b.booking_date is not None and ov_start <= b.booking_date <= ov_end
    ]
    db_ov_indices = [
        j
        for j, tx in enumerate(existing_txs)
        if ov_start <= tx.booked_date <= ov_end
        and not (
            b4_account.kind_name == "credit_card"
            and _CARD_ROLLOVER_RE.match(tx.description.strip())
            and (
                not tx.counterparty_name.strip()
                or _CARD_ROLLOVER_RE.match(tx.counterparty_name.strip())
            )
        )
    ]

    analysis.overlap_b4_count = len(b4_ov_indices)
    analysis.overlap_db_count = len(db_ov_indices)
    analysis.overlap_b4_sum = sum((_amt2(booked[i].amount) for i in b4_ov_indices), Decimal("0.00"))
    analysis.overlap_db_sum = sum(
        (_amt2(existing_txs[j].amount) for j in db_ov_indices), Decimal("0.00")
    )

    matched_b4: set[int] = set()
    matched_db: set[int] = set()

    # Pass 0: already imported via b4 dedup_key
    db_by_dk = {existing_txs[j].dedup_key: j for j in db_ov_indices}
    for i in b4_ov_indices:
        dk = make_b4_dedup_key(vault_guid, b4_account.oid, booked[i].oid)
        if dk in db_by_dk and db_by_dk[dk] not in matched_db:
            matched_b4.add(i)
            matched_db.add(db_by_dk[dk])

    # Index unmatched DB overlap txs by rounded amount
    db_by_amt: dict[Decimal, list[int]] = {}
    for j in db_ov_indices:
        if j not in matched_db:
            db_by_amt.setdefault(_amt2(existing_txs[j].amount), []).append(j)

    # Pass 1: exact (booked_date, amount), tie-broken by text similarity
    for i in b4_ov_indices:
        if i in matched_b4:
            continue
        b = booked[i]
        assert b.booking_date is not None
        amt = _amt2(b.amount)
        b_text = f"{b.counterparty_name or ''} {b.purpose}"
        cands = [
            j
            for j in db_by_amt.get(amt, ())
            if j not in matched_db and existing_txs[j].booked_date == b.booking_date
        ]
        if cands:
            best_j = max(
                cands,
                key=lambda j: _text_score(
                    b_text, f"{existing_txs[j].counterparty_name} {existing_txs[j].description}"
                ),
            )
            matched_b4.add(i)
            matched_db.add(best_j)

    # Pass 2: +-2 day booking/value date tolerance + exact amount
    for i in b4_ov_indices:
        if i in matched_b4:
            continue
        b = booked[i]
        assert b.booking_date is not None
        amt = _amt2(b.amount)
        b_text = f"{b.counterparty_name or ''} {b.purpose}"
        tol_cands: list[tuple[int, int]] = []
        for j in db_by_amt.get(amt, ()):
            if j in matched_db:
                continue
            tx = existing_txs[j]
            day_diff = abs((b.booking_date - tx.booked_date).days)
            val_match = (b.value_date is not None and b.value_date == tx.booked_date) or (
                b.value_date is not None
                and tx.value_date is not None
                and b.value_date == tx.value_date
            )
            if day_diff <= 2 or val_match:
                tol_cands.append((day_diff, j))
        if tol_cands:
            best_j = max(
                tol_cands,
                key=lambda pair: (
                    -pair[0],
                    _text_score(
                        b_text,
                        f"{existing_txs[pair[1]].counterparty_name} "
                        f"{existing_txs[pair[1]].description}",
                    ),
                ),
            )[1]
            matched_b4.add(i)
            matched_db.add(best_j)

    # Pass 3: split-group sum match (Banking4 split slaves summing to one unsplit bank booking)
    unmatched_slaves_by_batch: dict[int, list[int]] = {}
    for i in b4_ov_indices:
        if i in matched_b4:
            continue
        bo = booked[i].effective_batch_oid
        if bo not in (0, -1):
            unmatched_slaves_by_batch.setdefault(bo, []).append(i)
    for _bo, grp in unmatched_slaves_by_batch.items():
        if len(grp) < 2:
            continue
        grp_sum = sum((_amt2(booked[i].amount) for i in grp), Decimal("0.00"))
        grp_date = booked[grp[0]].booking_date
        if grp_date is None:
            continue
        for j in db_by_amt.get(grp_sum, ()):
            if j in matched_db:
                continue
            if abs((grp_date - existing_txs[j].booked_date).days) <= 2:
                for i in grp:
                    matched_b4.add(i)
                matched_db.add(j)
                break

    # Pass 4: boundary +-2d shift (a B4 tx just before db_min matching an unmatched DB tx)
    boundary_matched_pre_b4: set[int] = set()
    pre_b4_near_boundary = [
        i
        for i, b in enumerate(booked)
        if b.booking_date is not None and 0 < (db_min - b.booking_date).days <= 2
    ]
    for i in pre_b4_near_boundary:
        b = booked[i]
        assert b.booking_date is not None
        amt = _amt2(b.amount)
        for j in db_by_amt.get(amt, ()):
            if j in matched_db:
                continue
            if (existing_txs[j].booked_date - b.booking_date).days <= 2:
                boundary_matched_pre_b4.add(i)
                matched_db.add(j)
                break

    unmatched_b4_ov = [i for i in b4_ov_indices if i not in matched_b4]
    unmatched_db_ov = [j for j in db_ov_indices if j not in matched_db]

    analysis.overlap_matched_count = len(matched_b4)
    analysis.overlap_unmatched_b4_indices = [
        i for i in unmatched_b4_ov if i not in already_imported_indices
    ]
    analysis.overlap_b4_only = [
        UnmatchedTxSample(
            tx_date=booked[i].booking_date or ov_start,
            amount=_amt2(booked[i].amount),
            currency=booked[i].currency,
            counterparty=booked[i].counterparty_name or "",
            description=(booked[i].purpose or booked[i].booking_text or "")[:120],
        )
        for i in unmatched_b4_ov
    ]
    analysis.overlap_db_only = [
        UnmatchedTxSample(
            tx_date=existing_txs[j].booked_date,
            amount=_amt2(existing_txs[j].amount),
            currency=existing_txs[j].currency,
            counterparty=existing_txs[j].counterparty_name,
            description=existing_txs[j].description[:120],
        )
        for j in unmatched_db_ov
    ]

    denom = max(analysis.overlap_b4_count, analysis.overlap_db_count, 1)
    match_ratio = analysis.overlap_matched_count / denom
    if not unmatched_b4_ov and not unmatched_db_ov and analysis.overlap_matched_count > 0:
        analysis.status = "verified_exact"
    elif analysis.overlap_matched_count > 0 and (not unmatched_b4_ov or match_ratio >= 0.90):
        analysis.status = "verified_overlap"
    else:
        analysis.status = "overlap_mismatch"

    # Safe historical backfill set: strictly before db_min (excluding boundary-shifted duplicates)
    hist_indices = [
        i
        for i, b in enumerate(booked)
        if b.booking_date is not None
        and b.booking_date < db_min
        and i not in already_imported_indices
        and i not in boundary_matched_pre_b4
    ]
    analysis.historical_indices = hist_indices
    analysis.historical_to_import_count = len(hist_indices)
    if hist_indices:
        imp_dates = [d for i in hist_indices if (d := booked[i].booking_date) is not None]
        analysis.historical_min_date = min(imp_dates)
        analysis.historical_max_date = max(imp_dates)

    return analysis


def build_new_banking4_account(
    vault_guid: str,
    acct: Banking4Account,
    *,
    custom_alias: str | None = None,
) -> CanonicalAccount:
    ext_id = acct.iban if acct.iban else make_b4_account_external_id(vault_guid, acct.oid)
    atype = _KIND_TO_ACCOUNT_TYPE.get(acct.kind_name, AccountType.CHECKING)
    bank = resolve_b4_institution(acct)
    alias = (custom_alias or "").strip() or suggest_b4_account_alias(acct)
    return CanonicalAccount(
        provider="banking4",
        institution_name=(bank or acct.name)[:80],
        institution_country=(acct.country_code or "DE")[:2],
        external_id=ext_id,
        alias=alias[:120],
        account_type=atype,
        currency=acct.currency[:3],
        metadata={
            "import_source": "banking4_sub",
            "b4_kind": acct.kind_name,
            **({"b4_raw_name": acct.name[:120]} if acct.name else {}),
        },
    )


def booking_to_canonical_tx(
    *,
    vault_guid: str,
    b4_account: Banking4Account,
    booking: Banking4Booking,
    target_external_id: str,
) -> CanonicalTransaction:
    assert booking.booking_date is not None
    booked_dt = datetime(
        booking.booking_date.year,
        booking.booking_date.month,
        booking.booking_date.day,
        tzinfo=UTC,
    )
    desc_parts = [p for p in (booking.purpose, booking.booking_text) if p]
    desc = " — ".join(desc_parts) if desc_parts else (booking.counterparty_name or "Banking4 entry")
    return CanonicalTransaction(
        provider="banking4",
        account_external_id=target_external_id,
        booked_at=booked_dt,
        value_date=booking.value_date,
        amount=quantize_money(booking.amount),
        currency=booking.currency[:3],
        counterparty_name=(booking.counterparty_name or "")[:200] or None,
        counterparty_iban=booking.counterparty_account[:64]
        if booking.counterparty_account
        else None,
        description=desc[:1000],
        merchant_raw=(booking.counterparty_name or desc)[:200],
        dedup_key=make_b4_dedup_key(vault_guid, b4_account.oid, booking.oid),
        raw_external_id=f"b4:{b4_account.oid}:{booking.oid}",
        raw_payload={
            "source": "banking4_sub",
            "b4_oid": booking.oid,
            "b4_booking_text": booking.booking_text,
            "b4_primanota": booking.primanota,
            "b4_bank_reference": booking.bank_reference,
            "b4_end_to_end_id": booking.end_to_end_id,
            "b4_counterparty_bic": booking.counterparty_bic,
            "b4_split_flags": booking.split_flags,
            "b4_batch_oid": booking.effective_batch_oid,
            **booking.extra_fields,
        },
    )
