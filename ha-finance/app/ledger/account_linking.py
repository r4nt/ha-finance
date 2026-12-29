"""Pure helpers for multi-source account linking, merge suggestions, and cross-source tx dedup."""

from __future__ import annotations

import re
from datetime import date, datetime
from decimal import Decimal
from typing import Any

_IBAN_RE = re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$")
_LAST4_RE = re.compile(r"(?<!\d)(\d{4})\)?$")
_CARD_LAST4_EXACT_RE = re.compile(r"^\d{4}$")
_TOKEN_RE = re.compile(r"[a-z0-9]{4,}")
_GENERIC_TOKENS = frozenset(
    {
        "visa",
        "debitkartenumsatz",
        "lastschrift",
        "ueberweisung",
        "uberweisung",
        "zahlung",
        "sepa",
        "core",
        "mandatsref",
        "nicht",
        "angegeben",
        "kartenzahlung",
        "gmbh",
        "europe",
    }
)


def normalize_iban(raw: str | None) -> str | None:
    """Return canonical uppercase spaceless IBAN, or None if not a valid IBAN."""
    if not raw:
        return None
    cleaned = re.sub(r"\s+", "", str(raw)).upper()
    return cleaned if _IBAN_RE.fullmatch(cleaned) else None


def extract_card_last4(
    *,
    explicit_last4: str | None = None,
    external_id: str = "",
    alias: str = "",
    account_type: str = "",
) -> str | None:
    """Extract a 4-digit credit/debit card suffix when explicitly provided or unambiguous."""
    if explicit_last4:
        digits = re.sub(r"\D+", "", str(explicit_last4))
        if len(digits) >= 4:
            return digits[-4:]
    if account_type != "credit_card":
        return None
    for candidate in (external_id, alias):
        m = _LAST4_RE.search(str(candidate or "").strip())
        if m and _CARD_LAST4_EXACT_RE.fullmatch(m.group(1)):
            return m.group(1)
    return None


def normalize_institution_family(name: str | None) -> str:
    """Collapse bank name variants (e.g. 'Deutsche Kreditbank AG' / 'DKB') into a canonical key."""
    norm = re.sub(r"[^a-z0-9]+", "", str(name or "").lower())
    if "deutschekreditbank" in norm or norm.startswith("dkb"):
        return "dkb"
    if "comdirect" in norm:
        return "comdirect"
    if "traderepublic" in norm:
        return "traderepublic"
    if "schwab" in norm:
        return "schwab"
    if "paypal" in norm:
        return "paypal"
    if "ingdiba" in norm or norm == "ing":
        return "ing"
    return norm


def _to_date(val: Any) -> date | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        return val.date()
    if isinstance(val, date):
        return val
    s = str(val).strip()
    if len(s) >= 10:
        try:
            return date.fromisoformat(s[:10])
        except ValueError:
            return None
    return None


def _tx_tokens(row: dict[str, Any]) -> set[str]:
    txt = (
        f"{row.get('counterparty_name') or ''} "
        f"{row.get('merchant_raw') or ''} "
        f"{row.get('description') or ''}"
    ).lower()
    return {t for t in _TOKEN_RE.findall(txt) if t not in _GENERIC_TOKENS and not t.isdigit()}


def _min_date_delta(a: dict[str, Any], b: dict[str, Any]) -> int:
    a_dates = [d for d in (_to_date(a.get("booked_at")), _to_date(a.get("value_date"))) if d]
    b_dates = [d for d in (_to_date(b.get("booked_at")), _to_date(b.get("value_date"))) if d]
    if not a_dates or not b_dates:
        return 999
    return min(abs((da - db).days) for da in a_dates for db in b_dates)


def find_cross_source_duplicate(
    incoming: dict[str, Any],
    existing_pool: list[dict[str, Any]],
    *,
    consumed_indices: set[int],
    max_days: int = 2,
) -> int | None:
    """Find best unconsumed 1-to-1 cross-source duplicate index in ``existing_pool``.

    Two transactions match across different upstream sources when:
    - They have the exact same ``(currency, quantized amount)``,
    - Their booked/value dates are within ``max_days`` (default ±2 days),
    - They do NOT share the exact same ``source_provider`` + ``source_account_ext``
      (so genuine multiple identical same-day purchases from the same provider are never dropped).
    """
    inc_amt = Decimal(str(incoming["amount"])).quantize(Decimal("0.01"))
    inc_ccy = str(incoming.get("currency") or "EUR").strip().upper()
    inc_prov = str(incoming.get("source_provider") or "").strip().lower()
    inc_ext = str(incoming.get("source_account_ext") or "").strip()
    inc_toks = _tx_tokens(incoming)

    best_idx: int | None = None
    best_rank: tuple[int, int, int] | None = None  # (date_delta, -token_overlap, idx)

    for idx, ex in enumerate(existing_pool):
        if idx in consumed_indices:
            continue
        ex_ccy = str(ex.get("currency") or "EUR").strip().upper()
        if ex_ccy != inc_ccy:
            continue
        ex_amt = Decimal(str(ex["amount"])).quantize(Decimal("0.01"))
        if ex_amt != inc_amt:
            continue

        # Never cross-dedup two transactions from the exact same provider & source handle;
        # same-source dedup is strictly handled by UNIQUE(account_id, dedup_key).
        ex_prov = str(ex.get("source_provider") or "").strip().lower()
        ex_ext = str(ex.get("source_account_ext") or "").strip()
        if (
            inc_prov
            and ex_prov
            and inc_prov == ex_prov
            and (not inc_ext or not ex_ext or inc_ext == ex_ext)
        ):
            continue

        delta = _min_date_delta(incoming, ex)
        if delta > max_days:
            continue

        overlap = len(inc_toks & _tx_tokens(ex)) if inc_toks else 0
        rank = (delta, -overlap, idx)
        if best_rank is None or rank < best_rank:
            best_rank = rank
            best_idx = idx

    return best_idx


def _alias_last4(alias: str) -> str | None:
    m = _LAST4_RE.search((alias or "").strip())
    return m.group(1) if m else None


def suggest_account_merges(accounts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Suggest pairs of tracked accounts that likely represent the same physical account/card."""
    suggestions: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()
    tracked = [a for a in accounts if a.get("is_tracked")]

    for i, a in enumerate(tracked):
        for b in tracked[i + 1 :]:
            if str(a.get("currency") or "").upper() != str(b.get("currency") or "").upper():
                continue
            aid, bid = str(a["id"]), str(b["id"])
            pair = (aid, bid) if aid < bid else (bid, aid)
            if pair in seen_pairs:
                continue

            a_ibans = {s["iban"] for s in a.get("sources") or [] if s.get("iban")}
            b_ibans = {s["iban"] for s in b.get("sources") or [] if s.get("iban")}
            a_cards = {
                s["card_last4"] for s in a.get("sources") or [] if s.get("card_last4")
            } | set(a.get("merged_card_last4s") or [])
            b_cards = {
                s["card_last4"] for s in b.get("sources") or [] if s.get("card_last4")
            } | set(b.get("merged_card_last4s") or [])
            a_fam = normalize_institution_family(a.get("institution_name"))
            b_fam = normalize_institution_family(b.get("institution_name"))
            a_l4 = _alias_last4(str(a.get("alias") or ""))
            b_l4 = _alias_last4(str(b.get("alias") or ""))

            reason: str | None = None
            if a_ibans & b_ibans:
                reason = "Exact IBAN match across connectors"
            elif a_fam and a_fam == b_fam and (a_cards & b_cards):
                reason = (
                    f"Same card suffix ({sorted(a_cards & b_cards)[0]}) at {a['institution_name']}"
                )
            elif (
                a_fam
                and a_fam == b_fam
                and a.get("account_type") == b.get("account_type")
                and a_l4
                and a_l4 == b_l4
                and a.get("provider") != b.get("provider")
            ):
                reason = (
                    f"Same institution & account suffix ({a_l4}) "
                    f"across {a['provider']} / {b['provider']}"
                )
            elif (
                a_fam
                and a_fam == b_fam
                and a.get("account_type") == "credit_card"
                and b.get("account_type") == "credit_card"
            ):
                reason = f"Two {a['institution_name']} credit cards (possible replacement card)"

            if reason:
                seen_pairs.add(pair)
                # Recommend keeping the account with more transactions as the target
                a_tx = int(a.get("tx_count") or 0)
                b_tx = int(b.get("tx_count") or 0)
                target, source = (a, b) if a_tx >= b_tx else (b, a)
                suggestions.append(
                    {
                        "source_id": str(source["id"]),
                        "source_alias": str(source["alias"]),
                        "source_provider": str(source["provider"]),
                        "source_tx_count": int(source.get("tx_count") or 0),
                        "target_id": str(target["id"]),
                        "target_alias": str(target["alias"]),
                        "target_provider": str(target["provider"]),
                        "target_tx_count": int(target.get("tx_count") or 0),
                        "reason": reason,
                    }
                )
    return suggestions
