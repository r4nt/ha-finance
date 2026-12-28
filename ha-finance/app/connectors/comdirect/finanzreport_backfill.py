"""Aggregation, overlap verification, and safe historical merge for comdirect Finanzreport PDFs."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from decimal import Decimal
from typing import Any

from app.connectors.banking4.importer import ExistingTxView, UnmatchedTxSample
from app.connectors.comdirect.finanzreport_parser import (
    FinanzreportAccountSection,
    ParsedFinanzreport,
    parse_finanzreport_pdf,
)
from app.domain.models import AccountType, CanonicalAccount, CanonicalTransaction
from app.security.doc_vault import DocumentVault

_LAST4_RE = re.compile(r"\(([A-Za-z0-9]{4})\)")
_TOKEN_RE = re.compile(r"[a-z0-9]{3,}")


def _norm_iban(val: str | None) -> str:
    return "".join((val or "").split()).upper()


def _text_score(a: str, b: str) -> int:
    ta = set(_TOKEN_RE.findall(a.lower()))
    tb = set(_TOKEN_RE.findall(b.lower()))
    return len(ta & tb) if (ta and tb) else 0


@dataclass(slots=True)
class FinanzreportAccountAggregate:
    """All monthly Finanzreport sections merged for one logical account key."""

    account_key: str  # Normalized IBAN or "visa:<last4>"
    display_label: str  # e.g. "comdirect Girokonto (1234)" or "comdirect Visa-Karte 5678"
    account_type: AccountType
    iban: str | None
    card_last4: str | None
    currency: str = "EUR"
    sections_total: int = 0
    sections_reconciled: int = 0
    merged_card_last4s: list[str] = field(default_factory=list)
    renewal_note: str | None = None
    continuity_gaps: list[str] = field(default_factory=list)
    unreconciled_notes: list[str] = field(default_factory=list)
    latest_closing_date: date | None = None
    latest_closing_balance: Decimal | None = None
    transactions: list[CanonicalTransaction] = field(default_factory=list)


@dataclass(slots=True)
class FinanzreportBundle:
    """Result of scanning all vaulted comdirect Finanzreport PDFs."""

    pdf_count: int
    pdf_errors: list[str]
    sections_total: int
    sections_reconciled: int
    accounts: list[FinanzreportAccountAggregate]


@dataclass(slots=True)
class FinanzreportOverlapAnalysis:
    aggregate: FinanzreportAccountAggregate
    pdf_tx_count: int
    pdf_min_date: date | None
    pdf_max_date: date | None
    target_account_id: str  # UUID str, "create_new", or "skip"
    target_label: str
    match_reason: str
    db_tx_count: int = 0
    db_min_date: date | None = None
    db_max_date: date | None = None
    status: str = "no_existing_data"
    gap_days: int = 0
    overlap_start: date | None = None
    overlap_end: date | None = None
    overlap_pdf_count: int = 0
    overlap_db_count: int = 0
    overlap_matched_count: int = 0
    overlap_pdf_sum: Decimal = Decimal("0.00")
    overlap_db_sum: Decimal = Decimal("0.00")
    overlap_pdf_only: list[UnmatchedTxSample] = field(default_factory=list)
    overlap_db_only: list[UnmatchedTxSample] = field(default_factory=list)
    historical_to_import_count: int = 0
    historical_min_date: date | None = None
    historical_max_date: date | None = None
    already_imported_count: int = 0
    historical_indices: list[int] = field(default_factory=list)
    overlap_unmatched_indices: list[int] = field(default_factory=list)


def scan_vaulted_finanzreports(doc_vault: DocumentVault) -> FinanzreportBundle:
    """Parse and aggregate all comdirect Finanzreport PDFs currently archived in DocumentVault."""
    docs = sorted(
        [
            d
            for d in doc_vault.list_docs("comdirect")
            if "finanzreport" in str((d.get("metadata") or {}).get("title") or "").lower()
            or "finanzreport" in str(d.get("filename") or "").lower()
        ],
        key=lambda d: str(
            (d.get("metadata") or {}).get("date_creation") or d.get("captured_at") or ""
        ),
    )
    parsed_reports: list[tuple[str, ParsedFinanzreport]] = []
    pdf_errors: list[str] = []
    for d in docs:
        got = doc_vault.get(str(d["doc_key"]))
        if got is None:
            continue
        raw, meta = got
        title = str(
            (meta.get("metadata") or {}).get("title") or meta.get("filename") or d["doc_key"]
        )
        try:
            rep = parse_finanzreport_pdf(raw, source_doc_key=str(d["doc_key"]))
            parsed_reports.append((title, rep))
        except ValueError as exc:
            pdf_errors.append(f"{title}: {exc}")

    return aggregate_finanzreports(parsed_reports, pdf_errors=pdf_errors)


def _resolve_renewal_target(key: str, renewal_next: dict[str, str]) -> str:
    cur = key
    seen: set[str] = {cur}
    while cur in renewal_next:
        nxt = renewal_next[cur]
        if nxt in seen:
            break
        seen.add(nxt)
        cur = nxt
    return cur


def aggregate_finanzreports(
    parsed_reports: list[tuple[str, ParsedFinanzreport]],
    *,
    pdf_errors: list[str] | None = None,
) -> FinanzreportBundle:
    """Aggregate monthly Finanzreport sections per account with balance & renewal detection."""
    raw_entries: list[tuple[str, FinanzreportAccountSection, bool]] = []
    sections_total = 0
    sections_reconciled = 0

    card_max_date: dict[str, date] = {}
    card_min_date: dict[str, date] = {}
    rollover_pairs: list[tuple[str, str]] = []

    for title, rep in parsed_reports:
        visa_unrec = [s for s in rep.sections if not s.reconciled and s.card_last4]
        visa_rollover_ok = len(visa_unrec) >= 2 and sum(
            (s.balance_diff for s in visa_unrec), Decimal("0.00")
        ) == Decimal("0.00")
        if visa_rollover_ok and len(visa_unrec) == 2:
            s0, s1 = visa_unrec
            if s0.account_key != s1.account_key:
                if len(s0.transactions) == 0 and len(s1.transactions) > 0:
                    rollover_pairs.append((s0.account_key, s1.account_key))
                elif len(s1.transactions) == 0 and len(s0.transactions) > 0:
                    rollover_pairs.append((s1.account_key, s0.account_key))
                else:
                    rollover_pairs.append((s0.account_key, s1.account_key))

        for sec in rep.sections:
            sections_total += 1
            is_ok = sec.reconciled or (visa_rollover_ok and sec.card_last4 is not None)
            if is_ok:
                sections_reconciled += 1
            raw_entries.append((title, sec, is_ok))
            if sec.card_last4:
                d_ref = sec.closing_date or sec.opening_date or sec.report_date
                if d_ref is not None:
                    if (
                        sec.account_key not in card_min_date
                        or d_ref < card_min_date[sec.account_key]
                    ):
                        card_min_date[sec.account_key] = d_ref
                    if (
                        sec.account_key not in card_max_date
                        or d_ref > card_max_date[sec.account_key]
                    ):
                        card_max_date[sec.account_key] = d_ref

    # Orient rollover pairs strictly from older replaced card -> newer successor card
    renewal_next: dict[str, str] = {}
    for a_key, b_key in rollover_pairs:
        a_max = card_max_date.get(a_key, date.min)
        b_max = card_max_date.get(b_key, date.min)
        if b_max > a_max:
            renewal_next[a_key] = b_key
        elif a_max > b_max:
            renewal_next[b_key] = a_key
        else:
            renewal_next[a_key] = b_key

    by_key: dict[str, list[tuple[str, FinanzreportAccountSection, bool]]] = {}
    merged_keys_by_canon: dict[str, list[str]] = {}
    for title, sec, is_ok in raw_entries:
        canon_key = _resolve_renewal_target(sec.account_key, renewal_next)
        by_key.setdefault(canon_key, []).append((title, sec, is_ok))
        lst = merged_keys_by_canon.setdefault(canon_key, [])
        if sec.account_key not in lst:
            lst.append(sec.account_key)

    accounts: list[FinanzreportAccountAggregate] = []
    for acct_key, sec_entries in sorted(by_key.items()):
        sec_entries.sort(
            key=lambda item: (
                item[1].closing_date or item[1].opening_date or item[1].report_date or date.min,
                1 if item[1].account_key == acct_key else 0,
            )
        )
        canon_secs = [s for _, s, _ in sec_entries if s.account_key == acct_key]
        latest_sec = canon_secs[-1] if canon_secs else sec_entries[-1][1]
        if latest_sec.iban:
            label = f"comdirect {latest_sec.account_label} ({latest_sec.iban[-4:]})"
        elif latest_sec.card_last4:
            label = f"comdirect Visa-Karte {latest_sec.card_last4}"
        else:
            label = f"comdirect {latest_sec.account_label}"

        member_keys = merged_keys_by_canon.get(acct_key, [acct_key])
        member_keys.sort(key=lambda k: (card_min_date.get(k, date.min), k == acct_key))
        merged_last4s = [k.split(":")[-1] for k in member_keys if k.startswith("visa:")]
        renewal_note: str | None = None
        if len(merged_last4s) > 1:
            chain_str = " → ".join(merged_last4s)
            renewal_note = (
                f"Auto-merged card renewals: {chain_str} (balance rollover verified 0.00 EUR)"
            )

        agg = FinanzreportAccountAggregate(
            account_key=acct_key,
            display_label=label,
            account_type=latest_sec.account_type,
            iban=latest_sec.iban,
            card_last4=latest_sec.card_last4,
            sections_total=len(sec_entries),
            sections_reconciled=sum(1 for _, _, ok in sec_entries if ok),
            merged_card_last4s=merged_last4s,
            renewal_note=renewal_note,
        )

        seen_dedup: set[str] = set()
        prev_close_date: date | None = None
        prev_close_bal: Decimal | None = None

        for title, sec, is_ok in sec_entries:
            if not is_ok:
                agg.unreconciled_notes.append(
                    f"{title}: diff {sec.balance_diff:+.2f} EUR "
                    f"(open={sec.opening_balance}, close={sec.closing_balance})"
                )
            if (
                prev_close_date is not None
                and prev_close_bal is not None
                and sec.opening_date is not None
                and sec.opening_balance is not None
                and sec.opening_date == prev_close_date
                and sec.opening_balance != prev_close_bal
                and sec.account_key == acct_key
            ):
                agg.continuity_gaps.append(
                    f"{sec.opening_date}: previous close {prev_close_bal:+.2f} != "
                    f"next open {sec.opening_balance:+.2f}"
                )
            if (
                sec.closing_date is not None
                and sec.closing_balance is not None
                and sec.account_key == acct_key
            ):
                prev_close_date = sec.closing_date
                prev_close_bal = sec.closing_balance
                if agg.latest_closing_date is None or sec.closing_date >= agg.latest_closing_date:
                    agg.latest_closing_date = sec.closing_date
                    agg.latest_closing_balance = sec.closing_balance

            for tx in sec.transactions:
                if tx.dedup_key not in seen_dedup:
                    seen_dedup.add(tx.dedup_key)
                    agg.transactions.append(tx)

        agg.transactions.sort(key=lambda t: (t.booked_at, t.dedup_key))
        if agg.transactions or (
            agg.latest_closing_balance is not None and agg.latest_closing_balance != Decimal("0.00")
        ):
            accounts.append(agg)

    return FinanzreportBundle(
        pdf_count=len(parsed_reports),
        pdf_errors=list(pdf_errors or []),
        sections_total=sections_total,
        sections_reconciled=sections_reconciled,
        accounts=accounts,
    )


def make_finanzreport_external_id(account_key: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9:_-]+", "_", account_key).strip("_")[:64]
    return f"comdirect:finanzreport:{clean}"


def build_new_finanzreport_account(agg: FinanzreportAccountAggregate) -> CanonicalAccount:
    meta: dict[str, Any] = {}
    if agg.merged_card_last4s:
        meta["merged_card_last4s"] = list(agg.merged_card_last4s)
    return CanonicalAccount(
        provider="comdirect",
        institution_name="comdirect",
        institution_country="DE",
        external_id=agg.iban or make_finanzreport_external_id(agg.account_key),
        alias=agg.display_label[:120],
        account_type=agg.account_type,
        currency=agg.currency,
        metadata=meta,
    )


def suggest_finanzreport_target(
    agg: FinanzreportAccountAggregate,
    existing_accounts: list[dict[str, Any]],
) -> tuple[str, str, str]:
    """Return ``(target_id_or_action, target_label, match_reason)`` for a Finanzreport account."""
    if not agg.transactions:
        return "skip", "Skip (no transactions)", "Empty account"

    norm_iban = _norm_iban(agg.iban)
    candidate_ext_ids = {make_finanzreport_external_id(agg.account_key)}
    for l4 in agg.merged_card_last4s:
        candidate_ext_ids.add(make_finanzreport_external_id(f"visa:{l4}"))

    for ex in existing_accounts:
        ex_ext = str(ex.get("external_id") or "")
        if ex_ext in candidate_ext_ids or (norm_iban and _norm_iban(ex_ext) == norm_iban):
            return str(ex["id"]), str(ex["alias"]), "Exact account / IBAN match"

    candidate_last4s: list[str] = []
    if len(norm_iban) >= 4:
        candidate_last4s.append(norm_iban[-4:])
    if agg.card_last4:
        candidate_last4s.append(agg.card_last4)
    for l4 in reversed(agg.merged_card_last4s):
        if l4 not in candidate_last4s:
            candidate_last4s.append(l4)

    for last4 in candidate_last4s:
        for ex in existing_accounts:
            alias = str(ex.get("alias") or "")
            inst = f"{ex.get('institution_name') or ''} {alias}".lower()
            if "comdirect" not in inst:
                continue
            m = _LAST4_RE.search(alias)
            if (m and m.group(1).upper() == last4.upper()) or alias.strip().endswith(last4):
                return str(ex["id"]), alias, f"comdirect last-4 ({last4}) match"

    suffix = (
        f" (merged {' → '.join(agg.merged_card_last4s)})" if len(agg.merged_card_last4s) > 1 else ""
    )
    return "create_new", f"New account: {agg.display_label}{suffix}", "No matching account yet"


def analyze_finanzreport_overlap(
    *,
    aggregate: FinanzreportAccountAggregate,
    target_account_id: str,
    target_label: str,
    match_reason: str,
    existing_txs: list[ExistingTxView],
) -> FinanzreportOverlapAnalysis:
    """Compare Finanzreport transactions against existing DB transactions to prevent duplicates."""
    txs = aggregate.transactions
    pdf_dates = [t.booked_at.date() for t in txs]
    pdf_min = min(pdf_dates) if pdf_dates else None
    pdf_max = max(pdf_dates) if pdf_dates else None

    analysis = FinanzreportOverlapAnalysis(
        aggregate=aggregate,
        pdf_tx_count=len(txs),
        pdf_min_date=pdf_min,
        pdf_max_date=pdf_max,
        target_account_id=target_account_id,
        target_label=target_label,
        match_reason=match_reason,
        db_tx_count=len(existing_txs),
    )

    if not txs:
        analysis.status = "no_pdf_data"
        return analysis

    existing_keys = {t.dedup_key for t in existing_txs}

    if not existing_txs or target_account_id in {"skip", "create_new"}:
        analysis.status = "no_existing_data"
        for i, tx in enumerate(txs):
            if tx.dedup_key in existing_keys:
                analysis.already_imported_count += 1
            else:
                analysis.historical_indices.append(i)
        analysis.historical_to_import_count = len(analysis.historical_indices)
        if analysis.historical_indices:
            h_dates = [txs[i].booked_at.date() for i in analysis.historical_indices]
            analysis.historical_min_date = min(h_dates)
            analysis.historical_max_date = max(h_dates)
        return analysis

    db_dates = [t.booked_date for t in existing_txs]
    db_min, db_max = min(db_dates), max(db_dates)
    analysis.db_min_date = db_min
    analysis.db_max_date = db_max

    assert pdf_min is not None and pdf_max is not None

    # Strictly older than existing DB range (historical backfill) OR strictly newer than
    # existing DB range (subsequent monthly Finanzreport statements for Visa accounts)
    for i, tx in enumerate(txs):
        if tx.dedup_key in existing_keys:
            analysis.already_imported_count += 1
            continue
        tx_d = tx.booked_at.date()
        if tx_d < db_min or tx_d > db_max:
            analysis.historical_indices.append(i)

    analysis.historical_to_import_count = len(analysis.historical_indices)
    if analysis.historical_indices:
        h_dates = [txs[i].booked_at.date() for i in analysis.historical_indices]
        analysis.historical_min_date = min(h_dates)
        analysis.historical_max_date = max(h_dates)

    # Check gap vs overlap (both backward and forward non-overlapping statements)
    if pdf_max < db_min:
        gap = (db_min - pdf_max).days - 1
        analysis.gap_days = max(0, gap)
        analysis.status = "adjacent_no_gap" if gap <= 0 else "gap_detected"
        return analysis
    if pdf_min > db_max:
        gap = (pdf_min - db_max).days - 1
        analysis.gap_days = max(0, gap)
        analysis.status = "adjacent_no_gap" if gap <= 0 else "verified_overlap"
        return analysis

    ov_start = max(pdf_min, db_min)
    ov_end = min(pdf_max, db_max)
    analysis.overlap_start = ov_start
    analysis.overlap_end = ov_end

    # Collect overlap candidates (skipping already-imported Finanzreport keys from unmatched lists)
    pdf_ov_indices = [i for i, tx in enumerate(txs) if ov_start <= tx.booked_at.date() <= ov_end]
    db_ov_indices = [j for j, ex in enumerate(existing_txs) if ov_start <= ex.booked_date <= ov_end]
    analysis.overlap_pdf_count = len(pdf_ov_indices)
    analysis.overlap_db_count = len(db_ov_indices)
    analysis.overlap_pdf_sum = sum((txs[i].amount for i in pdf_ov_indices), Decimal("0.00"))
    analysis.overlap_db_sum = sum((existing_txs[j].amount for j in db_ov_indices), Decimal("0.00"))

    matched_pdf: set[int] = set()
    matched_db: set[int] = set()

    # Pass 0: Exact dedup_key match (already imported from Finanzreport)
    db_by_key = {existing_txs[j].dedup_key: j for j in db_ov_indices}
    for i in pdf_ov_indices:
        j_hit = db_by_key.get(txs[i].dedup_key)
        if j_hit is not None and j_hit not in matched_db:
            matched_pdf.add(i)
            matched_db.add(j_hit)

    # Pass 1: Exact date + exact amount (best text score tie-break)
    for i in pdf_ov_indices:
        if i in matched_pdf:
            continue
        tx = txs[i]
        tx_text = f"{tx.counterparty_name or ''} {tx.description}"
        best_j: int | None = None
        best_score = -1
        for j in db_ov_indices:
            if j in matched_db:
                continue
            ex = existing_txs[j]
            if ex.booked_date == tx.booked_at.date() and ex.amount == tx.amount:
                sc = _text_score(tx_text, f"{ex.counterparty_name} {ex.description}")
                if sc > best_score:
                    best_score = sc
                    best_j = j
        if best_j is not None:
            matched_pdf.add(i)
            matched_db.add(best_j)

    # Pass 2: Near date (±3 days on booked_date or value_date) + exact amount
    for i in pdf_ov_indices:
        if i in matched_pdf:
            continue
        tx = txs[i]
        tx_d = tx.booked_at.date()
        tx_text = f"{tx.counterparty_name or ''} {tx.description}"
        best_j = None
        best_rank = (-1, -99)
        for j in db_ov_indices:
            if j in matched_db:
                continue
            ex = existing_txs[j]
            if ex.amount != tx.amount:
                continue
            delta = abs((ex.booked_date - tx_d).days)
            if ex.value_date is not None:
                delta = min(delta, abs((ex.value_date - tx_d).days))
            if delta <= 3:
                sc = _text_score(tx_text, f"{ex.counterparty_name} {ex.description}")
                rank = (sc, -delta)
                if rank > best_rank:
                    best_rank = rank
                    best_j = j
        if best_j is not None:
            matched_pdf.add(i)
            matched_db.add(best_j)

    analysis.overlap_matched_count = len(matched_pdf)

    for i in pdf_ov_indices:
        if i not in matched_pdf:
            tx = txs[i]
            analysis.overlap_unmatched_indices.append(i)
            if len(analysis.overlap_pdf_only) < 15:
                analysis.overlap_pdf_only.append(
                    UnmatchedTxSample(
                        tx_date=tx.booked_at.date(),
                        amount=tx.amount,
                        currency=tx.currency,
                        counterparty=tx.counterparty_name or "",
                        description=tx.description[:120],
                    )
                )

    for j in db_ov_indices:
        if j not in matched_db and len(analysis.overlap_db_only) < 15:
            ex = existing_txs[j]
            analysis.overlap_db_only.append(
                UnmatchedTxSample(
                    tx_date=ex.booked_date,
                    amount=ex.amount,
                    currency=ex.currency,
                    counterparty=ex.counterparty_name,
                    description=ex.description[:120],
                )
            )

    denom = max(analysis.overlap_pdf_count, analysis.overlap_db_count, 1)
    ratio = analysis.overlap_matched_count / denom
    if not analysis.overlap_unmatched_indices and not analysis.overlap_db_only:
        analysis.status = "verified_exact"
    elif not analysis.overlap_unmatched_indices or ratio >= 0.90:
        analysis.status = "verified_overlap"
    else:
        analysis.status = "overlap_mismatch"

    return analysis


def build_closing_balance_snapshot(
    agg: FinanzreportAccountAggregate, *, account_external_id: str
) -> dict[str, Any] | None:
    """Return closing BalanceSnapshot kwargs if latest closing balance is known."""
    if agg.latest_closing_balance is None or agg.latest_closing_date is None:
        return None
    return {
        "captured_at": datetime(
            agg.latest_closing_date.year,
            agg.latest_closing_date.month,
            agg.latest_closing_date.day,
            tzinfo=UTC,
        ),
        "account_external_id": account_external_id,
        "balance": agg.latest_closing_balance,
        "currency": agg.currency,
        "source": "comdirect_finanzreport_pdf",
    }
