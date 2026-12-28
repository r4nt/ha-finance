"""Deterministic parser for comdirect monthly 'Finanzreport' PDF statements.

Extracts cash & card account sections (Girokonto, Verrechnungskonto, Tagesgeld PLUS-Konto,
Visa-Karte) with exact (x, y) column classification, structured SEPA metadata
(Referenz, End-to-End-Ref, Mandatsref, Gläubiger-ID, counterparty IBAN), and strict
per-section balance reconciliation:

    opening_balance (Alter Saldo) + sum(transactions) == closing_balance (Neuer Saldo)
"""

from __future__ import annotations

import hashlib
import io
import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from decimal import Decimal
from typing import Any

from pypdf import PdfReader

from app.connectors.comdirect.pdf_parser import _strip_broken_ebcdic_fontfiles
from app.connectors.trade_republic.pdf_parser import parse_german_decimal
from app.domain.models import (
    AccountType,
    CanonicalTransaction,
    TransactionStatus,
    quantize_money,
)

_MAX_FINANZREPORT_PAGES = 80
_DATE_ONLY_RE = re.compile(r"\A[A-Z*]?([0-3][0-9])\.([01][0-9])\.([12][0-9]{3})\Z", re.ASCII)
_DATE_SEARCH_RE = re.compile(r"\b([0-3][0-9])\.([01][0-9])\.([12][0-9]{3})\b", re.ASCII)
_SIGNED_AMT_RE = re.compile(r"\A([+\-\u2212])([0-9]{1,3}(?:\.[0-9]{3})*,[0-9]{2})\Z", re.ASCII)
_TRAILING_SIGNED_AMT_RE = re.compile(
    r"\s+([+\-\u2212][0-9]{1,3}(?:\.[0-9]{3})*,[0-9]{2})\Z", re.ASCII
)
_IBAN_RE = re.compile(r"\b([A-Z]{2}[0-9]{2}(?:\s*[A-Z0-9]){11,30})\b", re.ASCII)
_VISA_RE = re.compile(r"\b(Visa(?:-Prepaid)?-Karte\s+[0-9]{4})\b", re.I)

_SECTION_PREFIXES = (
    "girokonto",
    "verrechnungskonto",
    "tagesgeld",
    "visa-karte",
    "visa-prepaid-karte",
    "währungsanlagekonto",
    "o&f-konto",
    "lombardkredit",
)

# Column 2 ("Vorgang") prefixes that appear above the bank reference token
_VORGANG_KNOWN_LINES = (
    "lastschrift",
    "belastung",
    "überweisung",
    "ueberweisung",
    "übertrag",
    "uebertrag",
    "kontoübertrag",
    "kartenzahlung",
    "kartenverfügun",
    "kartenverfuegun",
    "auszahlung",
    "einzahlung",
    "wertpapiere",
    "kupon",
    "dividende",
    "ertrag",
    "zinsen",
    "gebühr",
    "gebuehr",
    "entgelte",
    "entgelt",
    "visa-umsatz",
    "visa-kartenabrechnung",
    "gutschrift",
    "storno",
    "sonstiges",
    "dauerauftrag",
    "bargeldauszahlung",
    "auslandsüberweisung",
    "scheck",
    "steuern",
    "steuerverrechnung",
    "vorabpauschale",
    "abschluss",
    "sollzinsen",
    "habenzinsen",
    "g",  # wrapped tail of "Kartenverfügun\ng"
)


@dataclass(frozen=True)
class FinanzreportAccountSection:
    """One reconciled monthly account statement inside a Finanzreport PDF."""

    account_label: str
    account_key: str  # Normalized IBAN or "visa:<last4>" or slug
    account_type: AccountType
    iban: str | None
    card_last4: str | None
    currency: str
    report_date: date | None
    opening_date: date | None
    opening_balance: Decimal | None
    closing_date: date | None
    closing_balance: Decimal | None
    transactions: list[CanonicalTransaction] = field(default_factory=list)
    reconciled: bool = False
    balance_diff: Decimal = Decimal("0.00")


@dataclass(frozen=True)
class ParsedFinanzreport:
    """Complete parsed result for one comdirect Finanzreport PDF."""

    report_number: str | None
    report_date: date | None
    sha256: str
    sections: list[FinanzreportAccountSection]


def _parse_de_date(raw: str) -> date | None:
    m = _DATE_SEARCH_RE.search(raw)
    if not m:
        return None
    try:
        return date(int(m.group(3)), int(m.group(2)), int(m.group(1)))
    except ValueError:
        return None


def _parse_signed_eur(raw: str) -> Decimal | None:
    cleaned = raw.strip().replace("\u2212", "-").replace(" ", "")
    m = _SIGNED_AMT_RE.fullmatch(cleaned)
    if not m:
        return None
    val = parse_german_decimal(m.group(2))
    return -abs(val) if m.group(1) == "-" else abs(val)


def _normalize_iban(raw: str) -> str | None:
    cleaned = re.sub(r"\s+", "", raw).upper()
    if re.fullmatch(r"[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}", cleaned):
        return cleaned
    return None


def _detect_section_header(text: str) -> tuple[str, AccountType, str | None] | None:
    """Detect a cash/card section heading (returns (label, account_type, card_last4))."""
    cleaned = re.sub(r"\s+", " ", text).strip()
    low = cleaned.lower()
    if any(
        skip in low
        for skip in (
            "dispositionskredit",
            "depotbestand",
            "steuerübersicht",
            "zinsübersicht",
            "gesamtsaldo",
            "wichtige hinweise",
            "bankkarte",
            "visa-debitkarte",
        )
    ):
        # Note: "Girokonto Dispositionskredit 0 EUR" IS the Girokonto section heading!
        if low.startswith("girokonto"):
            return "Girokonto", AccountType.CHECKING, None
        return None

    m_visa = _VISA_RE.search(cleaned)
    if m_visa:
        label = re.sub(r"\s+", " ", m_visa.group(1)).strip()
        last4 = label[-4:]
        return label, AccountType.CREDIT_CARD, last4

    if low.startswith("girokonto"):
        return "Girokonto", AccountType.CHECKING, None
    if low.startswith("verrechnungskonto"):
        return "Verrechnungskonto", AccountType.CHECKING, None
    if low.startswith("tagesgeld"):
        return "Tagesgeld PLUS-Konto", AccountType.SAVINGS, None
    if low.startswith("währungsanlagekonto"):
        return "Währungsanlagekonto", AccountType.SAVINGS, None
    return None


def _extract_overview_ibans(pages_tokens: list[list[tuple[float, float, str]]]) -> dict[str, str]:
    """Read Kontoübersicht (usually page 2) to map account names to normalized IBANs."""
    iban_by_label: dict[str, str] = {}
    in_overview = False
    pending_label: str | None = None

    for tokens in pages_tokens[:3]:
        for x, y, text in tokens:
            if y >= 735 or (0 < y <= 55):
                continue
            low = text.lower().strip()
            if "kontoübersicht" in low:
                in_overview = True
                continue
            if not in_overview:
                continue
            if "gesamtsaldo" in low:
                in_overview = False
                pending_label = None
                continue

            # Inline: "Girokonto DE00 2004 1133 ..." or "Verrechnungskonto DE00 ..."
            m_iban = _IBAN_RE.search(text)
            if m_iban:
                iban = _normalize_iban(m_iban.group(1))
                if iban:
                    prefix = text[: m_iban.start()].strip()
                    target = prefix or pending_label
                    if target:
                        key = _canonical_label_key(target)
                        if key:
                            iban_by_label[key] = iban
                    pending_label = None
                continue

            if x < 150:
                key = _canonical_label_key(text)
                if key:
                    pending_label = text
    return iban_by_label


def _canonical_label_key(label: str) -> str:
    low = label.strip().lower()
    if low.startswith("girokonto"):
        return "girokonto"
    if low.startswith("verrechnungskonto"):
        return "verrechnungskonto"
    if low.startswith("tagesgeld"):
        return "tagesgeld"
    m_v = _VISA_RE.search(label)
    if m_v:
        return f"visa_{m_v.group(1)[-4:]}"
    return ""


def _split_vorgang_and_ref(col2_lines: list[str]) -> tuple[str, str | None]:
    """Separate human transaction type ('Lastschrift / Belastung') from bank reference."""
    vorgang_parts: list[str] = []
    ref_parts: list[str] = []
    in_ref = False
    for raw in col2_lines:
        s = raw.strip()
        if not s:
            continue
        low = s.lower()
        # References contain digits + slashes or long uppercase alphanumeric IDs (no spaces)
        is_ref_like = (
            bool(re.fullmatch(r"[A-Za-z0-9/\-]{6,32}", s))
            and any(ch.isdigit() for ch in s)
            and not any(low.startswith(k) for k in _VORGANG_KNOWN_LINES)
        )
        if in_ref or is_ref_like:
            in_ref = True
            ref_parts.append(s)
        else:
            vorgang_parts.append(s)
    vorgang = " ".join(vorgang_parts).replace(" / ", " / ").strip()
    # Clean PDF line-wrap splits like "Kartenverfügun g"
    vorgang = re.sub(r"Kartenverfügun\s+g\b", "Kartenverfügung", vorgang)
    bank_ref = "".join(ref_parts).strip() or None
    return vorgang, bank_ref


def _split_counterparty_and_iban(col3_lines: list[str]) -> tuple[str | None, str | None]:
    """Extract counterparty name and optional IBAN/BIC from Column 3."""
    name_parts: list[str] = []
    cp_iban: str | None = None
    for raw in col3_lines:
        s = raw.strip()
        if not s:
            continue
        m_iban = _IBAN_RE.search(s)
        if m_iban and cp_iban is None:
            cand = _normalize_iban(m_iban.group(1))
            if cand:
                cp_iban = cand
                rem = (s[: m_iban.start()] + " " + s[m_iban.end() :]).strip()
                if rem and not re.fullmatch(r"[A-Z0-9]{8,11}", rem):
                    name_parts.append(rem)
                continue
        # Skip standalone BIC lines right below an IBAN
        if cp_iban is not None and re.fullmatch(r"[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?", s):
            continue
        name_parts.append(s)
    name = re.sub(r"\s+", " ", " ".join(name_parts)).strip() or None
    return name, cp_iban


def _extract_sepa_fields(text_lines: list[str]) -> tuple[str, dict[str, str]]:
    """Join Buchungstext cleanly and extract End-to-End-Ref, Mandatsref, Gläubiger-ID."""
    joined = "\n".join(ln.strip() for ln in text_lines if ln.strip())
    meta: dict[str, str] = {}

    m_e2e = re.search(
        r"End-to-End-Ref\.?:\s*\n?\s*([^\n]+)",
        joined,
        re.I,
    )
    if m_e2e:
        val = m_e2e.group(1).strip()
        if val and val.lower() != "nicht angegeben":
            meta["end_to_end_id"] = val

    m_mand = re.search(
        r"(?:CORE\s*/\s*)?Mandatsref\.?:\s*\n?\s*([^\n]+)",
        joined,
        re.I,
    )
    if m_mand:
        val = m_mand.group(1).strip()
        if val:
            meta["mandate_id"] = val

    m_cred = re.search(
        r"Gläubiger-ID:\s*\n?\s*([A-Z0-9]+)",
        joined,
        re.I,
    )
    if m_cred:
        meta["creditor_id"] = m_cred.group(1).strip()

    # Keep full readable single-line description (preserving all details)
    description = re.sub(r"\s+", " ", joined).strip()
    return description, meta


@dataclass
class _DraftTx:
    booked_date: date
    booked_y: float
    page_idx: int
    valuta_date: date | None = None
    amount: Decimal | None = None
    col2: list[str] = field(default_factory=list)
    col3: list[str] = field(default_factory=list)
    col4: list[str] = field(default_factory=list)


@dataclass
class _DraftSection:
    label: str
    account_type: AccountType
    card_last4: str | None
    iban: str | None
    opening_date: date | None = None
    opening_balance: Decimal | None = None
    closing_date: date | None = None
    closing_balance: Decimal | None = None
    has_col3: bool = True
    x_vorgang: float = 115.0
    x_col3: float | None = 185.0
    x_col4: float = 300.0
    x_amount: float = 470.0
    txs: list[_DraftTx] = field(default_factory=list)


def _extract_page_tokens(page: Any) -> list[tuple[float, float, str]]:
    _strip_broken_ebcdic_fontfiles(page)
    tokens: list[tuple[float, float, str]] = []

    def _visitor(text: str, cm: Any, tm: Any, _font_dict: Any, _font_size: Any) -> None:
        cleaned = text.strip()
        if not cleaned:
            return
        x = round(float(cm[0]) * float(tm[4]) + float(cm[2]) * float(tm[5]) + float(cm[4]), 1)
        y = round(float(cm[1]) * float(tm[4]) + float(cm[3]) * float(tm[5]) + float(cm[5]), 1)
        tokens.append((x, y, cleaned))

    page.extract_text(visitor_text=_visitor)
    return tokens


def _finalize_section(
    sec: _DraftSection,
    *,
    report_date: date | None,
    source_doc_key: str | None = None,
) -> FinanzreportAccountSection:
    if sec.iban:
        account_key = sec.iban
    elif sec.card_last4:
        account_key = f"visa:{sec.card_last4}"
    else:
        account_key = re.sub(r"[^a-z0-9]+", "_", sec.label.lower()).strip("_")

    canonical_txs: list[CanonicalTransaction] = []
    seen_hashes: dict[str, int] = {}
    tx_sum = Decimal("0.00")

    for draft in sec.txs:
        if draft.amount is None:
            continue
        amt = quantize_money(draft.amount)
        tx_sum += amt
        vorgang, bank_ref = _split_vorgang_and_ref(draft.col2)
        cp_name, cp_iban = _split_counterparty_and_iban(draft.col3)
        description, sepa = _extract_sepa_fields(draft.col4)
        # For Visa sections (no separate col3), derive counterparty from start of description
        if cp_name is None and not sec.has_col3 and description:
            cp_name = description[:80]

        booked_dt = datetime(
            draft.booked_date.year, draft.booked_date.month, draft.booked_date.day, tzinfo=UTC
        )
        val_date = draft.valuta_date or draft.booked_date

        # Deterministic dedup key scoped to this account + Finanzreport source
        if bank_ref:
            base_sig = f"fr|{account_key}|{draft.booked_date.isoformat()}|{amt}|{bank_ref}"
        else:
            desc_sig = re.sub(r"\s+", " ", f"{vorgang}|{cp_name or ''}|{description}").lower()[:120]
            base_sig = f"fr|{account_key}|{draft.booked_date.isoformat()}|{amt}|{desc_sig}"
        occ = seen_hashes.get(base_sig, 0)
        seen_hashes[base_sig] = occ + 1
        dedup_hash = hashlib.sha256(f"{base_sig}|{occ}".encode()).hexdigest()[:24]
        dedup_key = f"comdirect_fr:{dedup_hash}"

        raw_payload: dict[str, Any] = {
            "source": "comdirect_finanzreport_pdf",
            "account_label": sec.label,
            "vorgang": vorgang,
            "bank_reference": bank_ref,
            "valuta_date": val_date.isoformat(),
            **sepa,
        }
        if source_doc_key:
            raw_payload["source_doc_key"] = source_doc_key

        full_desc = description or vorgang or (cp_name or "Buchung")
        canonical_txs.append(
            CanonicalTransaction(
                provider="comdirect",
                account_external_id=account_key,
                dedup_key=dedup_key,
                raw_external_id=bank_ref or dedup_key,
                booked_at=booked_dt,
                value_date=val_date,
                amount=amt,
                currency="EUR",
                status=TransactionStatus.BOOKED,
                counterparty_name=cp_name,
                counterparty_iban=cp_iban,
                merchant_raw=cp_name or vorgang or None,
                description=full_desc[:2000],
                raw_payload=raw_payload,
            )
        )

    reconciled = False
    diff = Decimal("0.00")
    effective_open = sec.opening_balance
    # Newly opened card/account in its first month has no 'Alter Saldo' (starts at 0.00)
    if (
        effective_open is None
        and sec.closing_balance is not None
        and abs(sec.closing_balance - tx_sum) == Decimal("0.00")
    ):
        effective_open = Decimal("0.00")
    if effective_open is not None and sec.closing_balance is not None:
        expected_close = effective_open + tx_sum
        diff = (sec.closing_balance - expected_close).quantize(Decimal("0.01"))
        reconciled = abs(diff) == Decimal("0.00")

    return FinanzreportAccountSection(
        account_label=sec.label,
        account_key=account_key,
        account_type=sec.account_type,
        iban=sec.iban,
        card_last4=sec.card_last4,
        currency="EUR",
        report_date=report_date,
        opening_date=sec.opening_date,
        opening_balance=effective_open,
        closing_date=sec.closing_date,
        closing_balance=sec.closing_balance,
        transactions=canonical_txs,
        reconciled=reconciled,
        balance_diff=diff,
    )


def parse_finanzreport_pdf(
    pdf_bytes: bytes,
    *,
    source_doc_key: str | None = None,
) -> ParsedFinanzreport:
    """Deterministically parse a comdirect Finanzreport PDF into reconciled account sections."""
    if not pdf_bytes.startswith(b"%PDF-"):
        raise ValueError("Input is not a valid PDF document")
    digest = hashlib.sha256(pdf_bytes).hexdigest()
    try:
        reader = PdfReader(io.BytesIO(pdf_bytes))
    except Exception as exc:
        raise ValueError(f"Failed to read Finanzreport PDF: {type(exc).__name__}") from exc
    if len(reader.pages) > _MAX_FINANZREPORT_PAGES:
        raise ValueError(f"Finanzreport PDF exceeds {_MAX_FINANZREPORT_PAGES} pages")

    pages_tokens = [_extract_page_tokens(p) for p in reader.pages]

    # Report metadata (Finanzreport Nr. X per DD.MM.YYYY)
    report_number: str | None = None
    report_date: date | None = None
    for tokens in pages_tokens[:2]:
        for _, _, text in tokens:
            m_rep = re.search(
                r"Finanzreport\s+Nr\.?\s*([0-9]+)\s+per\s+([0-3][0-9]\.[01][0-9]\.[12][0-9]{3})",
                text,
                re.I,
            )
            if m_rep:
                report_number = m_rep.group(1)
                report_date = _parse_de_date(m_rep.group(2))
                break
        if report_date is not None:
            break

    overview_ibans = _extract_overview_ibans(pages_tokens)
    # Fallback: Verrechnungskonto and Girokonto often share the same IBAN
    shared_checking_iban = overview_ibans.get("girokonto") or overview_ibans.get(
        "verrechnungskonto"
    )

    sections: list[FinanzreportAccountSection] = []
    active: _DraftSection | None = None
    current_tx: _DraftTx | None = None
    pending_heading: tuple[str, AccountType, str | None] | None = None
    awaiting_balance: str | None = None  # "opening" or "closing"
    in_table_header = False

    def _flush_tx() -> None:
        nonlocal current_tx
        if active is not None and current_tx is not None:
            active.txs.append(current_tx)
        current_tx = None

    def _close_section() -> None:
        nonlocal active, awaiting_balance
        _flush_tx()
        if active is not None:
            sections.append(
                _finalize_section(active, report_date=report_date, source_doc_key=source_doc_key)
            )
            active = None
        awaiting_balance = None

    for page_idx, tokens in enumerate(pages_tokens):
        in_table_header = False
        for i, (x, y, text) in enumerate(tokens):
            # Ignore running page headers & footers (keep (0.0, 0.0) right-aligned amounts!)
            if y >= 735 or (0.0 < y <= 55.0):
                continue

            low = text.lower().strip()

            # Stop parsing transaction tables when reaching Depotbestand / Steuerübersicht / etc.
            if (
                active is not None
                and x < 120
                and any(
                    low.startswith(stop)
                    for stop in (
                        "depotbestand",
                        "steuerübersicht",
                        "zinsübersicht",
                        "wichtige hinweise",
                        "entgeltinformation",
                    )
                )
            ):
                _close_section()
                continue

            # Detect column header row ("Buchungstag")
            if low == "buchungstag" and x < 110:
                in_table_header = True
                # Look ahead within the next ~12 tokens on this page to measure column positions
                hdr_vorgang = 115.0
                hdr_col3: float | None = None
                hdr_col4 = 290.0
                hdr_amt = 480.0
                for j in range(i + 1, min(len(tokens), i + 14)):
                    hx, hy, ht = tokens[j]
                    hl = ht.lower().strip()
                    if hl.startswith("alter saldo") or _DATE_ONLY_RE.fullmatch(ht.strip()):
                        break
                    if hl.startswith("vorgang") and hx > 0:
                        hdr_vorgang = hx
                    elif hl.startswith("auftraggeber"):
                        hdr_col3 = hx if hx > 0 else 188.0
                    elif hl.startswith("buchungstext") and hx > 0:
                        hdr_col4 = hx
                    elif hl in {"ausgang", "eingang"} and hx > 400:
                        hdr_amt = min(hdr_amt, hx)

                if pending_heading is not None:
                    if active is not None:
                        _close_section()
                    lbl, atype, last4 = pending_heading
                    pending_heading = None
                    ckey = _canonical_label_key(lbl)
                    iban = overview_ibans.get(ckey)
                    if iban is None and atype == AccountType.CHECKING:
                        iban = shared_checking_iban
                    active = _DraftSection(
                        label=lbl,
                        account_type=atype,
                        card_last4=last4,
                        iban=iban,
                        has_col3=hdr_col3 is not None,
                        x_vorgang=hdr_vorgang,
                        x_col3=hdr_col3,
                        x_col4=hdr_col4,
                        x_amount=hdr_amt - 55.0,
                    )
                elif active is not None:
                    # Page continuation of the SAME section: refresh column x-coordinates
                    active.x_vorgang = hdr_vorgang
                    active.x_col3 = hdr_col3
                    active.has_col3 = hdr_col3 is not None
                    active.x_col4 = hdr_col4
                    active.x_amount = hdr_amt - 55.0
                continue

            if in_table_header:
                if low in {
                    "valuta",
                    "vorgang",
                    "referenz",
                    "auftraggeber/empfänger",
                    "iban/bic",
                    "buchungstext",
                    "buchungstext ausgang",
                    "ausgang",
                    "eingang",
                }:
                    continue
                in_table_header = False

            # Detect new section heading (only when outside an active table OR right after closing)
            if active is None and x < 110:
                hdr = _detect_section_header(text)
                if hdr is not None:
                    # Make sure this isn't inside Kontoübersicht (which has Gesamtsaldo below it)
                    if not _IBAN_RE.search(text):
                        pending_heading = hdr
                    continue

            if active is None:
                continue

            # Handle "Alter Saldo" and "Neuer Saldo" lines (inline or split across 2-3 tokens)
            if low.startswith("alter saldo"):
                awaiting_balance = "opening"
                dt = _parse_de_date(text)
                if dt is not None:
                    active.opening_date = dt
                for tok in text.split():
                    val = _parse_signed_eur(tok)
                    if val is not None:
                        active.opening_balance = val
                        awaiting_balance = None
                continue

            if low.startswith("neuer saldo"):
                _flush_tx()
                awaiting_balance = "closing"
                dt = _parse_de_date(text)
                if dt is not None:
                    active.closing_date = dt
                for tok in text.split():
                    val = _parse_signed_eur(tok)
                    if val is not None:
                        active.closing_balance = val
                        _close_section()
                continue

            if awaiting_balance is not None:
                matched_any = False
                dt = _parse_de_date(text)
                if dt is not None:
                    if awaiting_balance == "opening" and active.opening_date is None:
                        active.opening_date = dt
                        matched_any = True
                    elif awaiting_balance == "closing" and active.closing_date is None:
                        active.closing_date = dt
                        matched_any = True
                for tok in text.split():
                    val = _parse_signed_eur(tok)
                    if val is not None:
                        if awaiting_balance == "opening":
                            active.opening_balance = val
                            awaiting_balance = None
                            matched_any = True
                            break
                        if awaiting_balance == "closing":
                            active.closing_balance = val
                            _close_section()
                            matched_any = True
                            break
                if matched_any:
                    continue
                # If something else appeared before opening balance was found, fall through
                if awaiting_balance == "opening":
                    awaiting_balance = None

            # Transaction row classification by exact column x-coordinate
            x_date_max = active.x_vorgang - 5.0
            x_col2_max = (active.x_col3 if active.x_col3 is not None else active.x_col4) - 5.0
            x_col3_max = active.x_col4 - 5.0

            # Column 5: Signed transaction amount (x >= x_amount OR (x == 0, y == 0))
            signed_val = _parse_signed_eur(text)
            if signed_val is not None and (x >= active.x_amount or (x == 0.0 and y == 0.0)):
                if current_tx is not None:
                    current_tx.amount = signed_val
                continue

            # Column 1: Buchungstag / Valuta date (handles optional leading 'A' marker on Visa)
            if x < x_date_max and _DATE_ONLY_RE.fullmatch(text):
                parsed_d = _parse_de_date(text)
                if parsed_d is not None:
                    if (
                        current_tx is not None
                        and current_tx.valuta_date is None
                        and current_tx.page_idx == page_idx
                        and 0.0 < (current_tx.booked_y - y) <= 24.0
                    ):
                        current_tx.valuta_date = parsed_d
                    else:
                        _flush_tx()
                        current_tx = _DraftTx(booked_date=parsed_d, booked_y=y, page_idx=page_idx)
                continue

            if current_tx is None:
                continue

            # Column 2: Vorgang / Referenz
            if x < x_col2_max:
                current_tx.col2.append(text)
            # Column 3: Auftraggeber / Empfänger / IBAN / BIC (when present)
            elif active.x_col3 is not None and x < x_col3_max:
                current_tx.col3.append(text)
            # Column 4: Buchungstext (handle right-edge merged amount like "...007 -4,99",
            # excluding foreign-currency wraps like "... Betrag: -60,29")
            elif x < active.x_amount:
                m_tail = _TRAILING_SIGNED_AMT_RE.search(text)
                if m_tail and current_tx.amount is None:
                    left = text[: m_tail.start()].strip()
                    if not left.lower().endswith("betrag:"):
                        tail_val = _parse_signed_eur(m_tail.group(1))
                        if tail_val is not None:
                            current_tx.amount = tail_val
                            if left:
                                current_tx.col4.append(left)
                            continue
                current_tx.col4.append(text)

    if active is not None:
        _close_section()

    return ParsedFinanzreport(
        report_number=report_number,
        report_date=report_date,
        sha256=digest,
        sections=sections,
    )
