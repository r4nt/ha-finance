"""Deterministic German PDF statement parser for Trade Republic documents.

Parses Wertpapierabrechnung (Buy/Sell/Sparplan), Dividende/Ausschüttung, and
Vorabpauschale/Steuerabrechnung PDFs into CanonicalBrokerageEvent + CanonicalTaxLine
with strict fail-closed Decimal reconciliation checks.
"""

from __future__ import annotations

import hashlib
import io
import re
from datetime import date
from decimal import Decimal, InvalidOperation
from typing import Any

from pypdf import PdfReader

from app.domain.models import (
    BrokerageEventType,
    BrokerageTaxType,
    CanonicalBrokerageEvent,
    CanonicalTaxLine,
    quantize_money,
)

TR_DEPOT_ACCOUNT_ID = "trade_republic:depot"
_MATH_TOLERANCE = Decimal("0.02")
_MAX_PDF_PAGES = 25
_MAX_PDF_TEXT_CHARS = 200_000
_MAX_UNIT_ABS = Decimal("1000000000000")

ISIN_RE = re.compile(r"\b([A-Z]{2}[A-Z0-9]{9}[0-9])\b", re.ASCII)
_ISIN_RE = ISIN_RE
_LABELED_ISIN_RE = re.compile(r"ISIN[:\s]+([A-Z]{2}[A-Z0-9]{9}[0-9])\b", re.I | re.ASCII)
_DATE_RE = re.compile(r"\b([0-9]{2})\.([0-9]{2})\.([0-9]{4})\b", re.ASCII)
# Non-backtracking sign prefix (at most 2 spaces) eliminates O(N^2) ReDoS on blank runs
_AMOUNT_TOKEN_RE = re.compile(
    r"((?:[+\-\u2212]\s{0,2})?(?:[0-9]{1,3}(?:\.[0-9]{3})*,[0-9]{1,6}|[0-9]+(?:[.,][0-9]{1,6})?))"
    r"(?:\s*(EUR|USD|CHF|GBP|€|\$))?"
)
_CURRENCY_MAP = {"EUR": "EUR", "€": "EUR", "USD": "USD", "$": "USD", "CHF": "CHF", "GBP": "GBP"}
_COUNTRY_ALIASES = {
    **{c: c for c in ("US", "DE", "IE", "CH", "FR", "GB", "NL", "CA", "JP", "LU", "AT")},
    "USA": "US",
    "U.S.": "US",
    "IRLAND": "IE",
    "SCHWEIZ": "CH",
    "FRANKREICH": "FR",
    "UK": "GB",
    "KANADA": "CA",
    "JAPAN": "JP",
}

_FEE_LINE_RE = re.compile(
    r"\b(?:fremdkostenzuschlag|ordergeb[uü]hr|handelsplatzgeb[uü]hr|provision|geb[uü]hr)\b", re.I
)
_NET_LINE_RE = re.compile(r"\b(?:ausmachender\s+betrag|gesamtbetrag|endbetrag|gesamt)\b", re.I)
_GROSS_LINE_RE = re.compile(
    r"(?:kurswert|bruttobetrag|brutto|zwischensumme|ertragsbetrag|"
    r"aussch[uü]ttungsbetrag|dividendenbetrag|(?<!ausmachender\s)(?<!gesamt)(?<!steuer)\bbetrag\b)",
    re.I,
)
_QTY_PATTERNS = (
    re.compile(r"(?:anzahl|st[uü]ck|menge)[:\s]+([0-9][0-9.,]*)\s*(?:stk\.?|st[uü]ck)?", re.I),
    re.compile(r"\b([0-9][0-9.,]*)\s*stk\.?\b", re.I),
)
_PRICE_RE = re.compile(
    r"(?:ausf[uü]hrungskurs|kurs|dividende\s+je\s+(?:aktie|anteil)|"
    r"aussch[uü]ttung\s+je\s+anteil)[:\s]+([0-9][0-9.,]*)\s*(EUR|USD|CHF|GBP|€|\$)?",
    re.I,
)
_TRADE_DATE_LABELS = (
    "ausführungsdatum",
    "ausfuehrungsdatum",
    "ausführung",
    "ausfuehrung",
    "handelstag",
    "execution",
    "ex-tag",
    "abrechnung vom",
    "datum",
)
_SETTLEMENT_DATE_LABELS = ("valuta", "wertstellung", "zahltag", "buchungstag")
_EVENT_TYPE_RULES: tuple[tuple[str, BrokerageEventType], ...] = (
    (r"vorabpauschale", BrokerageEventType.VORABPAUSCHALE),
    (r"dividende", BrokerageEventType.DIVIDEND),
    (r"aussch[uü]ttung|ausschuettung|ertragsabrechnung", BrokerageEventType.DISTRIBUTION),
    (r"\b(?:verkauf|sell)\b", BrokerageEventType.SELL),
    (r"\b(?:kauf|sparplanausf[uü]hrung|sparplan|buy)\b", BrokerageEventType.BUY),
    (r"\b(?:zinsabrechnung|zinszahlung|zinsen)\b", BrokerageEventType.INTEREST),
    (
        r"\b(?:steuerabrechnung|steuerkorrektur|steuerausgleich)\b",
        BrokerageEventType.TAX_ADJUSTMENT,
    ),
)
COMMON_TAX_RULES: tuple[tuple[tuple[str, ...], BrokerageTaxType, bool], ...] = (
    (("kapitalertragsteuer",), BrokerageTaxType.CAPITAL_GAINS_TAX, False),
    (
        ("solidaritätszuschlag", "solidaritaetszuschlag"),
        BrokerageTaxType.SOLIDARITY_SURCHARGE,
        False,
    ),
    (("kirchensteuer",), BrokerageTaxType.CHURCH_TAX, False),
    (("quellensteuer", "withholding"), BrokerageTaxType.WITHHOLDING_TAX, True),
)
_TAX_LINE_RULES: tuple[tuple[tuple[str, ...], BrokerageTaxType, bool], ...] = (
    *COMMON_TAX_RULES,
    (("steuererstattung", "steuerrückerstattung"), BrokerageTaxType.TAX_REFUND, False),
)


def parse_german_decimal(raw: str) -> Decimal:
    """Parse a German-formatted number like '1.234,56' or '-12,34' into Decimal."""
    cleaned = raw.strip().replace("\u2212", "-").replace(" ", "")
    for sym in _CURRENCY_MAP:
        cleaned = cleaned.replace(sym, "")
    if not cleaned:
        raise ValueError("Empty decimal value")
    if "," in cleaned:
        cleaned = cleaned.replace(".", "").replace(",", ".")
    try:
        val = Decimal(cleaned)
    except InvalidOperation as exc:
        raise ValueError(f"Invalid German decimal value: {raw!r}") from exc
    if not val.is_finite():
        raise ValueError(f"Non-finite decimal value: {raw!r}")
    return val


def _extract_last_amount(line: str) -> tuple[Decimal, str | None] | None:
    matches = list(_AMOUNT_TOKEN_RE.finditer(_DATE_RE.sub(" ", line)))
    if not matches:
        return None
    chosen = next((m for m in reversed(matches) if m.group(2)), matches[-1])
    return (
        parse_german_decimal(chosen.group(1)),
        _CURRENCY_MAP.get(chosen.group(2).upper()) if chosen.group(2) else None,
    )


def _extract_dates(lines: list[str]) -> tuple[date, date | None]:
    trade_dt = settle_dt = first_any = None
    for line in lines:
        lower = line.lower()
        for m in _DATE_RE.finditer(line):
            day, month, year = int(m.group(1)), int(m.group(2)), int(m.group(3))
            if not (1990 <= year <= 2100):
                continue
            try:
                parsed = date(year, month, day)
            except ValueError:
                continue
            first_any = first_any or parsed
            if trade_dt is None and any(lbl in lower for lbl in _TRADE_DATE_LABELS):
                trade_dt = parsed
            if settle_dt is None and any(lbl in lower for lbl in _SETTLEMENT_DATE_LABELS):
                settle_dt = parsed
    if (resolved := trade_dt or settle_dt or first_any) is None:
        raise ValueError("Could not find a valid German date (DD.MM.YYYY) in Trade Republic PDF")
    return resolved, settle_dt


def _detect_event_type(text: str) -> BrokerageEventType:
    lower = text.lower()
    for pat, ev_type in _EVENT_TYPE_RULES:
        if re.search(pat, lower):
            return ev_type
    raise ValueError("Unrecognized Trade Republic PDF document type")


def _extract_isin_and_name(lines: list[str], full_text: str) -> tuple[str | None, str | None]:
    m = _LABELED_ISIN_RE.search(full_text) or _ISIN_RE.search(full_text)
    isin = m.group(1).upper() if m else None
    name: str | None = None
    if isin:
        for idx, line in enumerate(lines):
            if isin not in line:
                continue
            before = line.split("ISIN", 1)[0].split(isin, 1)[0].strip(" :-\t")
            if before and not re.fullmatch(r"(?:position|wertpapier|papier)", before, re.I):
                name = " ".join(before.split())[:200]
            elif idx > 0:
                prev = " ".join(lines[idx - 1].split()).strip(" :-")
                if prev and not re.match(
                    r"^(?:position|wertpapier|anzahl|kurs|betrag|abrechnung|datum)", prev, re.I
                ):
                    name = prev[:200]
            break
    return isin, name


def detect_withholding_jurisdiction(line: str, isin: str | None) -> str:
    upper = line.upper()
    for token, iso2 in _COUNTRY_ALIASES.items():
        if re.search(rf"(?:^|[\s(\-/]){re.escape(token)}(?:[\s)\-/]|$)", upper):
            return iso2
    return isin[:2] if isin and len(isin) >= 2 and isin[:2].isalpha() and isin[:2] != "DE" else "XX"


def _extract_fields(
    lines: list[str], *, event_type: BrokerageEventType, isin: str | None
) -> dict[str, Any]:
    quantity = unit_price = trade_currency = gross_amount = net_amount = None
    settlement_currency, fees_total, has_fees = "EUR", Decimal("0"), False
    tax_lines: list[CanonicalTaxLine] = []
    vorab_candidates: list[tuple[Decimal, bool, str]] = []

    for stripped in (ln.strip() for ln in lines if ln.strip()):
        lower = stripped.lower()
        if quantity is None:
            for pat in _QTY_PATTERNS:
                if qm := pat.search(stripped):
                    quantity = parse_german_decimal(qm.group(1))
                    break
        if unit_price is None and (pm := _PRICE_RE.search(stripped)):
            unit_price = parse_german_decimal(pm.group(1))
            if pm.group(2):
                trade_currency = _CURRENCY_MAP.get(pm.group(2).upper())

        if (amt_ccy := _extract_last_amount(stripped)) is None:
            continue

        for keywords, tax_type, is_withholding in _TAX_LINE_RULES:
            if any(kw in lower for kw in keywords):
                jur = detect_withholding_jurisdiction(stripped, isin) if is_withholding else "DE"
                tax_lines.append(
                    CanonicalTaxLine(
                        tax_type=tax_type,
                        jurisdiction=jur,
                        amount=quantize_money(abs(amt_ccy[0])),
                        currency=amt_ccy[1] or settlement_currency,
                    )
                )
                break
        else:
            if "vorabpauschale" in lower:
                vorab_candidates.append(
                    (
                        amt_ccy[0],
                        "steuer" in lower or "abzug" in lower,
                        amt_ccy[1] or settlement_currency,
                    )
                )
            elif _FEE_LINE_RE.search(stripped):
                fees_total += abs(amt_ccy[0])
                has_fees = True
                settlement_currency = amt_ccy[1] or settlement_currency
            elif _NET_LINE_RE.search(stripped):
                net_amount = amt_ccy[0]
                settlement_currency = amt_ccy[1] or settlement_currency
            elif gross_amount is None and _GROSS_LINE_RE.search(stripped):
                gross_amount = abs(amt_ccy[0])
                settlement_currency = amt_ccy[1] or settlement_currency

    if vorab_candidates:
        existing_tax_sum = sum((abs(tl.amount) for tl in tax_lines), Decimal("0"))
        for raw_amt, explicit_tax, ccy in vorab_candidates:
            matches_net_as_tax = (
                net_amount is not None
                and abs(abs(net_amount) - (existing_tax_sum + abs(raw_amt) + fees_total))
                <= _MATH_TOLERANCE
            )
            if explicit_tax or not tax_lines or matches_net_as_tax:
                tax_lines.append(
                    CanonicalTaxLine(
                        tax_type=BrokerageTaxType.VORABPAUSCHALE_TAX,
                        jurisdiction="DE",
                        amount=abs(raw_amt),
                        currency=ccy,
                    )
                )
            elif raw_amt > 0:
                tax_lines = [
                    tl.model_copy(update={"taxable_base": raw_amt})
                    if tl.jurisdiction == "DE" and tl.taxable_base is None
                    else tl
                    for tl in tax_lines
                ]
                if gross_amount is None and event_type == BrokerageEventType.VORABPAUSCHALE:
                    gross_amount = raw_amt

    return {
        "quantity": quantity,
        "unit_price": unit_price,
        "trade_currency": trade_currency or settlement_currency,
        "settlement_currency": settlement_currency,
        "gross_amount": gross_amount,
        "net_amount": net_amount,
        "fees": fees_total if has_fees else None,
        "tax_lines": tax_lines,
    }


def _reconcile_and_normalize_net(
    *,
    event_type: BrokerageEventType,
    gross_amount: Decimal | None,
    fees: Decimal | None,
    tax_lines: list[CanonicalTaxLine],
    net_amount: Decimal | None,
) -> Decimal:
    """Enforce fail-closed deterministic reconciliation within 0.02 EUR tolerance."""
    if net_amount is None or (gross_amount is None and not tax_lines):
        raise ValueError(
            "Trade Republic PDF missing required reconciliation amounts (net and gross/tax)"
        )
    fees_abs = abs(fees) if fees is not None else Decimal("0")
    net_taxes = sum(
        (
            -abs(tl.amount) if tl.tax_type == BrokerageTaxType.TAX_REFUND else abs(tl.amount)
            for tl in tax_lines
        ),
        Decimal("0"),
    )

    expected: Decimal | None = None
    actual: Decimal = net_amount
    if event_type == BrokerageEventType.BUY:
        actual = abs(net_amount)
        if gross_amount is not None:
            expected = abs(gross_amount) + fees_abs + net_taxes
    elif event_type in {
        BrokerageEventType.SELL,
        BrokerageEventType.DIVIDEND,
        BrokerageEventType.DISTRIBUTION,
        BrokerageEventType.INTEREST,
    }:
        if gross_amount is not None:
            expected = abs(gross_amount) - fees_abs - net_taxes
    elif event_type == BrokerageEventType.VORABPAUSCHALE:
        actual = abs(net_amount)
        if tax_lines or fees_abs > 0:
            expected = net_taxes + fees_abs
    elif event_type == BrokerageEventType.TAX_ADJUSTMENT and tax_lines:
        actual, expected = abs(net_amount), abs(net_taxes)

    if expected is not None and abs(actual - expected) > _MATH_TOLERANCE:
        raise ValueError(
            f"Trade Republic PDF math mismatch ({event_type.value.upper()}): "
            f"expected {expected}, got {actual}"
        )
    if event_type in {BrokerageEventType.BUY, BrokerageEventType.VORABPAUSCHALE}:
        return -abs(net_amount)
    return net_amount


def _extract_pdf_text(pdf_bytes: bytes) -> str:
    if not pdf_bytes.startswith(b"%PDF-"):
        raise ValueError("Input is not a valid PDF document (missing %PDF- header)")
    try:
        reader = PdfReader(io.BytesIO(pdf_bytes))
        if len(reader.pages) > _MAX_PDF_PAGES:
            raise ValueError(f"PDF exceeds maximum allowed page count ({_MAX_PDF_PAGES})")
        pages: list[str] = []
        total_chars = 0
        for page in reader.pages:
            page_text = (page.extract_text() or "").strip()
            total_chars += len(page_text)
            if total_chars > _MAX_PDF_TEXT_CHARS:
                raise ValueError(f"PDF text exceeds maximum length ({_MAX_PDF_TEXT_CHARS} chars)")
            if page_text:
                pages.append(page_text)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"Failed to read PDF: {type(exc).__name__}") from exc
    if not (text := "\n".join(pages).strip()):
        raise ValueError("PDF contains no extractable text")
    return text


def parse_trade_republic_pdf(pdf_bytes: bytes) -> CanonicalBrokerageEvent:
    """Deterministically parse a Trade Republic PDF byte buffer into a CanonicalBrokerageEvent."""
    digest = hashlib.sha256(pdf_bytes).hexdigest()
    text = _extract_pdf_text(pdf_bytes)
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    event_type = _detect_event_type(text)
    trade_date, settlement_date = _extract_dates(lines)
    isin, name = _extract_isin_and_name(lines, text)
    fields = _extract_fields(lines, event_type=event_type, isin=isin)
    normalized_net = quantize_money(
        _reconcile_and_normalize_net(
            event_type=event_type,
            gross_amount=fields["gross_amount"],
            fees=fields["fees"],
            tax_lines=fields["tax_lines"],
            net_amount=fields["net_amount"],
        )
    )
    qty, unit_px = fields["quantity"], fields["unit_price"]
    if qty is not None and abs(qty) >= _MAX_UNIT_ABS:
        raise ValueError("Parsed PDF quantity exceeds allowed range")
    if unit_px is not None and abs(unit_px) >= _MAX_UNIT_ABS:
        raise ValueError("Parsed PDF unit price exceeds allowed range")
    gross = quantize_money(fields["gross_amount"]) if fields["gross_amount"] is not None else None
    fees = quantize_money(fields["fees"]) if fields["fees"] is not None else None
    quantized_taxes = [
        tl.model_copy(
            update={
                "amount": quantize_money(tl.amount),
                "taxable_base": (
                    quantize_money(tl.taxable_base) if tl.taxable_base is not None else None
                ),
            }
        )
        for tl in fields["tax_lines"]
    ]
    dedup_key = f"tr:pdf:{digest[:24]}"
    return CanonicalBrokerageEvent(
        provider="trade_republic",
        account_external_id=TR_DEPOT_ACCOUNT_ID,
        event_type=event_type,
        isin=isin,
        name=name,
        quantity=qty,
        unit_price=unit_px,
        gross_amount=gross,
        net_amount=normalized_net,
        fees=fees,
        trade_currency=fields["trade_currency"],
        settlement_currency=fields["settlement_currency"],
        trade_date=trade_date,
        settlement_date=settlement_date,
        tax_year=trade_date.year,
        dedup_key=dedup_key,
        raw_external_id=dedup_key,
        tax_lines=quantized_taxes,
        raw_payload={
            "source": "trade_republic_pdf",
            "sha256": digest,
            "event_type": event_type.value,
            "isin": isin,
            "trade_date": trade_date.isoformat(),
        },
    )
