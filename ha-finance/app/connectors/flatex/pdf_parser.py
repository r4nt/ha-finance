"""Deterministic German PDF statement parser for flatex PostBox documents.

Supports historical and modern German flatex bank entities (`biw AG`, `FinTech Group Bank AG`,
`flatex Bank AG`, `flatexDEGIRO Bank AG`):
- `Wertpapierabrechnung Kauf/Verkauf Fonds/Zertifikate` (single-order ETF/fund buys & sells)
- `Sammelabrechnung (Wertpapierkauf/-verkauf)` (single- or multi-page/multi-order trades)
- `Ertragsmitteilung - ausschüttender/teilthesaurierender Fonds` (ETF/fund distributions, incl. FX)
- `Dividendengutschrift` & `Storno Dividendengutschrift` (stock dividends and cancellations)
- Cleanly rejects non-transaction documents (including InvStG 2018 § 56 `Fiktive Veräußerung`
  deemed-disposal notices, `Auftragsstreichung`, `STEUERREPORT`, `STEUERBESCHEINIGUNG`,
  `Jährliche Kosteninformation`, and blanket `Depotübertrag` application forms) so they remain
  archived in DocumentVault without corrupting FIFO lots.
"""

from __future__ import annotations

import hashlib
import io
import re
from datetime import date
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any

from pypdf import PdfReader

from app.connectors.trade_republic.pdf_parser import parse_german_decimal
from app.domain.models import (
    BrokerageEventType,
    BrokerageTaxType,
    CanonicalBrokerageEvent,
    CanonicalTaxLine,
    quantize_money,
)

FLATEX_DEFAULT_DEPOT_ACCOUNT_ID = "flatex:depot"
_MATH_TOLERANCE = Decimal("0.05")
_MAX_PDF_PAGES = 40
_MAX_PDF_TEXT_CHARS = 300_000
_CCY = r"(?:EUR|USD|CHF|GBP|CAD|AUD|JPY|SEK|NOK|DKK|HKD)"

_NON_TX_RE = re.compile(
    r"(?:fiktive\s+ver[äa]u[ßs]erung|"
    r"auftragsstreichung|orderstreichung|auftragsbest[äa]tigung|"
    r"(?<!im\s)\bsteuerreport\s+\d{2}\.\d{2}\.\d{4}|\bsaldenmitteilung\b|\bsaldenbest[äa]tigung\b|"
    r"\bdepotauszug\b|\bkontoauszug\b|"
    r"(?<!keine\s)\bsteuerbescheinigung\b|jahressteuerbescheinigung|"
    r"ertr[äa]gnisaufstellung|"
    r"j[äa]hrliche\s+kosteninformation|kosteninformation|ex[\s-]?ante|"
    r"basisinformationsblatt|"
    r"pflichtangaben\s+zum\s+depot[üu]bertrag|depot[üu]bertrag\s+an\s+)",
    re.I,
)

_ORDER_HEADER_RE = re.compile(
    r"Nr\.([0-9A-Za-z/_-]+)\s+(Kauf|Verkauf)\s+(.+?)\s+\(([A-Z]{2}[A-Z0-9]{10})(?:/([A-Z0-9]{6}))?\)",
    re.I,
)
_INCOME_HEADER_RE = re.compile(
    r"Nr\.([0-9A-Za-z/_-]+)\s+(?!Kauf\b|Verkauf\b)(.+?)\s+\(([A-Z]{2}[A-Z0-9]{10})(?:/([A-Z0-9]{6}))?\)",
    re.I,
)
_DATE_RE = re.compile(r"\b([0-3][0-9])\.([01][0-9])\.([12][0-9]{3})\b")


def _normalize_text(raw: str) -> str:
    return (
        raw.replace("\ufb02", "fl")
        .replace("\ufb01", "fi")
        .replace("\u00a0", " ")
        .replace("\u2212", "-")
    )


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
            page_text = _normalize_text(page.extract_text() or "").strip()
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


def _round_cents(val: Decimal) -> Decimal:
    return val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _parse_signed_de_decimal(raw: str) -> Decimal:
    s = raw.strip().replace("\u2212", "-").replace(" ", "")
    neg = False
    if s.endswith("-"):
        neg = True
        s = s[:-1]
    elif s.endswith("+"):
        s = s[:-1]
    if s.startswith("-"):
        neg = not neg
        s = s[1:]
    elif s.startswith("+"):
        s = s[1:]
    val = parse_german_decimal(s)
    return -abs(val) if neg else val


def _extract_date(text: str, label_re: str) -> date | None:
    m = re.search(rf"{label_re}\s*:?\s*([0-3][0-9])\.([01][0-9])\.([12][0-9]{{3}})", text, re.I)
    if not m:
        return None
    try:
        return date(int(m.group(3)), int(m.group(2)), int(m.group(1)))
    except ValueError:
        return None


def _extract_labeled_money(text: str, label_re: str) -> tuple[Decimal, str] | None:
    """Extract a labeled monetary value on one line ('EUR 12,34' or '12,34 EUR')."""
    pattern = re.compile(
        rf"(?:{label_re})[ \t]*:?[ \t]*"
        rf"(?:(?P<ccy1>{_CCY})[ \t]+(?P<amt1>[+-]?\d[\d.]*,\d{{2,6}}-?)"
        rf"|(?P<amt2>[+-]?\d[\d.]*,\d{{2,6}}-?)[ \t]+(?P<ccy2>{_CCY}))",
        re.I,
    )
    m = pattern.search(text)
    if not m:
        return None
    amt_str = m.group("amt1") or m.group("amt2")
    ccy_str = m.group("ccy1") or m.group("ccy2")
    if not amt_str or not ccy_str:
        return None
    try:
        return _parse_signed_de_decimal(amt_str), ccy_str.upper()
    except (InvalidOperation, ValueError):
        return None


def _extract_labeled_decimal(text: str, label_re: str) -> Decimal | None:
    m = re.search(
        rf"(?:{label_re})[ \t]*:?[ \t]*([+-]?\d[\d.]*(?:,\d+)?)",
        text,
        re.I,
    )
    if not m:
        return None
    try:
        return _parse_signed_de_decimal(m.group(1))
    except (InvalidOperation, ValueError):
        return None


def _clean_name(raw: str) -> str:
    return re.sub(r"\s+", " ", raw).strip(" ,;-")[:160]


def _extract_de_tax_lines(
    block: str,
    *,
    einbeh_steuer: tuple[Decimal, str] | None,
    teilfreistellung_rate: Decimal | None = None,
) -> list[CanonicalTaxLine]:
    """Build German tax lines from KapESt/Soli/KiSt breakdown, falling back to Einbeh. Steuer."""
    tax_lines: list[CanonicalTaxLine] = []
    kapest = _extract_labeled_money(block, r"Kapitalertragsteuer")
    soli = _extract_labeled_money(block, r"Solidarit[äa]tszuschlag")
    kist = _extract_labeled_money(block, r"Kirchensteuer")

    breakdown_items = [
        (BrokerageTaxType.CAPITAL_GAINS_TAX, kapest),
        (BrokerageTaxType.SOLIDARITY_SURCHARGE, soli),
        (BrokerageTaxType.CHURCH_TAX, kist),
    ]
    non_zero_breakdown = [
        (ttype, pair) for ttype, pair in breakdown_items if pair is not None and pair[0] != 0
    ]

    if non_zero_breakdown:
        for ttype, (amt, ccy) in non_zero_breakdown:
            if amt < 0:
                tax_lines.append(
                    CanonicalTaxLine(
                        tax_type=BrokerageTaxType.TAX_REFUND,
                        jurisdiction="DE",
                        amount=quantize_money(abs(amt)),
                        currency=ccy,
                        teilfreistellung_rate=teilfreistellung_rate,
                    )
                )
            else:
                tax_lines.append(
                    CanonicalTaxLine(
                        tax_type=ttype,
                        jurisdiction="DE",
                        amount=quantize_money(amt),
                        currency=ccy,
                        teilfreistellung_rate=teilfreistellung_rate,
                    )
                )
        return tax_lines

    if einbeh_steuer is not None and einbeh_steuer[0] != 0:
        amt, ccy = einbeh_steuer
        tax_lines.append(
            CanonicalTaxLine(
                tax_type=(
                    BrokerageTaxType.TAX_REFUND if amt < 0 else BrokerageTaxType.CAPITAL_GAINS_TAX
                ),
                jurisdiction="DE",
                amount=quantize_money(abs(amt)),
                currency=ccy,
                teilfreistellung_rate=teilfreistellung_rate,
            )
        )
    return tax_lines


def _parse_trade_blocks(
    text: str,
    matches: list[re.Match[str]],
    *,
    source_hash: str,
    account_external_id: str,
) -> list[CanonicalBrokerageEvent]:
    header_part = text[: matches[0].start()]
    header_trade_date = _extract_date(header_part, r"Schlusstag") or _extract_date(
        header_part, r"Auftragsdatum"
    )
    header_valuta = _extract_date(header_part, r"Valuta")

    events: list[CanonicalBrokerageEvent] = []
    for idx, m in enumerate(matches):
        start = m.start()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        block = text[start:end]

        order_no = m.group(1).strip()
        side = m.group(2).strip().lower()
        ev_type = BrokerageEventType.BUY if side == "kauf" else BrokerageEventType.SELL
        sec_name = _clean_name(m.group(3))
        isin = m.group(4).upper()
        wkn = m.group(5).upper() if m.group(5) else None

        trade_date = (
            _extract_date(block, r"Schlusstag")
            or header_trade_date
            or _extract_date(block, r"Valuta")
            or header_valuta
        )
        if trade_date is None:
            raise ValueError(f"flatex {side.upper()} {order_no}: missing Schlusstag/Valuta date")
        settlement_date = _extract_date(block, r"Valuta") or header_valuta

        qty_match = re.search(
            r"(?:davon\s+ausgef\.|Ausgef[üu]hrt)\s*:?\s*([\d.,]+)\s*St\.", block, re.I
        )
        if not qty_match:
            raise ValueError(f"flatex {side.upper()} {order_no}: missing executed quantity")
        quantity = parse_german_decimal(qty_match.group(1))
        if quantity <= 0:
            raise ValueError(f"flatex {side.upper()} {order_no}: non-positive quantity")

        kurs = _extract_labeled_money(block, r"(?<!Devisen)Kurs")
        kurswert = _extract_labeled_money(block, r"Kurswert")
        endbetrag = _extract_labeled_money(block, r"Endbetrag")
        if endbetrag is None:
            raise ValueError(f"flatex {side.upper()} {order_no}: missing Endbetrag")
        net_amount, settlement_ccy = endbetrag

        fx_rate = _extract_labeled_decimal(block, r"Devisenkurs")
        if fx_rate is not None and fx_rate <= 0:
            fx_rate = None

        if kurswert is not None:
            gross_raw, trade_ccy = kurswert
            gross_native = abs(gross_raw)
        elif kurs is not None:
            trade_ccy = kurs[1]
            gross_native = _round_cents(quantity * abs(kurs[0]))
        else:
            raise ValueError(f"flatex {side.upper()} {order_no}: missing Kurswert and Kurs")

        if trade_ccy != settlement_ccy and fx_rate is not None:
            gross_settle = _round_cents(gross_native / fx_rate)
        else:
            gross_settle = gross_native

        # Sum top-level fee lines only (Provision + Eigene Spesen + Fremde Spesen);
        # ignore the '* Enthalten sind folgende Gebühren' sub-breakdown to avoid double counting.
        fees_total = Decimal("0")
        for fee_label in (r"Provision", r"Eigene\s+Spesen", r"\*?Fremde\s+Spesen"):
            fee_pair = _extract_labeled_money(block, fee_label)
            if fee_pair is not None:
                f_amt, f_ccy = fee_pair
                if f_ccy != settlement_ccy and fx_rate is not None:
                    f_amt = _round_cents(f_amt / fx_rate)
                fees_total += abs(f_amt)

        einbeh_steuer = _extract_labeled_money(block, r"\*{0,2}Einbeh\.\s*Steuer")
        tax_lines = _extract_de_tax_lines(block, einbeh_steuer=einbeh_steuer)
        # Signed tax impact on cash: positive = withheld tax (reduces proceeds / adds cash out),
        # negative = tax refund / Zwischengewinn credit (reduces cash out / increases proceeds).
        signed_tax = Decimal("0")
        if einbeh_steuer is not None:
            t_amt, t_ccy = einbeh_steuer
            signed_tax = (
                _round_cents(t_amt / fx_rate)
                if t_ccy != settlement_ccy and fx_rate is not None
                else t_amt
            )
        else:
            for tl in tax_lines:
                signed_tax += (
                    -abs(tl.amount)
                    if tl.tax_type == BrokerageTaxType.TAX_REFUND
                    else abs(tl.amount)
                )

        if ev_type == BrokerageEventType.BUY:
            expected_net = -(gross_settle + fees_total + signed_tax)
        else:
            expected_net = gross_settle - fees_total - signed_tax

        if abs(net_amount - expected_net) > _MATH_TOLERANCE:
            raise ValueError(
                f"flatex {side.upper()} {order_no} math mismatch: "
                f"expected Endbetrag {expected_net} {settlement_ccy}, "
                f"got {net_amount} {settlement_ccy}"
            )

        unit_price = (
            abs(kurs[0])
            if kurs is not None and kurs[1] == settlement_ccy
            else (gross_settle / quantity).quantize(Decimal("0.000001"))
        )
        dedup_key = f"flatex:order:{order_no}"
        events.append(
            CanonicalBrokerageEvent(
                provider="flatex",
                account_external_id=account_external_id,
                event_type=ev_type,
                isin=isin,
                wkn=wkn,
                name=sec_name,
                quantity=quantity,
                unit_price=unit_price,
                gross_amount=quantize_money(gross_settle),
                net_amount=quantize_money(net_amount),
                fees=quantize_money(fees_total),
                trade_currency=trade_ccy,
                settlement_currency=settlement_ccy,
                fx_rate=fx_rate,
                trade_date=trade_date,
                settlement_date=settlement_date,
                tax_year=trade_date.year,
                dedup_key=dedup_key,
                raw_external_id=order_no,
                tax_lines=tax_lines,
                raw_payload={
                    "source": "flatex_pdf",
                    "doc_kind": side,
                    "order_no": order_no,
                    "sha256": source_hash,
                    "gross_native": str(gross_native),
                    "trade_currency": trade_ccy,
                },
            )
        )
    return events


def _parse_income_document(
    text: str,
    m: re.Match[str],
    *,
    source_hash: str,
    account_external_id: str,
) -> CanonicalBrokerageEvent:
    is_storno = bool(
        re.search(r"\bStorno\s+(?:Dividendengutschrift|Ertragsmitteilung)\b", text, re.I)
    )
    is_distribution = bool(re.search(r"Ertragsmitteilung|Bruttoaussch[üu]ttung", text, re.I))
    ev_type = BrokerageEventType.DISTRIBUTION if is_distribution else BrokerageEventType.DIVIDEND

    tx_no = m.group(1).strip()
    sec_name = _clean_name(m.group(2))
    isin = m.group(3).upper()
    wkn = m.group(4).upper() if m.group(4) else None
    jurisdiction = isin[:2] if len(isin) >= 2 and isin[:2].isalpha() else "DE"

    valuta = _extract_date(text, r"Valuta")
    zahlungstag = _extract_date(text, r"Zahlungstag")
    extag = _extract_date(text, r"Extag")
    trade_date = valuta or zahlungstag or extag
    if trade_date is None:
        raise ValueError(f"flatex income {tx_no}: missing Valuta/Zahlungstag/Extag date")

    quantity = _extract_labeled_decimal(text, r"\bSt\.")
    if quantity is not None and quantity <= 0:
        quantity = None

    # Require ':' on the same line so we skip the multi-line 'Bruttoausschüttung\npro Stück : ...'
    gross_pair = _extract_labeled_money(text, r"Brutto(?:aussch[üu]ttung|dividende)[ \t]*:")
    endbetrag = _extract_labeled_money(text, r"Endbetrag")
    if gross_pair is None or endbetrag is None:
        raise ValueError(f"flatex income {tx_no}: missing Brutto or Endbetrag")

    gross_native, trade_ccy = gross_pair
    gross_native = abs(gross_native)
    net_amount, settlement_ccy = endbetrag
    net_abs = abs(net_amount)

    fx_rate = _extract_labeled_decimal(text, r"Devisenkurs")
    if fx_rate is not None and fx_rate <= 0:
        fx_rate = None

    if trade_ccy != settlement_ccy:
        if fx_rate is None:
            raise ValueError(
                f"flatex income {tx_no}: foreign currency {trade_ccy} without Devisenkurs"
            )
        gross_settle = _round_cents(gross_native / fx_rate)
    else:
        gross_settle = gross_native

    tf_pct = _extract_labeled_decimal(text, r"Teilfreist\.-satz")
    teilfreistellung_rate = (
        (tf_pct / Decimal("100")).quantize(Decimal("0.0001")) if tf_pct is not None else None
    )

    tax_lines: list[CanonicalTaxLine] = []

    # Foreign withholding tax (e.g. 15% US Quellensteuer)
    wht_pair = _extract_labeled_money(text, r"Gez\.\s*Quellensteuer")
    wht_rate_pct = _extract_labeled_decimal(text, r"Quellenst\.-satz")
    wht_rate = (
        (wht_rate_pct / Decimal("100")).quantize(Decimal("0.0001"))
        if wht_rate_pct is not None
        else None
    )
    wht_settle = Decimal("0")
    if wht_pair is not None and wht_pair[0] != 0:
        w_amt, w_ccy = abs(wht_pair[0]), wht_pair[1]
        if w_ccy != settlement_ccy and fx_rate is not None:
            wht_settle = _round_cents(w_amt / fx_rate)
        else:
            wht_settle = w_amt
        tax_lines.append(
            CanonicalTaxLine(
                tax_type=BrokerageTaxType.WITHHOLDING_TAX,
                jurisdiction=jurisdiction if jurisdiction != "DE" else "US",
                amount=quantize_money(wht_settle),
                currency=settlement_ccy,
                rate=wht_rate,
                teilfreistellung_rate=teilfreistellung_rate,
            )
        )

    einbeh_steuer = _extract_labeled_money(text, r"\*?Einbeh\.\s*Steuer")
    de_taxes = _extract_de_tax_lines(
        text,
        einbeh_steuer=einbeh_steuer,
        teilfreistellung_rate=teilfreistellung_rate,
    )
    tax_lines.extend(de_taxes)

    de_tax_signed = Decimal("0")
    if einbeh_steuer is not None:
        t_amt, t_ccy = einbeh_steuer
        de_tax_signed = (
            _round_cents(t_amt / fx_rate)
            if t_ccy != settlement_ccy and fx_rate is not None
            else t_amt
        )
    else:
        for tl in de_taxes:
            de_tax_signed += (
                -abs(tl.amount) if tl.tax_type == BrokerageTaxType.TAX_REFUND else abs(tl.amount)
            )

    expected_net = gross_settle - wht_settle - de_tax_signed
    if abs(net_abs - expected_net) > _MATH_TOLERANCE:
        raise ValueError(
            f"flatex income {tx_no} math mismatch: "
            f"expected {expected_net} {settlement_ccy}, got {net_abs} {settlement_ccy}"
        )

    unit_px = (
        (gross_settle / quantity).quantize(Decimal("0.000001"))
        if quantity is not None and quantity > 0
        else None
    )
    sign = Decimal("-1") if is_storno else Decimal("1")
    dedup_key = f"flatex:income:{tx_no}{':storno' if is_storno else ''}"
    payload: dict[str, Any] = {
        "source": "flatex_pdf",
        "doc_kind": "storno_income" if is_storno else ev_type.value,
        "flatex_tx_no": tx_no,
        "is_storno": is_storno,
        "sha256": source_hash,
        "gross_native": str(gross_native),
        "trade_currency": trade_ccy,
    }
    if extag is not None:
        payload["ex_date"] = extag.isoformat()
    if "§ 27" in text:
        payload["section_27_kstg"] = True

    return CanonicalBrokerageEvent(
        provider="flatex",
        account_external_id=account_external_id,
        event_type=ev_type,
        isin=isin,
        wkn=wkn,
        name=sec_name,
        quantity=quantity,
        unit_price=unit_px,
        gross_amount=quantize_money(sign * gross_settle),
        net_amount=quantize_money(sign * net_abs),
        fees=Decimal("0.0000"),
        trade_currency=trade_ccy,
        settlement_currency=settlement_ccy,
        fx_rate=fx_rate,
        trade_date=trade_date,
        settlement_date=valuta or zahlungstag,
        tax_year=trade_date.year,
        dedup_key=dedup_key,
        raw_external_id=f"{tx_no}:storno" if is_storno else tx_no,
        tax_lines=tax_lines,
        raw_payload=payload,
    )


def parse_flatex_pdf_text(
    text: str,
    *,
    source_hash: str = "0" * 64,
    account_external_id: str = FLATEX_DEFAULT_DEPOT_ACCOUNT_ID,
) -> list[CanonicalBrokerageEvent]:
    """Parse normalized text extracted from a flatex PostBox PDF."""
    norm_text = _normalize_text(text)

    # Ignore standard disclaimer "Dieser Beleg ist keine Steuerbescheinigung" when detecting
    # standalone Steuerbescheinigung PDFs.
    check_text = re.sub(r"keine\s+steuerbescheinigung", "", norm_text, flags=re.I)
    non_tx = _NON_TX_RE.search(check_text)
    if non_tx:
        raise ValueError(f"Non-transaction flatex document ({non_tx.group(0).strip()})")

    trade_matches = list(_ORDER_HEADER_RE.finditer(norm_text))
    if trade_matches:
        return _parse_trade_blocks(
            norm_text,
            trade_matches,
            source_hash=source_hash,
            account_external_id=account_external_id,
        )

    if re.search(
        r"Ertragsmitteilung|Dividendengutschrift|Storno\s+(?:Dividendengutschrift|Ertragsmitteilung)",
        norm_text,
        re.I,
    ):
        inc_match = _INCOME_HEADER_RE.search(norm_text)
        if not inc_match:
            raise ValueError("flatex income PDF missing Nr./ISIN header")
        return [
            _parse_income_document(
                norm_text,
                inc_match,
                source_hash=source_hash,
                account_external_id=account_external_id,
            )
        ]

    raise ValueError("Unrecognized flatex PDF document type")


def parse_flatex_pdf(
    pdf_bytes: bytes,
    *,
    account_external_id: str = FLATEX_DEFAULT_DEPOT_ACCOUNT_ID,
) -> list[CanonicalBrokerageEvent]:
    """Parse a flatex PostBox PDF into one or more CanonicalBrokerageEvents.

    Raises ValueError for non-transaction documents (e.g. InvStG 2018 Fiktive Veräußerung,
    Auftragsstreichung, Steuerreport, Steuerbescheinigung, Kosteninformation) or malformed PDFs.
    """
    text = _extract_pdf_text(pdf_bytes)
    source_hash = hashlib.sha256(pdf_bytes).hexdigest()
    return parse_flatex_pdf_text(
        text,
        source_hash=source_hash,
        account_external_id=account_external_id,
    )


def combine_flatex_pdf_events(
    events: list[CanonicalBrokerageEvent],
) -> list[CanonicalBrokerageEvent]:
    """Cancel matched (original, Storno) flatex income pairs sharing the same flatex_tx_no."""
    storno_tx_nos: set[str] = set()
    for ev in events:
        if ev.raw_payload.get("is_storno"):
            tx_no = str(ev.raw_payload.get("flatex_tx_no") or "").strip()
            if tx_no:
                storno_tx_nos.add(tx_no)

    if not storno_tx_nos:
        return list(events)

    original_tx_nos: set[str] = set()
    for ev in events:
        if not ev.raw_payload.get("is_storno"):
            tx_no = str(ev.raw_payload.get("flatex_tx_no") or "").strip()
            if tx_no in storno_tx_nos:
                original_tx_nos.add(tx_no)

    cancelled = storno_tx_nos & original_tx_nos
    return [
        ev
        for ev in events
        if str(ev.raw_payload.get("flatex_tx_no") or "").strip() not in cancelled
    ]
