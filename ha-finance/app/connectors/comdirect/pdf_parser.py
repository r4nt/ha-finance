"""Deterministic German PDF statement parser for comdirect PostBox documents.

Parses:
- Geschäftsabrechnung / Abrechnung (Wertpapierkauf, Wertpapierverkauf, Sparplan, multi-fill),
  including embedded "Steuerliche Behandlung" tax pages in the same PDF
- Gutschrift fälliger Wertpapier-Erträge (Dividendengutschrift, Ertragsgutschrift)
- Standalone Steuermitteilung / "Steuerliche Behandlung" (Vorabpauschale, Ausschüttung,
  and separate tax notices that pair with a Geschäftsabrechnung/Dividendengutschrift by
  Referenz-Nr. or (ISIN, trade_date))
- Cleanly rejects non-transaction documents (Finanzreport, Kontoauszug, Depotauszug,
  Jahressteuerbescheinigung, Kosteninformation, Auftragsbestätigung) so they remain archived
  in the encrypted DocumentVault without creating spurious brokerage events.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import re
from datetime import date
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any

from pypdf import PdfReader

from app.connectors.trade_republic.pdf_parser import ISIN_RE, parse_german_decimal
from app.domain.models import (
    BrokerageEventType,
    BrokerageTaxType,
    CanonicalBrokerageEvent,
    CanonicalTaxLine,
    quantize_money,
)

COMDIRECT_DEFAULT_DEPOT_ACCOUNT_ID = "comdirect:depot"
_MATH_TOLERANCE = Decimal("0.05")
_MAX_PDF_PAGES = 25
_MAX_PDF_TEXT_CHARS = 200_000
_MAX_UNIT_ABS = Decimal("1000000000000")

_DATE_RE = re.compile(r"\b([0-3][0-9])\.([01][0-9])\.([12][0-9]{3})\b", re.ASCII)
_COMPACT_DATE_RE = re.compile(r"([0-3][0-9])\.([01][0-9])\.([12][0-9]{3})", re.ASCII)
_SHORT_DATE_RE = re.compile(r"([0-3][0-9])\.([01][0-9])\.([0-9]{2})(?!\d)", re.ASCII)
_CCY_CODES = r"(?:EUR|USD|CHF|GBP|CAD|AUD|JPY|SEK|NOK|DKK|HKD)"
_WKN_RE = re.compile(r"\b([A-Z0-9]{6})\b", re.ASCII)

_NON_TX_DOC_RE = re.compile(
    r"(?:\bfinanzreport\b|jahressteuerbescheinigung|"
    r"(?<!keine\s)\bsteuerbescheinigung\b|"
    r"ertr[äa]gnisaufstellung|\bdepotauszug\b|\bkontoauszug\b|"
    r"kosteninformation|ex[\s-]?ante|wertpapier-basisinformationen|"
    r"basisinformationsblatt|auftragsbest[äa]tigung|orderstreichung|"
    r"order[äa]nderung|wertpapierinformation|zinsbescheinigung|"
    r"verwahrentgelt|kundenmitteilung|kreditkartenabrechnung|"
    r"saldenbest[äa]tigung|freistellungsauftrag|nicht-anlage)",
    re.I,
)
_HARD_NON_TX_RE = re.compile(
    r"(?:kosteninformation|ex[\s-]?ante|\bfinanzreport\b|jahressteuerbescheinigung|"
    r"wertpapier-basisinformationen|basisinformationsblatt|auftragsbest[äa]tigung|"
    r"nicht-anlage|orderstreichung|order[äa]nderung)",
    re.I,
)

_EMISSIONSLAND_MAP: dict[str, str] = {
    "DEUTSCHLAND": "DE",
    "GERMANY": "DE",
    "VEREINIGTE STAATEN": "US",
    "USA": "US",
    "UNITED STATES": "US",
    "IRLAND": "IE",
    "IRELAND": "IE",
    "LUXEMBURG": "LU",
    "LUXEMBOURG": "LU",
    "SCHWEIZ": "CH",
    "SWITZERLAND": "CH",
    "FRANKREICH": "FR",
    "FRANCE": "FR",
    "GROSSBRITANNIEN": "GB",
    "GROßBRITANNIEN": "GB",
    "VEREINIGTES KÖNIGREICH": "GB",
    "NIEDERLANDE": "NL",
    "NETHERLANDS": "NL",
    "KANADA": "CA",
    "CANADA": "CA",
    "JAPAN": "JP",
    "ÖSTERREICH": "AT",
    "OESTERREICH": "AT",
    "AUSTRIA": "AT",
    "SCHWEDEN": "SE",
    "DÄNEMARK": "DK",
    "NORWEGEN": "NO",
    "SPANIEN": "ES",
    "ITALIEN": "IT",
    "BELGIEN": "BE",
    "FINNLAND": "FI",
    "AUSTRALIEN": "AU",
    "KAIKMANINSELN": "KY",
    "KAIMANINSELN": "KY",
}

_FEE_LABELS = (
    "provision",
    "börsenplatzabhängigesentgelt",
    "boersenplatzabhaengigesentgelt",
    "fremdespesen",
    "courtage",
    "umschreibeentgelt",
    "handelsplatzentgelt",
    "abwicklungsentgelt",
    "eigeneentgelte",
    "summeentgelte",
    "orderentgelt",
    "grundentgelt",
    "variabelentgelt",
    "transaktionsentgelt",
    "ausgabeaufschlag",
    "mindestentgelt",
    "clearstream-gebühr",
    "clearstream-gebuehr",
)
_DISCOUNT_LABELS = (
    "reduktionkaufaufschlag",
    "rabatt",
    "rückvergütung",
    "rueckverguetung",
)
_SPACED_LETTERS_RE = re.compile(
    r"(?:^|\s)[A-Za-zÄÖÜäöüß]\s[A-Za-zÄÖÜäöüß]\s[A-Za-zÄÖÜäöüß](?:\s|$)"
)


def _compact(text: str) -> str:
    """Remove spaces, NBSPs, and underline rule artifacts common in comdirect PDFs."""
    return re.sub(r"[\s_\u00a0]+", "", text)


def _clean_security_name(raw: str) -> str:
    """Clean letter-spaced comdirect PDF security names without mangling normal names."""
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if _SPACED_LETTERS_RE.search(cleaned):
        # Double+ spaces mark word boundaries in PDFBox/pypdf letter-spaced comdirect text
        chunks = [re.sub(r"\s+", "", part) for part in re.split(r"\s{2,}", cleaned) if part.strip()]
        cleaned = " ".join(chunks)
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" ,;-")
    return cleaned[:160]


def _parse_signed_amount(raw: str) -> Decimal:
    """Parse German amount supporting both leading ('-12,34') and trailing ('12,34-') signs."""
    s = raw.strip().replace("\u2212", "-").replace(" ", "").replace("_", "")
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


def _parse_de_date(raw: str) -> date | None:
    comp = _compact(raw)
    m = _COMPACT_DATE_RE.search(comp)
    if m:
        try:
            return date(int(m.group(3)), int(m.group(2)), int(m.group(1)))
        except ValueError:
            return None
    m2 = _SHORT_DATE_RE.search(comp)
    if m2:
        yy = int(m2.group(3))
        yr = 2000 + yy if yy < 70 else 1900 + yy
        try:
            return date(yr, int(m2.group(2)), int(m2.group(1)))
        except ValueError:
            return None
    return None


def _round_cents(value: Decimal) -> Decimal:
    return value.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _convert_to_eur(amount: Decimal, fx_rate: Decimal) -> Decimal:
    """Convert foreign-currency amount using EUR/<CCY> rate (1 EUR = fx_rate CCY)."""
    return _round_cents(amount / fx_rate)


def _strip_broken_ebcdic_fontfiles(page: Any) -> None:
    """Work around pypdf Type1 /FontFile bug on comdirect EBCDIC-encoded PDFs.

    comdirect's mainframe PDFs define authoritative EBCDIC /Encoding /Differences tables on
    Type1 fonts without /ToUnicode; pypdf's embedded /FontFile cmap takes precedence and
    garbles glyphs (' ' -> 'z'/'S', digits -> letters). Removing /FontFile in-memory forces
    pypdf to use the exact /Encoding /Differences map.
    """
    res = page.get("/Resources")
    if res is None:
        return
    res_obj = res.get_object()
    fonts = res_obj.get("/Font")
    if fonts is None:
        return
    for fref in fonts.get_object().values():
        fobj = fref.get_object()
        if "/ToUnicode" not in fobj and "/Encoding" in fobj and "/FontDescriptor" in fobj:
            enc = fobj["/Encoding"].get_object()
            if hasattr(enc, "get") and "/Differences" in enc:
                fd = fobj["/FontDescriptor"].get_object()
                if "/FontFile" in fd:
                    del fd["/FontFile"]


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
            _strip_broken_ebcdic_fontfiles(page)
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


def _split_main_and_tax_section(text: str) -> tuple[str, str]:
    """Split a comdirect PDF into primary trade/dividend section and Steuermitteilung section."""
    lines = text.splitlines()
    tax_start: int | None = None
    for idx, line in enumerate(lines):
        if "steuerlichebehandlung:" in _compact(line).lower():
            # Include up to 15 preceding lines of the tax page header (Referenz-Nummer, Datum)
            # bounded by the last '@@@@' page separator or previous section end.
            header_start = idx
            for back in range(idx - 1, max(-1, idx - 25), -1):
                if "@@@@" in lines[back] or "DO15DD" in lines[back] or "Kundennr." in lines[back]:
                    header_start = back
                    break
            tax_start = header_start
            break

    if tax_start is None:
        return text, ""

    main_part = "\n".join(lines[:tax_start]).strip()
    tax_lines = lines[tax_start:]
    # Truncate before cumulative YTD tables ("Bisher einbehaltene...", "Verrechnungssalden").
    # Note: do NOT stop at standalone "KEINE STEUERBESCHEINIGUNG" because newer pypdf layouts
    # sometimes emit that header ABOVE "Steuerliche Behandlung:".
    tax_end = len(tax_lines)
    seen_header = False
    for i, ln in enumerate(tax_lines):
        comp = _compact(ln).lower()
        if "steuerlichebehandlung:" in comp:
            seen_header = True
            continue
        if seen_header and any(
            marker in comp
            for marker in (
                "bishereinbehaltene",
                "verrechnungssalden",
                "hinweisezurermittlung",
                "keinesteuerbescheinigung",
                "/sp010000",
            )
        ):
            tax_end = i
            break
    tax_part = "\n".join(tax_lines[:tax_end]).strip()
    return main_part, tax_part


def _extract_referenz_nr(text: str) -> str | None:
    # Match on compacted whole text too because pypdf often wraps Referenz-Nummer across lines
    comp_all = _compact(text)
    m = re.search(
        r"Referenz-?N(?:r\.?|ummer):?([0-9A-Za-z]{12,24})(?=(?:Depot|Herrn|Frau|\)|Ihre|$|Steuerliche|Kunden))",
        comp_all,
        re.I,
    )
    if m:
        return m.group(1).upper()
    for line in text.splitlines():
        comp = _compact(line)
        m2 = re.search(r"Referenz-?N(?:r\.?|ummer):?([A-Za-z0-9]{8,24})", comp, re.I)
        if m2:
            return m2.group(1).upper()
    return None


def _extract_order_or_geschaefts_nr(text: str) -> str | None:
    for pattern in (
        r"Ordernummer\s*:\s*([A-Za-z0-9\-]+)",
        r"Rechnungsnummer\s*:\s*([A-Za-z0-9\-]+)",
        r"Gesch[äa]ftsnummer\s*:\s*([0-9][0-9 ]{3,24})",
    ):
        m = re.search(pattern, text, re.I)
        if m:
            return re.sub(r"\s+", "", m.group(1)).strip()
    return None


def _extract_isin_wkn_name(lines: list[str], full_text: str) -> tuple[str | None, str | None, str]:
    """Extract (isin, wkn, security_name) from comdirect Wertpapier-Bezeichnung or Stk. line."""
    # Pattern 1: Steuerliche Behandlung summary line (normal or compacted across line/no-space):
    # "Stk. 81,921 ISHS-EO C.BD L.C.U.ETFEOD , WKN / ISIN: 778928 / IE0032523478"
    for line in lines:
        m = re.search(
            r"Stk\.?\s*([0-9.,]+)\s*(.+?)\s*,?\s*WKN\s*/\s*ISIN\s*:\s*([A-Z0-9]{6})\s*/\s*"
            r"([A-Z]{2}[A-Z0-9]{9}[0-9])\b",
            line,
            re.I,
        )
        if m:
            return m.group(4).upper(), m.group(3).upper(), _clean_security_name(m.group(2))

    # Pattern 2: Wertpapier-Bezeichnung ... WPKNR/ISIN (or WKN/ISIN) two-line block
    for idx, line in enumerate(lines):
        comp = _compact(line).lower()
        if "wertpapier-bezeichnung" in comp and (
            "isin" in comp or "wpknr" in comp or "wkn" in comp
        ):
            name_parts: list[str] = []
            wkn: str | None = None
            isin: str | None = None
            for sub in lines[idx + 1 : idx + 6]:
                sub_comp = _compact(sub)
                # Strip leading "per DD.MM.YYYY" or "STK 36,000" left column on Dividendengutschrift
                cleaned_sub = re.sub(
                    r"^\s*(?:p\s*e\s*r\s+[0-9.\s]{8,24}|S\s*T\s*K\s+[0-9.,\s]+)",
                    "",
                    sub,
                    flags=re.I,
                ).strip()
                if not cleaned_sub:
                    continue
                if "emissionsland" in sub_comp.lower() or "nennwert" in sub_comp.lower():
                    break
                # Check for ISIN (normal or letter-spaced)
                isin_m = ISIN_RE.search(cleaned_sub)
                if not isin_m:
                    isin_m = ISIN_RE.search(sub_comp)
                if isin_m and isin is None:
                    isin = isin_m.group(1)
                    # Remove ISIN (or its spaced tail) from cleaned_sub
                    before = (
                        cleaned_sub[: cleaned_sub.rfind(isin[:2])]
                        if isin[:2] in cleaned_sub
                        else ""
                    )
                    if before.strip() and not name_parts:
                        name_parts.append(before.strip())
                    continue
                # Check for 6-char WKN at end of line 1
                wkn_m = re.search(r"\s{2,}([A-Z0-9](?:\s?[A-Z0-9]){5})\s*$", cleaned_sub)
                if wkn_m and wkn is None:
                    cand = re.sub(r"\s+", "", wkn_m.group(1))
                    if _WKN_RE.fullmatch(cand) and not cand.isalpha():
                        wkn = cand
                        left = cleaned_sub[: wkn_m.start()].strip()
                        if left:
                            name_parts.append(left)
                        continue
                if not name_parts:
                    name_parts.append(cleaned_sub)
            if isin or wkn:
                name = _clean_security_name(" ".join(name_parts)) or isin or wkn or "Unknown"
                return isin, wkn, name

    # Fallback: scan full text (and compacted text) for ISIN
    m_isin = ISIN_RE.search(full_text) or ISIN_RE.search(_compact(full_text))
    isin = m_isin.group(1) if m_isin else None
    return isin, None, isin or "Unknown Security"


def _extract_jurisdiction(text: str, isin: str | None) -> str:
    for line in text.splitlines():
        m = re.search(r"Emissionsland\s*:\s*([A-ZÄÖÜß\s\-]+)", line, re.I)
        if m:
            country = re.sub(r"\s+", " ", m.group(1)).strip().upper()
            if country in _EMISSIONSLAND_MAP:
                return _EMISSIONSLAND_MAP[country]
    if isin and len(isin) >= 2 and isin[:2].isalpha():
        return isin[:2].upper()
    return "DE"


def _parse_tax_section(tax_part: str) -> dict[str, Any]:
    """Parse a comdirect 'Steuerliche Behandlung' page into tax lines + pre/post-tax nets.

    Matches against the compacted whole section so line-wrapped ('Kapitalertragsteuer\\nEUR -0,59'),
    concatenated ('KapitalertragsteuerEUR-68,94(...)SolidaritätszuschlagEUR-3,79'), and
    letter-spaced/underlined PDF layouts all extract identically.
    """
    result: dict[str, Any] = {
        "kind_text": "",
        "trade_date": None,
        "settlement_date": None,
        "referenz_nr": _extract_referenz_nr(tax_part),
        "quantity": None,
        "isin": None,
        "wkn": None,
        "name": None,
        "vor_steuern": None,
        "nach_steuern": None,
        "abgefuehrte_steuern": None,
        "taxable_base": None,
        "tax_lines": [],
    }
    if not tax_part.strip():
        return result

    lines = [ln.strip() for ln in tax_part.splitlines() if ln.strip()]
    isin, wkn, name = _extract_isin_wkn_name(lines, tax_part)
    result["isin"] = isin
    result["wkn"] = wkn
    result["name"] = name

    comp_all = _compact(tax_part)
    comp_low = comp_all.lower()
    amt_pat = rf"({_CCY_CODES})([+\-\u2212]?[0-9][0-9.]*,[0-9]{{2}}-?)"

    # Header: "SteuerlicheBehandlung:<kind>vom<DD.MM.YYYY>"
    m_hdr = re.search(
        r"SteuerlicheBehandlung:(.*?)vom([0-3][0-9]\.[01][0-9]\.[12][0-9]{3})",
        comp_all,
        re.I,
    )
    if m_hdr:
        result["kind_text"] = m_hdr.group(1).strip()
        result["trade_date"] = _parse_de_date(m_hdr.group(2))
    else:
        for line in lines:
            m_line_hdr = re.search(r"Steuerliche\s+Behandlung\s*:\s*(.+)", line, re.I)
            if m_line_hdr:
                result["kind_text"] = m_line_hdr.group(1).strip()
                break

    # Quantity on "Stk. 11,486 ..." or compacted "Stk.397..."
    m_stk = re.search(r"Stk\.?([0-9][0-9.]*(?:,[0-9]+)?)", comp_all, re.I)
    if m_stk:
        with contextlib.suppress(ValueError):
            result["quantity"] = parse_german_decimal(m_stk.group(1))

    # Valuta date
    m_val = re.search(r"valuta([0-3][0-9]\.[01][0-9]\.[12][0-9]{3})", comp_low)
    if m_val:
        result["settlement_date"] = _parse_de_date(m_val.group(1))

    # Pre-tax and post-tax net totals
    m_vor = re.search(rf"zuihren(?:gunsten|lasten)vorsteuern:?{amt_pat}", comp_low, re.I)
    if m_vor:
        with contextlib.suppress(ValueError):
            result["vor_steuern"] = _parse_signed_amount(m_vor.group(2))

    m_nach = re.search(rf"zuihren(?:gunsten|lasten)nachsteuern:?{amt_pat}", comp_low, re.I)
    if m_nach:
        with contextlib.suppress(ValueError):
            result["nach_steuern"] = _parse_signed_amount(m_nach.group(2))

    m_abg = re.search(rf"abgef[üu]hrtesteuern(?:\(\d+\))?:?{amt_pat}", comp_low, re.I)
    if m_abg:
        with contextlib.suppress(ValueError):
            result["abgefuehrte_steuern"] = _parse_signed_amount(m_abg.group(2))

    m_base = re.search(
        rf"steuerbemessungsgrundlage(?:nachverlustverrechnung)?(?:\(\d+\))?:?{amt_pat}",
        comp_low,
        re.I,
    )
    if m_base:
        with contextlib.suppress(ValueError):
            result["taxable_base"] = _parse_signed_amount(m_base.group(2))

    for pat, normal_type in (
        (rf"kapitalertragsteuer(?:\(\d+\))?:?{amt_pat}", BrokerageTaxType.CAPITAL_GAINS_TAX),
        (
            rf"solidarit[äa]tszuschlag(?:\(\d+\))?:?{amt_pat}",
            BrokerageTaxType.SOLIDARITY_SURCHARGE,
        ),
        (rf"kirchensteuer(?:\(\d+\))?:?{amt_pat}", BrokerageTaxType.CHURCH_TAX),
    ):
        m_tax = re.search(pat, comp_low, re.I)
        if not m_tax:
            continue
        with contextlib.suppress(ValueError):
            val = _parse_signed_amount(m_tax.group(2))
            if val != 0:
                tax_type = BrokerageTaxType.TAX_REFUND if val > 0 else normal_type
                result["tax_lines"].append(
                    CanonicalTaxLine(
                        tax_type=tax_type,
                        jurisdiction="DE",
                        amount=quantize_money(abs(val)),
                        currency=m_tax.group(1).upper(),
                    )
                )

    if result["taxable_base"] is not None and result["tax_lines"]:
        base_val = quantize_money(result["taxable_base"])
        result["tax_lines"] = [
            tl.model_copy(update={"taxable_base": base_val})
            if tl.jurisdiction == "DE" and tl.taxable_base is None
            else tl
            for tl in result["tax_lines"]
        ]
    return result


def _parse_geschaeftsabrechnung(
    main_part: str,
    tax_info: dict[str, Any],
    *,
    source_hash: str,
    account_external_id: str,
) -> CanonicalBrokerageEvent:
    lines = [ln.strip() for ln in main_part.splitlines() if ln.strip()]
    lower = main_part.lower()

    if re.search(r"\bwertpapierverkauf\b", lower):
        event_type = BrokerageEventType.SELL
    elif re.search(r"\bwertpapierkauf\b|\bsparplan\b", lower):
        event_type = BrokerageEventType.BUY
    else:
        raise ValueError("Not a recognized comdirect Wertpapierkauf/Wertpapierverkauf")

    trade_date: date | None = None
    settlement_date: date | None = None
    for line in lines:
        m_gt = re.search(r"Gesch[äa]ftstag\s*:\s*([0-3][0-9]\.[01][0-9]\.[12][0-9]{3})", line, re.I)
        if m_gt:
            trade_date = _parse_de_date(m_gt.group(1))
        m_ab = re.search(
            r"(?:GESCH[ÄA]FTS)?ABRECHNUNG\s+VOM\s+([0-3][0-9]\.[01][0-9]\.[12][0-9]{3})", line, re.I
        )
        if m_ab and trade_date is None:
            trade_date = _parse_de_date(m_ab.group(1))

    isin, wkn, name = _extract_isin_wkn_name(lines, main_part)

    # Parse execution rows (single fill or multi-fill)
    qty_sum = Decimal("0")
    has_fill_qty = False
    unit_price_native: Decimal | None = None
    trade_currency: str | None = None
    gross_native: Decimal | None = None
    fees_native = Decimal("0")
    has_fees = False
    discount_native = Decimal("0")
    fx_rate: Decimal | None = None
    fx_eur_amount: Decimal | None = None
    pre_tax_net_eur: Decimal | None = None
    settlement_currency = "EUR"

    for idx, line in enumerate(lines):
        # Multi-fill row: "12:08  St. 100  EUR 100,0000  EUR 10.000,00"
        # or summary row: "Summe  St. 150  EUR 100,66667  EUR 15.100,00"
        m_multi = re.search(
            rf"\bSt\.?\s+([0-9][0-9.,]*)\s+({_CCY_CODES})\s+([0-9][0-9.,]*)"
            rf"(?:\s+({_CCY_CODES})\s+([0-9][0-9.,]*))?",
            line,
            re.I,
        )
        if m_multi:
            try:
                q = parse_german_decimal(m_multi.group(1))
                px = parse_german_decimal(m_multi.group(3))
                if line.lower().startswith("summe"):
                    qty_sum = q
                    unit_price_native = px
                    if m_multi.group(5):
                        gross_native = abs(parse_german_decimal(m_multi.group(5)))
                        trade_currency = (m_multi.group(4) or m_multi.group(2)).upper()
                else:
                    qty_sum += q
                    if unit_price_native is None:
                        unit_price_native = px
                has_fill_qty = True
                if trade_currency is None:
                    trade_currency = m_multi.group(2).upper()
                continue
            except ValueError:
                pass

        # Nominal bond row: "EUR 10.000,00  99,50 %"
        m_bond = re.search(
            rf"\b({_CCY_CODES})\s+([0-9][0-9.,]*)\s+([0-9][0-9.,]*)\s*%",
            line,
            re.I,
        )
        if m_bond and not has_fill_qty and "kurswert" not in line.lower():
            try:
                qty_sum = parse_german_decimal(m_bond.group(2))
                unit_price_native = parse_german_decimal(m_bond.group(3)) / Decimal("100")
                trade_currency = m_bond.group(1).upper()
                has_fill_qty = True
                continue
            except ValueError:
                pass

        # Kurswert : EUR 626,08 (or USD 28,74)
        m_kw = re.search(
            rf"Kurswert\s*:\s*({_CCY_CODES})\s+([+\-\u2212]?[0-9][0-9.,]*-?)", line, re.I
        )
        if m_kw:
            gross_native = abs(_parse_signed_amount(m_kw.group(2)))
            trade_currency = m_kw.group(1).upper()
            continue

        # FX conversion: "Umrechnung zum Devisenkurs 1,123400 : EUR 24,97"
        m_fx = re.search(
            r"(?:Umrechnung\s+)?zum\s+Devisenkurs(?:\s*:\s*EUR/[A-Z]{3})?\s+"
            r"([0-9][0-9.,]*)\s*:?\s*EUR\s+([+\-\u2212]?[0-9][0-9.,]*-?)",
            line,
            re.I,
        )
        if m_fx:
            fx_rate = parse_german_decimal(m_fx.group(1))
            fx_eur_amount = abs(_parse_signed_amount(m_fx.group(2)))
            continue

        # Valuta + Zu Ihren Lasten/Gunsten vor Steuern (next line has IBAN + Valuta + EUR amount)
        if re.search(r"Zu\s+Ihren\s+(?:Lasten|Gunsten)", line, re.I) and "valuta" in line.lower():
            if idx + 1 < len(lines):
                nxt = lines[idx + 1]
                m_val = _DATE_RE.search(nxt)
                if m_val:
                    settlement_date = _parse_de_date(m_val.group(0))
                m_net = re.search(rf"({_CCY_CODES})\s+([+\-\u2212]?[0-9][0-9.,]*-?)\s*$", nxt)
                if m_net:
                    settlement_currency = m_net.group(1).upper()
                    pre_tax_net_eur = abs(_parse_signed_amount(m_net.group(2)))
            continue

        # Fee / discount lines: "Provision : EUR 9,90-"
        m_colon = re.search(
            rf"^(.+?)\s*:\s*({_CCY_CODES})\s+([+\-\u2212]?[0-9][0-9.,]*-?)\s*$", line
        )
        if m_colon:
            lbl = _compact(m_colon.group(1)).lower()
            amt = _parse_signed_amount(m_colon.group(3))
            if any(d in lbl for d in _DISCOUNT_LABELS):
                discount_native += abs(amt)
            elif any(f in lbl for f in _FEE_LABELS):
                if "summeentgelte" in lbl:
                    fees_native = abs(amt)
                    has_fees = True
                elif not has_fees or fees_native == 0 or lbl != "eigeneentgelte":
                    fees_native += abs(amt)
                    has_fees = True

    if trade_date is None:
        trade_date = tax_info.get("trade_date")
    if trade_date is None:
        raise ValueError("comdirect Geschäftsabrechnung missing Geschäftstag date")
    if settlement_date is None:
        settlement_date = tax_info.get("settlement_date")
    if not isin and tax_info.get("isin"):
        isin = tax_info["isin"]
    if not wkn and tax_info.get("wkn"):
        wkn = tax_info["wkn"]
    if (not name or name == isin) and tax_info.get("name"):
        name = str(tax_info["name"])

    trade_ccy = trade_currency or settlement_currency
    if gross_native is None and has_fill_qty and unit_price_native is not None:
        gross_native = _round_cents(qty_sum * unit_price_native)

    # Convert trade amounts to settlement_currency (EUR) when executed in foreign currency
    if (
        trade_ccy != settlement_currency
        and settlement_currency == "EUR"
        and fx_rate is not None
        and fx_rate > 0
    ):
        gross_eff = (
            _convert_to_eur(gross_native - discount_native, fx_rate)
            if gross_native is not None
            else fx_eur_amount
        )
        fees_eff: Decimal | None = (
            _convert_to_eur(fees_native, fx_rate) if has_fees and fees_native > 0 else None
        )
    else:
        gross_eff = (
            (gross_native - discount_native) if gross_native is not None else pre_tax_net_eur
        )
        fees_eff = fees_native if (has_fees and fees_native > 0) else None

    if gross_eff is None:
        raise ValueError("comdirect Geschäftsabrechnung missing Kurswert")

    # Apply embedded Steuermitteilung tax lines & post-tax net if present
    tax_lines: list[CanonicalTaxLine] = list(tax_info.get("tax_lines") or [])
    net_taxes = sum(
        (
            -abs(tl.amount) if tl.tax_type == BrokerageTaxType.TAX_REFUND else abs(tl.amount)
            for tl in tax_lines
        ),
        Decimal("0"),
    )
    fees_abs = abs(fees_eff) if fees_eff is not None else Decimal("0")

    post_tax_net: Decimal | None = tax_info.get("nach_steuern")
    if post_tax_net is not None:
        net_amount = -abs(post_tax_net) if event_type == BrokerageEventType.BUY else post_tax_net
    elif pre_tax_net_eur is not None:
        if event_type == BrokerageEventType.BUY:
            net_amount = -(abs(pre_tax_net_eur) + net_taxes)
        else:
            net_amount = abs(pre_tax_net_eur) - net_taxes
    else:
        net_amount = (
            -(abs(gross_eff) + fees_abs + net_taxes)
            if event_type == BrokerageEventType.BUY
            else (abs(gross_eff) - fees_abs - net_taxes)
        )

    # Reconciliation check against gross ± fees ± taxes
    expected_net = (
        -(abs(gross_eff) + fees_abs + net_taxes)
        if event_type == BrokerageEventType.BUY
        else (abs(gross_eff) - fees_abs - net_taxes)
    )
    if abs(net_amount - expected_net) > _MATH_TOLERANCE:
        # If fees weren't explicitly itemized (e.g. bundled Fremde Entgelte), trust exact bank net
        # only when pre_tax_net_eur is present and diff looks like unitemized fees (>0)
        if pre_tax_net_eur is not None:
            implied_fee = (
                abs(pre_tax_net_eur) - abs(gross_eff)
                if event_type == BrokerageEventType.BUY
                else abs(gross_eff) - abs(pre_tax_net_eur)
            )
            if Decimal("0") <= implied_fee <= abs(gross_eff) * Decimal("0.20"):
                fees_eff = _round_cents(implied_fee) if implied_fee > 0 else fees_eff
            else:
                raise ValueError(
                    f"comdirect {event_type.value.upper()} math mismatch: "
                    f"expected {expected_net}, got {net_amount}"
                )
        else:
            raise ValueError(
                f"comdirect {event_type.value.upper()} math mismatch: "
                f"expected {expected_net}, got {net_amount}"
            )

    qty: Decimal | None = qty_sum if has_fill_qty else tax_info.get("quantity")
    unit_px: Decimal | None = None
    if qty is not None and qty > 0:
        unit_px = (abs(gross_eff) / qty).quantize(Decimal("0.000001"))
    elif unit_price_native is not None:
        unit_px = unit_price_native

    ref_nr = _extract_referenz_nr(main_part) or tax_info.get("referenz_nr")
    order_nr = _extract_order_or_geschaefts_nr(main_part)
    dedup_key = f"comdirect:pdf:{source_hash[:24]}"

    return CanonicalBrokerageEvent(
        provider="comdirect",
        account_external_id=account_external_id,
        event_type=event_type,
        isin=isin,
        wkn=wkn,
        name=name,
        quantity=qty,
        unit_price=unit_px,
        gross_amount=quantize_money(abs(gross_eff)),
        net_amount=quantize_money(net_amount),
        fees=quantize_money(abs(fees_eff)) if fees_eff is not None else None,
        trade_currency=trade_ccy,
        settlement_currency=settlement_currency,
        fx_rate=fx_rate,
        trade_date=trade_date,
        settlement_date=settlement_date,
        tax_year=trade_date.year,
        dedup_key=dedup_key,
        raw_external_id=order_nr or ref_nr or dedup_key,
        tax_lines=tax_lines,
        raw_payload={
            "source": "comdirect_pdf",
            "doc_role": "trade",
            "sha256": source_hash,
            "order_nr": order_nr,
            "referenz_nr": ref_nr,
            "has_embedded_tax": bool(tax_info.get("kind_text")),
            "gross_native": str(gross_native) if gross_native is not None else None,
            "trade_currency": trade_ccy,
        },
    )


def _parse_dividend_gutschrift(
    main_part: str,
    tax_info: dict[str, Any],
    *,
    source_hash: str,
    account_external_id: str,
) -> CanonicalBrokerageEvent:
    lines = [ln.strip() for ln in main_part.splitlines() if ln.strip()]
    comp_all = _compact(main_part).lower()
    event_type = (
        BrokerageEventType.DISTRIBUTION
        if "ertragsgutschrift" in comp_all or "ausschüttung" in comp_all
        else BrokerageEventType.DIVIDEND
    )

    isin, wkn, name = _extract_isin_wkn_name(lines, main_part)
    jurisdiction = _extract_jurisdiction(main_part, isin)

    trade_date: date | None = None
    settlement_date: date | None = None
    quantity: Decimal | None = None
    gross_native: Decimal | None = None
    trade_currency: str | None = None
    wht_native: Decimal | None = None
    wht_rate: Decimal | None = None
    fx_rate: Decimal | None = None
    pre_tax_net_eur: Decimal | None = None
    settlement_currency = "EUR"
    inline_taxes: list[CanonicalTaxLine] = []

    for idx, line in enumerate(lines):
        comp = _compact(line)
        comp_low = comp.lower()

        if "zahlbarab" in comp_low and trade_date is None:
            trade_date = _parse_de_date(comp)
            continue
        if re.match(r"^[0-3][0-9]\.[01][0-9]\.[12][0-9]{3}$", comp) and trade_date is None:
            # Top-of-page date as fallback if zahlbar ab is absent
            trade_date = _parse_de_date(comp)
            continue
        if quantity is None and comp_low.startswith("stk"):
            m_stk = re.match(r"^stk([0-9][0-9.]*(?:,[0-9]+)?)", comp_low)
            if m_stk:
                with contextlib.suppress(ValueError):
                    quantity = parse_german_decimal(m_stk.group(1))

        # Bruttobetrag: USD 45,72 / EUR 2.100,00
        if "bruttobetrag" in comp_low:
            m_b = re.search(rf"({_CCY_CODES})([+\-\u2212]?[0-9][0-9.]*,[0-9]{{2}}-?)", comp)
            if m_b:
                trade_currency = m_b.group(1).upper()
                gross_native = abs(_parse_signed_amount(m_b.group(2)))
            continue

        # Quellensteuer: "15,000 % Quellensteuer USD 6,86 -"
        if "quellensteuer" in comp_low:
            m_q = re.search(rf"({_CCY_CODES})([+\-\u2212]?[0-9][0-9.]*,[0-9]{{2}}-?)$", comp)
            if m_q:
                wht_native = abs(_parse_signed_amount(m_q.group(2)))
                m_pct = re.search(r"([0-9]+,[0-9]+)%", comp)
                if m_pct:
                    wht_rate = parse_german_decimal(m_pct.group(1))
            continue

        # Old-style inline KESt / Soli / KiSt directly on Dividendengutschrift (e.g. 2009 PDF)
        if "kapitalertragsteuer" in comp_low:
            m_t = re.search(rf"({_CCY_CODES})([+\-\u2212]?[0-9][0-9.]*,[0-9]{{2}}-?)$", comp)
            if m_t:
                val = abs(_parse_signed_amount(m_t.group(2)))
                if val > 0:
                    inline_taxes.append(
                        CanonicalTaxLine(
                            tax_type=BrokerageTaxType.CAPITAL_GAINS_TAX,
                            jurisdiction="DE",
                            amount=quantize_money(val),
                            currency=m_t.group(1).upper(),
                        )
                    )
            continue
        if "solidaritätszuschl" in comp_low or "solidaritaetszuschl" in comp_low:
            m_t = re.search(rf"({_CCY_CODES})([+\-\u2212]?[0-9][0-9.]*,[0-9]{{2}}-?)$", comp)
            if m_t:
                val = abs(_parse_signed_amount(m_t.group(2)))
                if val > 0:
                    inline_taxes.append(
                        CanonicalTaxLine(
                            tax_type=BrokerageTaxType.SOLIDARITY_SURCHARGE,
                            jurisdiction="DE",
                            amount=quantize_money(val),
                            currency=m_t.group(1).upper(),
                        )
                    )
            continue
        if "kirchensteuer" in comp_low:
            m_t = re.search(rf"({_CCY_CODES})([+\-\u2212]?[0-9][0-9.]*,[0-9]{{2}}-?)$", comp)
            if m_t:
                val = abs(_parse_signed_amount(m_t.group(2)))
                if val > 0:
                    inline_taxes.append(
                        CanonicalTaxLine(
                            tax_type=BrokerageTaxType.CHURCH_TAX,
                            jurisdiction="DE",
                            amount=quantize_money(val),
                            currency=m_t.group(1).upper(),
                        )
                    )
            continue

        # Devisenkurs: "zum Devisenkurs: EUR/USD 1,080200 EUR 35,97"
        if "devisenkurs" in comp_low:
            m_fx = re.search(
                r"devisenkurs:?eur/[a-z]{3}([0-9]+,[0-9]+)eur([0-9.]+,[0-9]{2})", comp_low
            )
            if m_fx:
                fx_rate = parse_german_decimal(m_fx.group(1))
                pre_tax_net_eur = abs(parse_german_decimal(m_fx.group(2)))
            continue

        # Verrechnung über Konto ... Valuta ... Zu Ihren Gunsten
        if "valuta" in comp_low and "zuihrengunsten" in comp_low and idx + 1 < len(lines):
            nxt = lines[idx + 1]
            nxt_comp = _compact(nxt)
            settlement_date = _parse_de_date(nxt_comp) or settlement_date
            m_net = re.search(rf"({_CCY_CODES})([+\-\u2212]?[0-9][0-9.]*,[0-9]{{2}}-?)$", nxt_comp)
            if m_net:
                settlement_currency = m_net.group(1).upper()
                pre_tax_net_eur = abs(_parse_signed_amount(m_net.group(2)))
            continue

    if trade_date is None:
        trade_date = settlement_date or tax_info.get("trade_date")
    if trade_date is None:
        raise ValueError("comdirect Dividendengutschrift missing payment date")
    if gross_native is None:
        raise ValueError("comdirect Dividendengutschrift missing Bruttobetrag")

    trade_ccy = trade_currency or settlement_currency
    tax_lines: list[CanonicalTaxLine] = []

    if (
        trade_ccy != settlement_currency
        and settlement_currency == "EUR"
        and fx_rate is not None
        and fx_rate > 0
    ):
        gross_eur = _convert_to_eur(gross_native, fx_rate)
        if wht_native is not None and wht_native > 0:
            tax_lines.append(
                CanonicalTaxLine(
                    tax_type=BrokerageTaxType.WITHHOLDING_TAX,
                    jurisdiction=jurisdiction,
                    amount=quantize_money(_convert_to_eur(wht_native, fx_rate)),
                    currency="EUR",
                    rate=wht_rate,
                )
            )
    else:
        gross_eur = gross_native
        if wht_native is not None and wht_native > 0:
            tax_lines.append(
                CanonicalTaxLine(
                    tax_type=BrokerageTaxType.WITHHOLDING_TAX,
                    jurisdiction=jurisdiction,
                    amount=quantize_money(wht_native),
                    currency=settlement_currency,
                    rate=wht_rate,
                )
            )

    # Prefer embedded Steuermitteilung DE taxes over inline DE taxes if both present
    de_taxes = list(tax_info.get("tax_lines") or []) or inline_taxes
    tax_lines.extend(de_taxes)

    total_tax = sum(
        (
            -abs(tl.amount) if tl.tax_type == BrokerageTaxType.TAX_REFUND else abs(tl.amount)
            for tl in tax_lines
        ),
        Decimal("0"),
    )
    post_tax_net: Decimal | None = tax_info.get("nach_steuern")
    if post_tax_net is not None:
        net_amount = post_tax_net
    elif pre_tax_net_eur is not None:
        if inline_taxes and not tax_info.get("tax_lines"):
            net_amount = pre_tax_net_eur
        else:
            net_amount = pre_tax_net_eur - sum(
                (abs(tl.amount) for tl in de_taxes if tl.tax_type != BrokerageTaxType.TAX_REFUND),
                Decimal("0"),
            )
    else:
        net_amount = gross_eur - total_tax

    expected = gross_eur - total_tax
    if abs(net_amount - expected) > _MATH_TOLERANCE:
        raise ValueError(
            f"comdirect {event_type.value.upper()} math mismatch: "
            f"expected {expected}, got {net_amount}"
        )

    unit_px = (
        (gross_eur / quantity).quantize(Decimal("0.000001"))
        if quantity is not None and quantity > 0
        else None
    )
    ref_nr = _extract_referenz_nr(main_part) or tax_info.get("referenz_nr")
    dedup_key = f"comdirect:pdf:{source_hash[:24]}"

    return CanonicalBrokerageEvent(
        provider="comdirect",
        account_external_id=account_external_id,
        event_type=event_type,
        isin=isin,
        wkn=wkn,
        name=name,
        quantity=quantity,
        unit_price=unit_px,
        gross_amount=quantize_money(gross_eur),
        net_amount=quantize_money(net_amount),
        trade_currency=trade_ccy,
        settlement_currency=settlement_currency,
        fx_rate=fx_rate,
        trade_date=trade_date,
        settlement_date=settlement_date or tax_info.get("settlement_date"),
        tax_year=trade_date.year,
        dedup_key=dedup_key,
        raw_external_id=ref_nr or dedup_key,
        tax_lines=tax_lines,
        raw_payload={
            "source": "comdirect_pdf",
            "doc_role": "dividend",
            "sha256": source_hash,
            "referenz_nr": ref_nr,
            "has_embedded_tax": bool(tax_info.get("kind_text")),
            "gross_native": str(gross_native),
            "wht_native": str(wht_native) if wht_native is not None else None,
            "trade_currency": trade_ccy,
        },
    )


def _parse_standalone_steuermitteilung(
    tax_info: dict[str, Any],
    *,
    source_hash: str,
    account_external_id: str,
) -> CanonicalBrokerageEvent:
    kind_low = str(tax_info.get("kind_text") or "").lower()
    trade_date: date | None = tax_info.get("trade_date") or tax_info.get("settlement_date")
    if trade_date is None:
        raise ValueError("comdirect Steuermitteilung missing date")

    tax_lines: list[CanonicalTaxLine] = list(tax_info.get("tax_lines") or [])
    vor_steuern: Decimal | None = tax_info.get("vor_steuern")
    nach_steuern: Decimal | None = tax_info.get("nach_steuern")
    total_tax = sum(
        (
            -abs(tl.amount) if tl.tax_type == BrokerageTaxType.TAX_REFUND else abs(tl.amount)
            for tl in tax_lines
        ),
        Decimal("0"),
    )
    ref_nr = tax_info.get("referenz_nr")
    dedup_key = f"comdirect:pdf:{source_hash[:24]}"

    if "vorabpauschale" in kind_low:
        net = -abs(nach_steuern) if nach_steuern is not None else -abs(total_tax)
        gross = (
            quantize_money(abs(tax_info["taxable_base"]))
            if tax_info.get("taxable_base") is not None
            else quantize_money(Decimal("0"))
        )
        return CanonicalBrokerageEvent(
            provider="comdirect",
            account_external_id=account_external_id,
            event_type=BrokerageEventType.VORABPAUSCHALE,
            isin=tax_info.get("isin"),
            wkn=tax_info.get("wkn"),
            name=tax_info.get("name"),
            quantity=tax_info.get("quantity"),
            gross_amount=gross,
            net_amount=quantize_money(net),
            trade_currency="EUR",
            settlement_currency="EUR",
            trade_date=trade_date,
            settlement_date=tax_info.get("settlement_date"),
            tax_year=trade_date.year,
            dedup_key=dedup_key,
            raw_external_id=ref_nr or dedup_key,
            tax_lines=tax_lines,
            raw_payload={
                "source": "comdirect_pdf",
                "doc_role": "vorabpauschale",
                "sha256": source_hash,
                "referenz_nr": ref_nr,
            },
        )

    if any(k in kind_low for k in ("ausschüttung", "ausschuettung", "dividende", "ertrag")):
        ev_type = (
            BrokerageEventType.DIVIDEND
            if "dividende" in kind_low
            else BrokerageEventType.DISTRIBUTION
        )
        gross = (
            abs(vor_steuern)
            if vor_steuern is not None
            else (abs(nach_steuern or Decimal("0")) + total_tax)
        )
        net = nach_steuern if nach_steuern is not None else (gross - total_tax)
        return CanonicalBrokerageEvent(
            provider="comdirect",
            account_external_id=account_external_id,
            event_type=ev_type,
            isin=tax_info.get("isin"),
            wkn=tax_info.get("wkn"),
            name=tax_info.get("name"),
            quantity=tax_info.get("quantity"),
            gross_amount=quantize_money(gross),
            net_amount=quantize_money(net),
            trade_currency="EUR",
            settlement_currency="EUR",
            trade_date=trade_date,
            settlement_date=tax_info.get("settlement_date"),
            tax_year=trade_date.year,
            dedup_key=dedup_key,
            raw_external_id=ref_nr or dedup_key,
            tax_lines=tax_lines,
            raw_payload={
                "source": "comdirect_pdf",
                "doc_role": "tax_notice",
                "target_kind": ev_type.value,
                "sha256": source_hash,
                "referenz_nr": ref_nr,
                "nach_steuern": str(net),
            },
        )

    # Separate Steuermitteilung for a trade (Wertpapierverkauf / Wertpapierkauf / Einlösung)
    target_kind = (
        "sell"
        if ("verkauf" in kind_low or "einlösung" in kind_low or "einloesung" in kind_low)
        else "buy"
    )
    return CanonicalBrokerageEvent(
        provider="comdirect",
        account_external_id=account_external_id,
        event_type=BrokerageEventType.TAX_ADJUSTMENT,
        isin=tax_info.get("isin"),
        wkn=tax_info.get("wkn"),
        name=tax_info.get("name"),
        quantity=None,
        gross_amount=None,
        net_amount=quantize_money(-total_tax),
        trade_currency="EUR",
        settlement_currency="EUR",
        trade_date=trade_date,
        settlement_date=tax_info.get("settlement_date"),
        tax_year=trade_date.year,
        dedup_key=dedup_key,
        raw_external_id=ref_nr or dedup_key,
        tax_lines=tax_lines,
        raw_payload={
            "source": "comdirect_pdf",
            "doc_role": "tax_notice",
            "target_kind": target_kind,
            "sha256": source_hash,
            "referenz_nr": ref_nr,
            "nach_steuern": str(nach_steuern) if nach_steuern is not None else None,
        },
    )


def _parse_depot_transfer(
    main_part: str,
    *,
    source_hash: str,
    account_external_id: str,
) -> CanonicalBrokerageEvent:
    """Parse comdirect Depotübertrag / Ein- und Ausbuchungsbestätigung PDF."""
    lines = [ln.strip() for ln in main_part.splitlines() if ln.strip()]
    comp_all = _compact(main_part).lower()

    is_outgoing = (
        "ausgang" in comp_all
        or "ausbuchung" in comp_all
        or "auslieferung" in comp_all
        or "beguenstigter" in comp_all
        or "begünstigter" in comp_all
    )
    is_incoming = (
        "ihremdepotbeigefügt" in comp_all
        or "ihremdepotbeigefuegt" in comp_all
        or "eingang" in comp_all
        or "einbuchung" in comp_all
        or "einlieferung" in comp_all
        or ("auftraggeber" in comp_all and not is_outgoing)
    )
    if is_outgoing and not is_incoming:
        event_type = BrokerageEventType.TRANSFER_OUT
    elif is_incoming:
        event_type = BrokerageEventType.TRANSFER_IN
    else:
        raise ValueError("comdirect Depotübertrag direction (in/out) could not be determined")

    trade_date: date | None = None
    settlement_date: date | None = None
    quantity: Decimal | None = None
    wkn: str | None = None
    isin: str | None = None
    name: str | None = None
    taxbox_id: str | None = None
    counterparty_bank: str | None = None

    m_isin = ISIN_RE.search(main_part)
    if m_isin:
        isin = m_isin.group(1).upper()

    m_tb = re.search(r"Taxbox-?ID\s*[\"„“']?([A-Za-z0-9\-]{8,32})[\"“”']?", main_part, re.I)
    if m_tb:
        taxbox_id = m_tb.group(1)

    for idx, line in enumerate(lines):
        comp = _compact(line)
        comp_low = comp.lower()

        if "geschaeftstag" in comp_low or "geschäftstag" in comp_low:
            dt = _parse_de_date(line)
            if dt is None and idx + 1 < len(lines):
                dt = _parse_de_date(lines[idx + 1])
            if dt is not None and trade_date is None:
                trade_date = dt
            continue
        if comp_low.startswith("valuta"):
            dt = _parse_de_date(line)
            if dt is None and idx + 1 < len(lines):
                dt = _parse_de_date(lines[idx + 1])
            if dt is not None and settlement_date is None:
                settlement_date = dt
            continue
        if comp_low in {"beguenstigter", "begünstigter", "auftraggeber"} and idx + 1 < len(lines):
            counterparty_bank = lines[idx + 1][:120]
            continue

        # Security row: "STK          1.699          628949   iS.eb.r.G.G.5.5-10.5y U.ETF DE"
        m_stk = re.match(
            r"^STK\s+([0-9][0-9.]*(?:,[0-9]+)?)\s+([A-Z0-9]{6})\s+(.+)$",
            line,
            re.I,
        )
        if m_stk and quantity is None:
            with contextlib.suppress(ValueError):
                quantity = parse_german_decimal(m_stk.group(1))
            wkn = m_stk.group(2).upper()
            name = " ".join(m_stk.group(3).split())[:200]
            continue

    if quantity is None or quantity <= 0:
        raise ValueError("comdirect Depotübertrag missing valid share quantity")
    if isin is None and wkn is None:
        raise ValueError("comdirect Depotübertrag missing ISIN/WKN")
    if trade_date is None:
        trade_date = settlement_date or _parse_de_date(main_part)
    if trade_date is None:
        raise ValueError("comdirect Depotübertrag missing Geschäfts-/Valutatag")

    ref_nr = _extract_referenz_nr(main_part)
    dedup_key = f"comdirect:pdf:{source_hash[:24]}"
    return CanonicalBrokerageEvent(
        provider="comdirect",
        account_external_id=account_external_id,
        event_type=event_type,
        isin=isin,
        wkn=wkn,
        name=name or isin or wkn,
        quantity=quantity,
        unit_price=None,
        gross_amount=None,
        net_amount=Decimal("0.00"),
        fees=None,
        trade_currency="EUR",
        settlement_currency="EUR",
        fx_rate=None,
        trade_date=trade_date,
        settlement_date=settlement_date,
        tax_year=trade_date.year,
        dedup_key=dedup_key,
        raw_external_id=taxbox_id or ref_nr or dedup_key,
        tax_lines=[],
        raw_payload={
            "source": "comdirect_pdf",
            "doc_role": "depot_transfer",
            "transfer_kind": "depot_transfer",
            "sha256": source_hash,
            "taxbox_id": taxbox_id,
            "counterparty_bank": counterparty_bank,
        },
    )


def parse_comdirect_pdf_text(
    text: str,
    *,
    source_hash: str | None = None,
    account_external_id: str = COMDIRECT_DEFAULT_DEPOT_ACCOUNT_ID,
) -> CanonicalBrokerageEvent:
    """Parse extracted text of a comdirect PDF into a CanonicalBrokerageEvent."""
    digest = source_hash or hashlib.sha256(text.encode("utf-8")).hexdigest()
    main_part, tax_part = _split_main_and_tax_section(text)
    if _HARD_NON_TX_RE.search(main_part):
        raise ValueError("Non-transaction comdirect document (archived only)")
    main_low = main_part.lower()
    main_comp_low = _compact(main_part).lower()

    has_trade = bool(re.search(r"\bwertpapier(?:kauf|verkauf)\b", main_low))
    has_dividend = (
        "dividendengutschrift" in main_comp_low
        or "ertragsgutschrift" in main_comp_low
        or "gutschriftfälligerwertpapier-erträge" in main_comp_low
    )
    has_depot_transfer = (
        not has_trade
        and not has_dividend
        and bool(ISIN_RE.search(main_part))
        and "stk" in main_comp_low
        and (
            "depotuebertrag" in main_comp_low
            or "depotübertrag" in main_comp_low
            or "ihremdepotbeigefügt" in main_comp_low
            or "ihremdepotbeigefuegt" in main_comp_low
            or ("ausgang" in main_comp_low and "wpknr" in main_comp_low)
            or ("eingang" in main_comp_low and "wpknr" in main_comp_low)
        )
    )

    if not has_trade and not has_dividend and not has_depot_transfer and not tax_part:
        if _NON_TX_DOC_RE.search(text):
            raise ValueError("Non-transaction comdirect document (archived only)")
        raise ValueError("Unrecognized comdirect PDF document type")

    tax_info = _parse_tax_section(tax_part) if tax_part else {}

    if has_trade:
        ev = _parse_geschaeftsabrechnung(
            main_part,
            tax_info,
            source_hash=digest,
            account_external_id=account_external_id,
        )
    elif has_dividend:
        ev = _parse_dividend_gutschrift(
            main_part,
            tax_info,
            source_hash=digest,
            account_external_id=account_external_id,
        )
    elif has_depot_transfer:
        ev = _parse_depot_transfer(
            main_part,
            source_hash=digest,
            account_external_id=account_external_id,
        )
    else:
        ev = _parse_standalone_steuermitteilung(
            tax_info,
            source_hash=digest,
            account_external_id=account_external_id,
        )

    if ev.quantity is not None and abs(ev.quantity) >= _MAX_UNIT_ABS:
        raise ValueError("Parsed comdirect PDF quantity exceeds allowed range")
    if ev.unit_price is not None and abs(ev.unit_price) >= _MAX_UNIT_ABS:
        raise ValueError("Parsed comdirect PDF unit price exceeds allowed range")
    return ev


def parse_comdirect_pdf(
    pdf_bytes: bytes,
    *,
    account_external_id: str = COMDIRECT_DEFAULT_DEPOT_ACCOUNT_ID,
) -> CanonicalBrokerageEvent:
    """Deterministically parse a comdirect PDF byte buffer into a CanonicalBrokerageEvent."""
    digest = hashlib.sha256(pdf_bytes).hexdigest()
    text = _extract_pdf_text(pdf_bytes)
    return parse_comdirect_pdf_text(
        text, source_hash=digest, account_external_id=account_external_id
    )


def combine_comdirect_pdf_events(
    events: list[CanonicalBrokerageEvent],
) -> list[CanonicalBrokerageEvent]:
    """Merge separate comdirect Steuermitteilung PDFs into their primary trade/dividend events.

    Matches by Referenz-Nr. first, falling back to (isin, trade_date, target_kind) when a
    separate Steuermitteilung carries German KESt/Soli/KiSt for a pre-tax primary PDF.
    Standalone tax notices with zero tax that have no unmatched taxes are dropped if paired;
    standalone distribution/dividend tax notices without a separate Gutschrift are preserved.
    """
    primaries: list[CanonicalBrokerageEvent] = []
    notices: list[CanonicalBrokerageEvent] = []
    for ev in events:
        if ev.raw_payload.get("doc_role") == "tax_notice":
            notices.append(ev)
        else:
            primaries.append(ev)

    if not notices:
        return primaries

    by_ref: dict[str, int] = {}
    by_key: dict[tuple[str, date, str], int] = {}
    for idx, p in enumerate(primaries):
        ref = str(p.raw_payload.get("referenz_nr") or "").strip().upper()
        if ref:
            by_ref[ref] = idx
        if p.isin:
            by_key[(p.isin, p.trade_date, p.event_type.value)] = idx

    unmatched_notices: list[CanonicalBrokerageEvent] = []
    for notice in notices:
        ref = str(notice.raw_payload.get("referenz_nr") or "").strip().upper()
        target_idx = by_ref.get(ref) if ref else None
        if target_idx is None and notice.isin:
            tk = str(notice.raw_payload.get("target_kind") or notice.event_type.value)
            target_idx = by_key.get((notice.isin, notice.trade_date, tk))
            if target_idx is None and tk == "distribution":
                target_idx = by_key.get((notice.isin, notice.trade_date, "dividend"))

        if target_idx is None:
            # Keep standalone distribution/dividend notices or non-zero tax adjustments
            if notice.event_type != BrokerageEventType.TAX_ADJUSTMENT or notice.tax_lines:
                unmatched_notices.append(notice)
            continue

        base = primaries[target_idx]
        if base.raw_payload.get("has_embedded_tax"):
            # Primary PDF already embedded the same Steuermitteilung; avoid double-counting
            continue
        merged_taxes = [*base.tax_lines, *notice.tax_lines]
        raw_nach = notice.raw_payload.get("nach_steuern")
        new_net = base.net_amount
        if raw_nach is not None:
            try:
                nach_dec = Decimal(str(raw_nach))
                new_net = quantize_money(
                    -abs(nach_dec) if base.event_type == BrokerageEventType.BUY else nach_dec
                )
            except InvalidOperation:
                pass
        elif notice.tax_lines and base.net_amount is not None:
            de_tax_sum = sum(
                (
                    -abs(tl.amount)
                    if tl.tax_type == BrokerageTaxType.TAX_REFUND
                    else abs(tl.amount)
                    for tl in notice.tax_lines
                ),
                Decimal("0"),
            )
            new_net = quantize_money(base.net_amount - de_tax_sum)

        primaries[target_idx] = base.model_copy(
            update={
                "net_amount": new_net,
                "tax_lines": merged_taxes,
                "raw_payload": {
                    **base.raw_payload,
                    "merged_tax_notice_sha256": notice.raw_payload.get("sha256"),
                },
            }
        )

    return [*primaries, *unmatched_notices]
