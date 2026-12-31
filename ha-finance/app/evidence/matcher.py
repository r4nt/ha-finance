"""Deterministic transaction -> Gmail receipt matcher with strict anti-exfiltration guardrails."""

from __future__ import annotations

import logging
import re
import time
from collections import deque
from datetime import date, datetime, timedelta
from decimal import Decimal
from email.utils import parsedate_to_datetime
from typing import Any
from uuid import UUID

from app.connectors.gmail import GmailConnectorError, GmailReadOnlyConnector
from app.domain.models import EvidenceSearchRequest
from app.evidence.kv_store import EvidenceKVStore
from app.ledger.discovery import extract_effective_counterparty, is_opaque_merchant

logger = logging.getLogger(__name__)

_GMAIL_RESERVED_OPERATORS = frozenset({"or", "and", "not", "around"})
_AMAZON_ORDER_ID_RE = re.compile(r"\b((?:\d{3}|D\d{2})-\d{7}-\d{7})\b", re.IGNORECASE)
_STRICT_AMAZON_ORDER_ID_RE = re.compile(r"^(?:\d{3}|D\d{2})-\d{7}-\d{7}$", re.IGNORECASE)
_CARD_DATE_VOM_RE = re.compile(r"\bvom\s+(\d{2})\.(\d{2})\.(\d{4})\b", re.IGNORECASE)
_MERCHANT_NOISE_TOKENS = frozenset(
    {
        # Legal forms & corporate fillers
        "gmbh",
        "inc",
        "ltd",
        "limited",
        "llc",
        "corp",
        "corporation",
        "company",
        "sarl",
        "srl",
        "mbh",
        "vertrieb",
        "verlag",
        "handel",
        "handels",
        "gesellschaft",
        "verwaltung",
        "payments",
        "payment",
        "europe",
        "germany",
        "deutschland",
        "services",
        "service",
        "digital",
        "commerce",
        "international",
        "global",
        "management",
        "solutions",
        "systems",
        "holding",
        "holdings",
        "group",
        "online",
        "shop",
        "store",
        "the",
        "new",
        "and",
        "for",
        "der",
        "die",
        "das",
        "und",
        "von",
        "van",
        "www",
        "com",
        "net",
        "org",
        # Banks, card rails & payment processors
        "deutsche",
        "kreditbank",
        "sparkasse",
        "stadtsparkasse",
        "kreissparkasse",
        "volksbank",
        "commerzbank",
        "postbank",
        "comdirect",
        "sparda",
        "targobank",
        "hypovereinsbank",
        "unicredit",
        "santander",
        "consorsbank",
        "flatex",
        "scalable",
        "schwab",
        "barclays",
        "hanseatic",
        "bank",
        "visa",
        "mastercard",
        "girocard",
        "credit",
        "debit",
        "sepa",
        "iban",
        "nexi",
        "logpay",
        "payone",
        "adyen",
        "stripe",
        "sumup",
        "concardis",
        "worldline",
        # Bank statement & accounting terms
        "auslandseinsatz",
        "auslandseinsatzentgelt",
        "entgelt",
        "entgelte",
        "kontofuehrung",
        "kontoführung",
        "kontoführungse",
        "gebuehr",
        "gebühr",
        "gebuehren",
        "gebühren",
        "lastschrift",
        "ueberweisung",
        "überweisung",
        "gutschrift",
        "dauerauftrag",
        "abbuchung",
        "abrechnung",
        "monatsabrechnung",
        "kartenabrechnung",
        "kreditkartenabrechnung",
        "rechnungsabschluss",
        "zinsen",
        "kupon",
        "dividende",
        "wertpapiere",
        "devisen",
        "summe",
        "betrag",
        "beitrag",
        "beitraege",
        "beiträge",
        "abschlag",
        "saldo",
        "auszahlung",
        "einzahlung",
        # Public sector, utilities & cities
        "bundesagentur",
        "arbeit",
        "familienkasse",
        "kindergeld",
        "finanzamt",
        "finanzkasse",
        "stadt",
        "gemeinde",
        "landeshauptstadt",
        "stadtwerke",
        "stadtentwaesserung",
        "stadtentwässerung",
        "versorgungs",
        "infrastruktur",
        "muenchen",
        "münchen",
        "muenchner",
        "münchner",
        "muemchen",
        "berlin",
        "hamburg",
        "frankfurt",
        "bayern",
        "bayerische",
        # Generic English / German non-brand words that match random emails
        "your",
        "best",
        "next",
        "plan",
        "game",
        "games",
        "park",
        "parken",
        "airport",
        "flughafen",
        "hotel",
        "handy",
        "ticket",
        "ticketshop",
        "health",
        "music",
        "musik",
        "core",
        "home",
        "house",
        "haus",
        "life",
        "live",
        "love",
        "time",
        "city",
        "center",
        "centre",
        "world",
        "auto",
        "food",
        "cafe",
        "coffee",
        "grill",
        "pizza",
        "market",
        "markt",
        "supermarkt",
        "drogerie",
        "drogeriemarkt",
        "apotheke",
        "praxis",
        "arzt",
        "tierarzt",
        "tierarztpraxis",
        "labor",
        "klinik",
        "krankenhaus",
        "schule",
        "kita",
        "kindergarten",
        "verein",
        "club",
        "sport",
        "sportpark",
        "fitness",
        "schloss",
        "berg",
        "sonnen",
        "rats",
        "großer",
        "grosser",
        "kleiner",
        "alter",
        "neuer",
        "vielen",
        "danke",
        "sagt",
        "rente",
        "versicherung",
        "kranken",
        "krankenversicherung",
        "post",
        "paket",
        "schuh",
        "mode",
        "fashion",
        "style",
        "beauty",
        "nails",
        "hair",
        "friseur",
        "optik",
        "buch",
        "buecher",
        "bücher",
        "media",
        "press",
        "zeitung",
        "canteen",
        "kantine",
        "mensa",
        "parc",
        "planet",
        "universal",
        "chess",
        "amigo",
        "star",
        "gold",
        "silver",
        "blue",
        "green",
        "black",
        "white",
        "first",
        "prime",
        "plus",
        "smart",
        "easy",
        "fast",
        "direct",
        "express",
        "euro",
        "deutsch",
        "german",
        "suedost",
        "südost",
        "nord",
        "sued",
        "süd",
        "west",
        "ost",
        "mitte",
        "land",
        "kreis",
        "signal",
        "sbahn",
        "ubahn",
    }
)


class EvidenceRateLimitError(RuntimeError):
    """Raised when on-demand agent Gmail searches exceed sliding-window rate limits."""


_FOREIGN_CCY_CODES = (
    "USD|GBP|CHF|JPY|CAD|AUD|NZD|SEK|NOK|DKK|PLN|CZK|HUF|RON|BGN|HRK|"
    "ISK|TRY|AED|SAR|SGD|HKD|THB|IDR|MYR|PHP|KRW|TWD|INR|CNY|MXN|BRL|ZAR|ILS"
)
_ZERO_DECIMAL_CCYS = frozenset({"JPY", "IDR", "KRW", "VND", "ISK", "HUF", "CLP"})
_AMT_NUM_PAT = r"\d{1,3}(?:\.\d{3})*,\d{2}|\d+,\d{2}|\d{1,3}(?:,\d{3})*\.\d{2}|\d+\.\d{2}|\d+"
_FOREIGN_AMT_BEFORE_CCY_RE = re.compile(
    rf"(?:ursprungsbetrag(?:\s+in\s+fremdw(?:ä|ae)hrung)?|original\s*amount|betrag)"
    rf"\s*:?\s*-?({_AMT_NUM_PAT})\s+({_FOREIGN_CCY_CODES})\b",
    re.IGNORECASE,
)
_FOREIGN_CCY_BEFORE_AMT_RE = re.compile(
    rf"(?:ursprungsbetrag(?:\s+in\s+fremdw(?:ä|ae)hrung)?|original\s*amount|betrag)"
    rf"\s*:?\s*({_FOREIGN_CCY_CODES})\s+-?({_AMT_NUM_PAT})(?![\d.,])",
    re.IGNORECASE,
)


def _parse_locale_decimal(raw: str) -> Decimal | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    if "," in cleaned and "." in cleaned:
        if cleaned.rfind(",") > cleaned.rfind("."):
            normalized = cleaned.replace(".", "").replace(",", ".")
        else:
            normalized = cleaned.replace(",", "")
    elif "," in cleaned:
        normalized = cleaned.replace(",", ".")
    else:
        normalized = cleaned
    try:
        val = Decimal(normalized)
    except Exception:
        return None
    return abs(val) if val != 0 else None


def extract_foreign_amounts(text: str) -> list[tuple[Decimal, str]]:
    """Extract original foreign-currency amounts from card/wire descriptions (e.g. USD/GBP/JPY)."""
    if not text:
        return []
    found: list[tuple[Decimal, str]] = []
    seen: set[tuple[Decimal, str]] = set()
    for m in _FOREIGN_AMT_BEFORE_CCY_RE.finditer(text):
        amt = _parse_locale_decimal(m.group(1))
        ccy = m.group(2).upper()
        if amt is not None and (amt, ccy) not in seen:
            seen.add((amt, ccy))
            found.append((amt, ccy))
    for m in _FOREIGN_CCY_BEFORE_AMT_RE.finditer(text):
        ccy = m.group(1).upper()
        amt = _parse_locale_decimal(m.group(2))
        if amt is not None and (amt, ccy) not in seen:
            seen.add((amt, ccy))
            found.append((amt, ccy))
    return found


def format_amount_variants(amount: Decimal, *, currency: str | None = None) -> list[str]:
    """Generate German and US amount strings (plus integer forms for zero-decimal FX like JPY)."""
    abs_amt = abs(amount).quantize(Decimal("0.01"))
    variants: list[str] = []

    ccy_up = (currency or "").strip().upper()
    if ccy_up in _ZERO_DECIMAL_CCYS and abs_amt >= Decimal("100") and abs_amt == int(abs_amt):
        whole = int(abs_amt)
        variants.append(str(whole))
        if whole >= 1000:
            us_int = f"{whole:,}"
            de_int = us_int.replace(",", ".")
            variants.extend([us_int, de_int])

    us_plain = f"{abs_amt:.2f}"
    de_plain = us_plain.replace(".", ",")
    variants.extend([de_plain, us_plain])

    if abs_amt >= Decimal("1000.00"):
        us_grouped = f"{abs_amt:,.2f}"
        de_grouped = us_grouped.replace(",", "_").replace(".", ",").replace("_", ".")
        variants.extend([de_grouped, us_grouped])

    seen: list[str] = []
    for v in variants:
        if v not in seen:
            seen.append(v)
    return seen


_PRE_SKONTO_BETRAG_RE = re.compile(
    r"\bbetrag\s*:?\s*-?(\d{1,3}(?:\.\d{3})*,\d{2}|\d+,\d{2})\s*(?:eur|€|sk\.?|skonto\b)",
    re.IGNORECASE,
)
_INVOICE_NUM_RE = re.compile(
    r"\b(?:(?:endab|jahresab|schluss|teil|abschlags)?rechnungs?(?:nr\.?|nummer)?|"
    r"rnr\.?|rg\.?|invoice\s*(?:no\.?|number|#)?|"
    r"beleg(?:nr\.?)?)\s*[:.#]?\s*([A-Z0-9][A-Z0-9\-/]{4,24})",
    re.IGNORECASE,
)
_SEPA_OR_INVOICE_CUE_RE = re.compile(
    r"(?:\blastschrift\b|\b(?:ue|ü)berweisung\b|\b(?:ue|ü)bertrag\b|\bmandatsref\b|"
    r"\brechnung(?:snr|snummer)?\b|\brnr\.?\b|\brg\.\s*[A-Z0-9]|\bskonto\b|\bsk\.\s*\d|"
    r"end-to-end-ref|\bv\.\s*\d{2}\.\d{2}\.\d{2,4})",
    re.IGNORECASE,
)
_PURE_DATE_TOKEN_RE = re.compile(r"^(?:\d{4}-\d{2}-\d{2}|\d{2}\.\d{2}\.\d{2,4}|\d{8})$")


def _heal_bank_text(merchant_text: str, description: str) -> str:
    """Rejoin common German SEPA 27-char line wraps (e.g. 'Re; chnung', 'Be'+'trag', '123; 45')."""
    cp = merchant_text.strip()
    desc = description.strip()
    # Handle mid-word split across counterparty_name / description (e.g. "... Be" + "trag 53,85")
    if cp and desc and cp[-1].isalpha() and desc[0].islower() and cp.lower().endswith("be"):
        raw = f"{cp}{desc}"
    else:
        raw = f"{cp} {desc}".strip()
    # Heal common split German labels & digit-to-digit SEPA wraps without gluing distinct fields
    healed = re.sub(r"\bRe;\s+chnung", "Rechnung", raw, flags=re.IGNORECASE)
    healed = re.sub(r"\bRechnungs;\s+nr", "Rechnungsnr", healed, flags=re.IGNORECASE)
    healed = re.sub(r"\bBe;\s+trag", "Betrag", healed, flags=re.IGNORECASE)
    healed = re.sub(r"(\d);\s+(\d)", r"\1\2", healed)
    return healed


def extract_invoice_numbers(merchant_text: str, description: str) -> list[str]:
    """Extract explicit German/English invoice numbers (RNR, Rg., Rechnung, Rechnungsnr, etc.)."""
    healed = _heal_bank_text(merchant_text, description)
    if not healed:
        return []
    found: list[str] = []
    seen: set[str] = set()
    for m in _INVOICE_NUM_RE.finditer(healed):
        token = m.group(1).strip(".,;:/-")
        # Strip trailing .qr suffix used by medical billing clearinghouses
        if token.lower().endswith(".qr"):
            token = token[:-3]
        # Must look like a real invoice identifier (>= 4 digits, not a bare date)
        if sum(ch.isdigit() for ch in token) < 4:
            continue
        if _PURE_DATE_TOKEN_RE.fullmatch(token):
            continue
        low = token.lower()
        if low not in seen:
            seen.add(low)
            found.append(token)
        if len(found) >= 4:
            break
    return found


def extract_pre_skonto_amounts(merchant_text: str, description: str) -> list[Decimal]:
    """Extract explicit pre-Skonto / invoice EUR amounts (e.g. 'Betrag 53,85 Sk. 1,08')."""
    healed = _heal_bank_text(merchant_text, description)
    if not healed:
        return []
    found: list[Decimal] = []
    seen: set[Decimal] = set()
    for m in _PRE_SKONTO_BETRAG_RE.finditer(healed):
        amt = _parse_locale_decimal(m.group(1))
        if amt is not None and amt not in seen:
            seen.add(amt)
            found.append(amt)
    return found


_TRAVEL_AIRLINE_PREFIX = (
    r"(?:lufthansa|eurowings|swiss|austrian|air\s+france|klm|british\s+air(?:ways)?|"
    r"united\s+air(?:lines)?|american\s+air(?:lines)?|delta\s+air(?:lines)?|"
    r"iberia|qatar\s+airways|emirates|singapore\s+air(?:lines)?|finnair|condor|air\s+canada)"
)
_EXPEDIA_ITIN_RE = re.compile(r"\bexpedia\b[\s._-]*(\d{13,14})\b", re.IGNORECASE)
_IATA_ETICKET_RE = re.compile(
    rf"\b{_TRAVEL_AIRLINE_PREFIX}[\s._-]+(\d{{3}})[-\s]?(\d{{10}})\b", re.IGNORECASE
)
_AIRLINE_PNR_RE = re.compile(rf"\b{_TRAVEL_AIRLINE_PREFIX}[\s._-]+([A-Z0-9]{{6}})\b", re.IGNORECASE)
_AIRBNB_CODE_RE = re.compile(r"\bairbnb\b[\s._-]*(HM[A-Z0-9]{8})\b", re.IGNORECASE)


def extract_travel_references(merchant_text: str, description: str) -> list[str]:
    """Extract Expedia itinerary IDs, 13-digit IATA e-tickets, airline PNRs, & Airbnb codes."""
    text = f"{merchant_text} {description}"
    if not text.strip():
        return []
    found: list[str] = []
    seen: set[str] = set()

    def _add(tok: str) -> None:
        low = tok.lower()
        if low not in seen:
            seen.add(low)
            found.append(tok)

    for m in _EXPEDIA_ITIN_RE.finditer(text):
        _add(m.group(1))
    for m in _IATA_ETICKET_RE.finditer(text):
        prefix, num = m.group(1), m.group(2)
        _add(f"{prefix}{num}")
        _add(f"{prefix}-{num}")
    for m in _AIRLINE_PNR_RE.finditer(text):
        pnr = m.group(1).upper()
        # Real airline PNRs here must mix letters & digits (skips words like RETAIL, MUNICH)
        if any(c.isalpha() for c in pnr) and any(c.isdigit() for c in pnr):
            _add(pnr)
    for m in _AIRBNB_CODE_RE.finditer(text):
        _add(m.group(1).upper())
    return found[:6]


def is_sepa_or_invoice_tx(merchant_text: str, description: str) -> bool:
    """Return True when transaction text indicates a SEPA transfer/debit or invoiced bill."""
    healed = _heal_bank_text(merchant_text, description)
    return bool(
        extract_invoice_numbers(merchant_text, description)
        or _SEPA_OR_INVOICE_CUE_RE.search(healed)
    )


def collect_tx_amount_variants(
    amount: Decimal, *, merchant_text: str = "", description: str = ""
) -> list[str]:
    """Collect posted, foreign-currency, and pre-Skonto invoice amount strings for a tx."""
    variants = list(format_amount_variants(amount))
    healed = _heal_bank_text(merchant_text, description)
    for fx_amt, fx_ccy in extract_foreign_amounts(healed):
        for v in format_amount_variants(fx_amt, currency=fx_ccy):
            if v not in variants:
                variants.append(v)
    for gross_amt in extract_pre_skonto_amounts(merchant_text, description):
        for v in format_amount_variants(gross_amt):
            if v not in variants:
                variants.append(v)
    return variants


def should_auto_match_evidence(*, amount: Decimal, merchant_text: str, description: str) -> bool:
    """Auto-match every non-zero transaction against Gmail receipts at intake."""
    return amount != 0


def parse_evidence_date(msg: dict[str, Any]) -> date | None:
    """Extract the sender's calendar date from a parsed Gmail message's RFC 2822 Date header."""
    raw = str(msg.get("date") or "").strip()
    if not raw:
        return None
    try:
        return parsedate_to_datetime(raw).date()
    except (TypeError, ValueError):
        pass
    try:
        return date.fromisoformat(raw[:10])
    except ValueError:
        return None


def _extract_opaque_platform_anchor(merchant_text: str, description: str) -> str | None:
    """Return a curated receipt-platform anchor ONLY for split-shipment/opaque merchants.

    Never returns arbitrary first words (like a user's own name or 'Own') that could widen
    on-demand Gmail queries across unrelated personal emails.
    """
    haystack = f"{merchant_text} {description}".lower()
    if "amzn" in haystack or "amazon" in haystack:
        return "amazon"
    if "paypal" in haystack:
        return "paypal"
    if "ebay" in haystack:
        return "ebay"
    if "klarna" in haystack:
        return "klarna"
    return None


def _sanitize_keyword_phrase(kw: str) -> str | None:
    """Strip Gmail search operators & leading negation; always return a safe literal phrase."""
    cleaned = re.sub(r"[^a-zA-Z0-9äöüÄÖÜß._@ ]+", " ", kw)
    cleaned = " ".join(cleaned.split()).strip()
    if not cleaned:
        return None
    if cleaned.lower() in _GMAIL_RESERVED_OPERATORS:
        return None
    return f'"{cleaned}"'


def _extract_merchant_brand_token(merchant_text: str) -> str | None:
    """Return a single safe brand token from merchant_text for AND-narrowing intake queries."""
    for raw_tok in re.findall(r"[A-Za-z0-9äöüÄÖÜß]{3,}", merchant_text):
        low = raw_tok.lower()
        if low in _MERCHANT_NOISE_TOKENS or low in _GMAIL_RESERVED_OPERATORS or raw_tok.isdigit():
            continue
        return _sanitize_keyword_phrase(low)
    return None


def build_amazon_order_batch_query(order_ids: list[str]) -> str:
    """Build a safe, strictly validated OR-batch Gmail query for Amazon Order IDs."""
    valid: list[str] = []
    for oid in order_ids:
        cleaned = oid.strip()
        if _STRICT_AMAZON_ORDER_ID_RE.fullmatch(cleaned) and cleaned not in valid:
            valid.append(cleaned)
    if not valid:
        raise ValueError("At least one valid Amazon Order ID (NNN-NNNNNNN-NNNNNNN) is required")
    terms = " OR ".join(f'"{oid}"' for oid in valid)
    return f"({terms}) -category:promotions -category:social"


def build_deterministic_gmail_query(
    *,
    booked_date: date,
    amount: Decimal,
    merchant_text: str = "",
    description: str = "",
    days_before: int = 7,
    days_after: int = 3,
    extra_keywords: list[str] | None = None,
    narrow_by_merchant: bool = False,
) -> str:
    """Build a strictly date-bounded, transaction-anchored Gmail search query.

    Security invariant: extra_keywords can NEVER detach the query from the transaction's
    server-derived anchor (exact amount variants, or curated split-shipment platform
    amazon/paypal/ebay/klarna), and every keyword is stripped of operators and quoted.
    """
    start = (booked_date - timedelta(days=days_before)).strftime("%Y/%m/%d")
    end = (booked_date + timedelta(days=days_after + 1)).strftime("%Y/%m/%d")
    parts = [f"after:{start}", f"before:{end}", "-category:promotions", "-category:social"]

    amount_terms = [
        f'"{v}"'
        for v in collect_tx_amount_variants(
            amount, merchant_text=merchant_text, description=description
        )
    ]
    platform_anchor = _extract_opaque_platform_anchor(merchant_text, description)
    order_match = _AMAZON_ORDER_ID_RE.search(f"{merchant_text} {description}")
    if order_match:
        order_term = f'"{order_match.group(1)}"'
        if order_term not in amount_terms:
            amount_terms.append(order_term)
    for inv_id in extract_invoice_numbers(merchant_text, description):
        # Invoice IDs are strictly validated alnum/hyphen/slash starting with alnum (never '-')
        inv_term = f'"{inv_id}"'
        if inv_term not in amount_terms:
            amount_terms.append(inv_term)
    for travel_ref in extract_travel_references(merchant_text, description):
        ref_term = f'"{travel_ref}"'
        if ref_term not in amount_terms:
            amount_terms.append(ref_term)

    sanitized_kws: list[str] = []
    if extra_keywords:
        for kw in extra_keywords:
            quoted = _sanitize_keyword_phrase(kw)
            if quoted and quoted not in sanitized_kws:
                sanitized_kws.append(quoted)

    if sanitized_kws:
        anchor_terms = list(amount_terms)
        if platform_anchor:
            anchor_terms.append(f'"{platform_anchor}"')
        parts.append("(" + " OR ".join(anchor_terms) + ")")
        parts.append("(" + " OR ".join(sanitized_kws) + ")")
    else:
        parts.append("(" + " OR ".join(amount_terms) + ")")
        if platform_anchor in {"amazon", "paypal"}:
            parts.append(f'"{platform_anchor}"')
        elif narrow_by_merchant and (brand := _extract_merchant_brand_token(merchant_text)):
            parts.append(brand)

    return " ".join(parts)


_OFFLINE_POS_RE = re.compile(
    r"(?:\brewe\b|rewemarkt\w*|\bedeka\b|\baldi\b|\blidl\b|\bpenny\b|"
    r"netto\s+marken|\bkaufland\b|\balnatura\b|\bvollcorner\b|basic\s+bio|"
    r"denn'?s\s+bio|\bsimmel\b|\bhit\b.*(?:elv|markt|vielen)|"
    r"dm[\-.\s]?drogerie|drogeriemarkt|\brossmann\b|\bbudni\b|"
    r"m(?:ue|ü)ller[\-.\s]+(?:drogerie|sagt|\d)|"
    r"b(?:ae|ä)ckerei|konditorei|landb(?:ae|ä)ckerei|backstube|\bbackhaus?\b|"
    r"metzgerei|landmetzgerei|\bapothek\w*\b|"
    r"\bstarbucks\b|\bmcdonald'?s\b|burger\s+king|le[\s._]crobag|"
    r"bargeld\s*auszahlung|geldautomat|barauszahlung|\batm\b|cashgroup|"
    r"\baral\b|\bshell\b|\besso\b|total\s*energies?|jet\s+tank|\bomv\b|"
    r"\bagip\b|eni\s+tank|hem\s+tank|tankstelle|"
    r"parkhaus|parkplatz|tiefgarage|\bapcoa\b|park[\-.\s]+ride|\bparken\b|"
    r"rundfunk|ard\s+zdf|beitragsservice|stadtentw(?:ae|ä)sserung|"
    r"tierarztpraxis|arztpraxis|zahnarzt|\bdr\.\s*med\.|"
    r"krankenversicherung|krankenkasse|\bbkk\s+beitrag\b|"
    r"auslandseinsatzentgelt|kontof(?:ue|ü)hrungs?e?\s*ntgelt|entgeltabschluss|"
    r"rechnungsabschluss|monatsabrechnung|kartenabrechnung|kreditkartenabrechnung|"
    r"bundesagentur\s+f(?:ue|ü|u)r\s+arbeit|familienkasse|"
    r"^\s*(?:zinsen|kupon|lastschrift|entgelte|devisen|wertpapiere)\s*$)",
    re.IGNORECASE,
)

_BULK_MERCHANT_ALIASES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"takeaway|lieferando", re.I), "takeaway"),
    (re.compile(r"hellofresh", re.I), "hellofresh"),
    (re.compile(r"lieferheld", re.I), "lieferheld"),
    (re.compile(r"pizza\.de", re.I), "pizza.de"),
    (re.compile(r"knuspr", re.I), "knuspr"),
    (re.compile(r"netflix", re.I), "netflix"),
    (re.compile(r"prime[\s._-]+video", re.I), "prime video"),
    (re.compile(r"lufthansa", re.I), "lufthansa"),
    (re.compile(r"eurowings", re.I), "eurowings"),
    (re.compile(r"expedia", re.I), "expedia"),
    (re.compile(r"deutsche\s+bahn|db\s+vertrieb", re.I), "bahn"),
    (re.compile(r"\bikea\b", re.I), "ikea"),
    (re.compile(r"zalando", re.I), "zalando"),
    (re.compile(r"blizzard|battle\.?net", re.I), "blizzard"),
    (re.compile(r"spiegel", re.I), "spiegel"),
    (re.compile(r"s(?:ue|ü)ddeutsche\s+zeitung", re.I), "süddeutsche"),
    (re.compile(r"spotify", re.I), "spotify"),
    (re.compile(r"disney", re.I), "disney"),
    (re.compile(r"\bwowtv\b|\bsky\s+deutschland\b", re.I), "wow"),
    (re.compile(r"nabu[\s._-]+casa", re.I), "nabu casa"),
    (re.compile(r"\bgoogle\b", re.I), "google"),
    (re.compile(r"apple\.com|\bitunes\b", re.I), "apple"),
    (re.compile(r"microsoft", re.I), "microsoft"),
    (re.compile(r"anthropic", re.I), "anthropic"),
    (re.compile(r"openai", re.I), "openai"),
    (re.compile(r"github", re.I), "github"),
    (re.compile(r"hetzner", re.I), "hetzner"),
    (re.compile(r"cloudflare", re.I), "cloudflare"),
    (re.compile(r"domainfactory", re.I), "domainfactory"),
    (re.compile(r"booking\.com", re.I), "booking"),
    (re.compile(r"airbnb", re.I), "airbnb"),
    (re.compile(r"\buber\b", re.I), "uber"),
    (re.compile(r"zooplus", re.I), "zooplus"),
    (re.compile(r"eventim", re.I), "eventim"),
    (re.compile(r"mediamarkt|\bsaturn\b", re.I), "mediamarkt"),
    (re.compile(r"alternate", re.I), "alternate"),
    (re.compile(r"computeruniverse", re.I), "computeruniverse"),
    (re.compile(r"buecher\.de", re.I), "buecher.de"),
    (re.compile(r"docmorris", re.I), "docmorris"),
    (re.compile(r"nespresso", re.I), "nespresso"),
    (re.compile(r"tchibo", re.I), "tchibo"),
    (re.compile(r"smyths", re.I), "smyths"),
    (re.compile(r"j[\s._]*p[\s._]*boden|jpboden", re.I), "boden"),
    (re.compile(r"otto\s+(?:gmbh|payments)", re.I), "otto"),
    (re.compile(r"\bebay\b", re.I), "ebay"),
    (re.compile(r"octopus\s+energy", re.I), "octopus"),
    (re.compile(r"congstar", re.I), "congstar"),
    (re.compile(r"vodafone", re.I), "vodafone"),
    (re.compile(r"telekom", re.I), "telekom"),
    (re.compile(r"audible", re.I), "audible"),
    (re.compile(r"headspace", re.I), "headspace"),
    (re.compile(r"runtastic", re.I), "runtastic"),
    (re.compile(r"unblockus", re.I), "unblockus"),
    (re.compile(r"steam\s*games|\bsteampowered\b", re.I), "steam"),
    (re.compile(r"nintendo", re.I), "nintendo"),
    (re.compile(r"playstation", re.I), "playstation"),
]


def is_likely_offline_pos(merchant_text: str, description: str) -> bool:
    """Return True for brick-and-mortar groceries, bakeries, pharmacies, ATMs, fuel, & fees."""
    hay = f"{merchant_text} {description}"
    # Keep online delivery / online pharmacies even if text happens to mention a store keyword
    if re.search(
        r"(?:amazon|amzn|knuspr|flink|lieferando|takeaway|hellofresh|docmorris|shop[\-\s]?apotheke)",
        hay,
        re.I,
    ):
        return False
    return bool(_OFFLINE_POS_RE.search(hay))


_BULK_ONLY_NOISE_TOKENS = frozenset({"bakery"})


def extract_bulk_merchant_key(tx: dict[str, Any]) -> tuple[str, str] | None:
    """Return (brand_key, query_phrase) for recurring merchant bulk Gmail search, or None."""
    cp = str(tx.get("counterparty_name") or "")
    mraw = str(tx.get("merchant_raw") or "")
    desc = str(tx.get("description") or "")
    eff_cp, _ = extract_effective_counterparty(cp, mraw, desc)
    combined = f"{eff_cp} {cp} {desc}"
    if is_likely_offline_pos(eff_cp or cp, desc):
        return None
    if is_opaque_merchant(eff_cp or cp):
        return None
    for pat, canonical in _BULK_MERCHANT_ALIASES:
        if pat.search(combined):
            return canonical, canonical
    if not eff_cp:
        return None
    for raw_tok in re.findall(r"[A-Za-zäöüÄÖÜß]{4,}", eff_cp):
        low = raw_tok.lower()
        if (
            low in _MERCHANT_NOISE_TOKENS
            or low in _BULK_ONLY_NOISE_TOKENS
            or low in _GMAIL_RESERVED_OPERATORS
        ):
            continue
        return low, low
    return None


_BROAD_BRANDS_NEED_RECEIPT_CUE = frozenset(
    {"google", "apple", "microsoft", "uber", "wow", "boden", "otto", "ebay"}
)
_CURATED_SPECIFIC_BRANDS = frozenset(
    canonical
    for _, canonical in _BULK_MERCHANT_ALIASES
    if canonical not in _BROAD_BRANDS_NEED_RECEIPT_CUE
)


def build_merchant_bulk_gmail_query(brand_phrase: str, *, min_date: date, max_date: date) -> str:
    """Build a safe, date-bounded merchant bulk Gmail query (1 search for many recurring txs)."""
    quoted = _sanitize_keyword_phrase(brand_phrase)
    if not quoted:
        raise ValueError(f"Invalid merchant phrase for bulk Gmail search: {brand_phrase!r}")
    start = (min_date - timedelta(days=10)).strftime("%Y/%m/%d")
    end = (max_date + timedelta(days=5)).strftime("%Y/%m/%d")
    low = brand_phrase.strip().lower()
    if low not in _CURATED_SPECIFIC_BRANDS:
        cue = (
            "(receipt OR invoice OR rechnung OR beleg OR zahlung OR payment"
            " OR bestellung OR order OR buchung OR confirmation OR bestätigung)"
        )
        return f"after:{start} before:{end} {quoted} {cue} -category:promotions -category:social"
    return f"after:{start} before:{end} {quoted} -category:promotions -category:social"


def _tx_effective_date(tx: dict[str, Any]) -> date:
    desc = str(tx.get("description") or "")
    m = _CARD_DATE_VOM_RE.search(desc)
    if m:
        try:
            return date(int(m.group(3)), int(m.group(2)), int(m.group(1)))
        except ValueError:
            pass
    vd = tx.get("value_date")
    if isinstance(vd, date) and not isinstance(vd, datetime):
        return vd
    if isinstance(vd, str) and len(vd) >= 10:
        try:
            return date.fromisoformat(vd[:10])
        except ValueError:
            pass
    ba = tx["booked_at"]
    if isinstance(ba, datetime):
        return ba.date()
    if isinstance(ba, date):
        return ba
    return date.fromisoformat(str(ba)[:10])


def _amount_in_text(variants: list[str], text: str) -> bool:
    return any(v in text and re.search(rf"(?<!\d){re.escape(v)}(?!\d)", text) for v in variants)


def match_cached_emails_to_txs(
    txs: list[dict[str, Any]],
    cached_emails: list[dict[str, Any]],
    *,
    require_merchant_overlap: bool = True,
    max_links_per_tx: int = 3,
) -> list[tuple[UUID, str, str, date | None]]:
    """Pure in-memory matcher: links transactions to cached Gmail receipts by date+amount+brand."""
    if not txs or not cached_emails:
        return []
    prepared: list[tuple[str, str, date | None, str, str]] = []
    for msg in cached_emails:
        key = str(msg.get("evidence_key") or "").strip()
        if not key:
            continue
        alias = str(msg.get("account_alias") or "gmail")
        ev_d = parse_evidence_date(msg)
        raw = (
            f"{msg.get('from') or ''} "
            f"{msg.get('subject') or ''} "
            f"{msg.get('snippet') or ''} "
            f"{msg.get('text_body') or ''}"
        )
        prepared.append((key, alias, ev_d, raw, raw.lower()))

    links: list[tuple[UUID, str, str, date | None]] = []
    seen_pairs: set[tuple[UUID, str]] = set()
    for tx in txs:
        tx_id = UUID(str(tx["id"]))
        amt = Decimal(str(tx["amount"]))
        if amt == 0:
            continue
        eff_d = _tx_effective_date(tx)
        cp = str(tx.get("counterparty_name") or "")
        mraw = str(tx.get("merchant_raw") or "")
        desc = str(tx.get("description") or "")
        variants = collect_tx_amount_variants(amt, merchant_text=cp or mraw, description=desc)
        eff_cp, _ = extract_effective_counterparty(cp, mraw, desc)
        bulk_key = extract_bulk_merchant_key(tx)
        anchor = _extract_opaque_platform_anchor(cp or mraw, desc)
        brand_needle = bulk_key[0] if bulk_key else (anchor or "")
        order_m = _AMAZON_ORDER_ID_RE.search(f"{cp} {desc}")
        order_id = order_m.group(1) if order_m else None
        inv_ids = extract_invoice_numbers(cp or mraw, desc)
        travel_refs = extract_travel_references(cp or mraw, desc)
        sepa_tx = is_sepa_or_invoice_tx(cp or mraw, desc)
        max_days_before = 35 if sepa_tx else 10

        tx_hits = 0
        for key, alias, ev_d, raw, low in prepared:
            if tx_hits >= max_links_per_tx:
                break
            if order_id and order_id in raw:
                pair = (tx_id, key)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    links.append((tx_id, key, alias, ev_d))
                    tx_hits += 1
                continue
            if (
                travel_refs
                and (ev_d is None or -14 <= (eff_d - ev_d).days <= 365)
                and any(
                    ref.lower() in low
                    and re.search(rf"(?<![a-z0-9]){re.escape(ref.lower())}(?![a-z0-9])", low)
                    for ref in travel_refs
                )
            ):
                pair = (tx_id, key)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    links.append((tx_id, key, alias, ev_d))
                    tx_hits += 1
                continue
            if (
                inv_ids
                and (ev_d is None or -7 <= (eff_d - ev_d).days <= 45)
                and any(
                    inv.lower() in low
                    and re.search(rf"(?<![a-z0-9]){re.escape(inv.lower())}(?![a-z0-9])", low)
                    for inv in inv_ids
                )
            ):
                pair = (tx_id, key)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    links.append((tx_id, key, alias, ev_d))
                    tx_hits += 1
                continue
            if ev_d is not None and not (-4 <= (eff_d - ev_d).days <= max_days_before):
                continue
            if require_merchant_overlap:
                if not brand_needle:
                    continue
                if brand_needle not in low:
                    # Also allow full effective counterparty leading token
                    eff_tok = _extract_merchant_brand_token(eff_cp)
                    clean_tok = eff_tok.strip('"').lower() if eff_tok else ""
                    if not clean_tok or clean_tok not in low:
                        continue
            if _amount_in_text(variants, raw):
                pair = (tx_id, key)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    links.append((tx_id, key, alias, ev_d))
                    tx_hits += 1
    return links


_BUNDLE_AIRLINE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\blufthansa\b", re.I), "lufthansa"),
    (re.compile(r"\bair\s+france\b", re.I), "air france"),
    (re.compile(r"\beurowings\b", re.I), "eurowings"),
    (re.compile(r"\bswiss\b", re.I), "swiss"),
    (re.compile(r"\baustrian\b", re.I), "austrian"),
    (re.compile(r"\bklm\b", re.I), "klm"),
    (re.compile(r"\bbritish\s+air(?:ways)?\b", re.I), "british airways"),
    (re.compile(r"\bunited\s+air(?:lines)?\b|\bunited\b.*\d{13}", re.I), "united"),
    (re.compile(r"\bamerican\s+air(?:lines)?\b", re.I), "american airlines"),
    (re.compile(r"\bdelta\s+air(?:lines)?\b", re.I), "delta"),
    (re.compile(r"\biberia\b", re.I), "iberia"),
    (re.compile(r"\bqatar\s+airways\b", re.I), "qatar"),
    (re.compile(r"\bemirates\b", re.I), "emirates"),
    (re.compile(r"\bsingapore\s+air(?:lines)?\b", re.I), "singapore airlines"),
    (re.compile(r"\bfinnair\b", re.I), "finnair"),
    (re.compile(r"\bcondor\b", re.I), "condor"),
    (re.compile(r"\bair\s+canada\b", re.I), "air canada"),
    (re.compile(r"\bryanair\b", re.I), "ryanair"),
    (re.compile(r"\beasyjet\b", re.I), "easyjet"),
]
_BUNDLE_OTA_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bexpedia\b", re.I), "expedia"),
    (re.compile(r"\bbooking\.com\b|\bbkg\s+booking\b", re.I), "booking"),
    (re.compile(r"\btui\b", re.I), "tui"),
    (re.compile(r"\bopodo\b", re.I), "opodo"),
    (re.compile(r"\bedreams\b", re.I), "edreams"),
    (re.compile(r"\blastminute\b", re.I), "lastminute"),
    (re.compile(r"\bcheck24\b", re.I), "check24"),
    (re.compile(r"\bhotels\.com\b", re.I), "hotels.com"),
    (re.compile(r"\btrip\.com\b", re.I), "trip.com"),
]
_AIRLINE_RETAIL_EXCLUDE_RE = re.compile(r"lufthansa[\s._]+retail|duty[\s._-]*free", re.I)


def _extract_travel_bundle_role(tx: dict[str, Any]) -> tuple[str, str] | None:
    """Identify whether a tx is an ('airline', brand) or ('ota', brand) for split-bundle sum."""
    text = (
        f"{tx.get('counterparty_name') or ''} "
        f"{tx.get('merchant_raw') or ''} "
        f"{tx.get('description') or ''}"
    )
    if _AIRLINE_RETAIL_EXCLUDE_RE.search(text):
        return None
    for pat, brand in _BUNDLE_AIRLINE_PATTERNS:
        if pat.search(text):
            return "airline", brand
    for pat, brand in _BUNDLE_OTA_PATTERNS:
        if pat.search(text):
            return "ota", brand
    return None


def match_split_travel_bundles(
    unlinked_txs: list[dict[str, Any]],
    cached_emails: list[dict[str, Any]],
    *,
    anchor_txs: list[dict[str, Any]] | None = None,
) -> list[tuple[UUID, str, str, date | None]]:
    """Deterministically link split airline/OTA card charges whose exact-cent sum is in an email.

    Handles both:
    - OTA package splits (e.g. Expedia hotel charge + 3 Lufthansa ticket charges == email total)
    - Multi-passenger flight bookings (e.g. 3 Air France ticket charges == email family total)
    """
    if not unlinked_txs or not cached_emails:
        return []

    unlinked_ids = {UUID(str(tx["id"])) for tx in unlinked_txs}
    pool_by_id: dict[UUID, dict[str, Any]] = {}
    for tx in anchor_txs or ():
        tid = UUID(str(tx["id"]))
        if Decimal(str(tx["amount"])) != 0 and _extract_travel_bundle_role(tx) is not None:
            pool_by_id[tid] = tx
    for tx in unlinked_txs:
        tid = UUID(str(tx["id"]))
        if Decimal(str(tx["amount"])) != 0 and _extract_travel_bundle_role(tx) is not None:
            pool_by_id[tid] = tx

    if len(pool_by_id) < 2:
        return []

    # Group travel txs by (account_id, currency, sign) and form ±2 day date clusters
    grouped: dict[tuple[str, str, int], list[tuple[date, UUID, dict[str, Any], str, str]]] = {}
    for tid, tx in pool_by_id.items():
        role_brand = _extract_travel_bundle_role(tx)
        if role_brand is None:
            continue
        amt = Decimal(str(tx["amount"]))
        sign = 1 if amt > 0 else -1
        acct = str(tx.get("account_id") or "")
        ccy = str(tx.get("currency") or "EUR").strip().upper()
        eff_d = _tx_effective_date(tx)
        grouped.setdefault((acct, ccy, sign), []).append(
            (eff_d, tid, tx, role_brand[0], role_brand[1])
        )

    clusters: list[list[tuple[date, UUID, dict[str, Any], str, str]]] = []
    for entries in grouped.values():
        entries.sort(key=lambda item: (item[0], str(item[1])))
        cur: list[tuple[date, UUID, dict[str, Any], str, str]] = []
        for entry in entries:
            if cur and (entry[0] - cur[-1][0]).days <= 2 and len(cur) < 10:
                cur.append(entry)
            else:
                if len(cur) >= 2:
                    clusters.append(cur)
                cur = [entry]
        if len(cur) >= 2:
            clusters.append(cur)

    # Keep only clusters containing at least 1 unlinked airline transaction
    active_clusters = [
        cl
        for cl in clusters
        if any(role == "airline" and tid in unlinked_ids for _, tid, _, role, _ in cl)
    ]
    if not active_clusters:
        return []

    prepared: list[tuple[str, str, date | None, str, str]] = []
    for msg in cached_emails:
        key = str(msg.get("evidence_key") or "").strip()
        if not key:
            continue
        alias = str(msg.get("account_alias") or "gmail")
        ev_d = parse_evidence_date(msg)
        raw = (
            f"{msg.get('from') or ''} "
            f"{msg.get('subject') or ''} "
            f"{msg.get('snippet') or ''} "
            f"{msg.get('text_body') or ''}"
        )
        prepared.append((key, alias, ev_d, raw, raw.lower()))

    links: list[tuple[UUID, str, str, date | None]] = []
    seen_pairs: set[tuple[UUID, str]] = set()
    matched_unlinked: set[UUID] = set()

    for cl in active_clusters:
        airlines_by_brand: dict[str, list[tuple[date, UUID, dict[str, Any], str, str]]] = {}
        otas: list[tuple[date, UUID, dict[str, Any], str, str]] = []
        for item in cl:
            if item[3] == "airline":
                airlines_by_brand.setdefault(item[4], []).append(item)
            else:
                otas.append(item)

        # Candidate exact-cent bundles: exact same-day OTA + airline first, then ±2d OTA + airline,
        # then pure multi-passenger same-airline tickets (same-day first, then ±2d cluster).
        candidate_bundles: list[
            tuple[list[tuple[date, UUID, dict[str, Any], str, str]], set[str]]
        ] = []
        for ota_item in otas:
            for abrand, a_items in airlines_by_brand.items():
                same_day = [it for it in a_items if it[0] == ota_item[0]]
                if same_day and len(same_day) < len(a_items):
                    candidate_bundles.append(([ota_item, *same_day], {ota_item[4], abrand}))
                candidate_bundles.append(([ota_item, *a_items], {ota_item[4], abrand}))
        for abrand, a_items in airlines_by_brand.items():
            by_day: dict[date, list[tuple[date, UUID, dict[str, Any], str, str]]] = {}
            for it in a_items:
                by_day.setdefault(it[0], []).append(it)
            for day_items in by_day.values():
                if len(day_items) >= 2 and len(day_items) < len(a_items):
                    candidate_bundles.append((day_items, {abrand}))
            if len(a_items) >= 2:
                candidate_bundles.append((a_items, {abrand}))

        for bundle, required_brands in candidate_bundles:
            unlinked_in_bundle = [
                it for it in bundle if it[1] in unlinked_ids and it[1] not in matched_unlinked
            ]
            if not unlinked_in_bundle:
                continue
            total_amt = sum((abs(Decimal(str(it[2]["amount"]))) for it in bundle), Decimal("0"))
            variants = format_amount_variants(total_amt)
            min_d = min(it[0] for it in bundle)
            max_d = max(it[0] for it in bundle)

            for key, alias, ev_d, raw, low in prepared:
                if ev_d is not None and not (
                    (max_d - ev_d).days >= -4 and (min_d - ev_d).days <= 10
                ):
                    continue
                if not all(b in low for b in required_brands):
                    continue
                if _amount_in_text(variants, raw):
                    for _, tid, _, _, _ in unlinked_in_bundle:
                        pair = (tid, key)
                        if pair not in seen_pairs:
                            seen_pairs.add(pair)
                            links.append((tid, key, alias, ev_d))
                        matched_unlinked.add(tid)
                    break

    return links


class EvidenceService:
    """Coordinates deterministic intake matching and rate-limited transaction-scoped search."""

    def __init__(
        self,
        gmail: GmailReadOnlyConnector,
        kv_store: EvidenceKVStore,
        *,
        default_days_before: int = 7,
        default_days_after: int = 3,
        max_window_days: int = 14,
        max_searches_per_tx_hour: int = 4,
        max_searches_global_hour: int = 40,
    ) -> None:
        self._gmail = gmail
        self._kv = kv_store
        self._default_days_before = default_days_before
        self._default_days_after = default_days_after
        self._max_window_days = min(max(max_window_days, 1), 14)
        self._max_per_tx_hour = max_searches_per_tx_hour
        self._max_global_hour = max_searches_global_hour
        self._global_hits: deque[float] = deque()
        self._per_tx_hits: dict[str, deque[float]] = {}

    @property
    def kv_store(self) -> EvidenceKVStore:
        return self._kv

    def _enforce_rate_limit(self, tx_key: str, *, account_count: int = 1) -> None:
        now = time.monotonic()
        cutoff = now - 3600.0
        units = max(1, account_count)

        while self._global_hits and self._global_hits[0] < cutoff:
            self._global_hits.popleft()
        if self._global_hits and len(self._global_hits) + units > self._max_global_hour:
            raise EvidenceRateLimitError("Global hourly Gmail evidence search limit exceeded")
        if len(self._global_hits) >= self._max_global_hour:
            raise EvidenceRateLimitError("Global hourly Gmail evidence search limit exceeded")

        tx_q = self._per_tx_hits.setdefault(tx_key, deque())
        while tx_q and tx_q[0] < cutoff:
            tx_q.popleft()
        if len(tx_q) >= self._max_per_tx_hour:
            raise EvidenceRateLimitError(
                f"Per-transaction hourly Gmail search limit exceeded for {tx_key}"
            )

        for _ in range(units):
            self._global_hits.append(now)
        tx_q.append(now)

    async def match_for_transaction(
        self,
        *,
        booked_at: datetime | date,
        amount: Decimal,
        merchant_text: str = "",
        description: str = "",
        extra_keywords: list[str] | None = None,
        days_before: int | None = None,
        days_after: int | None = None,
        max_per_account: int = 6,
        rate_limit_tx_key: str | None = None,
    ) -> list[dict[str, Any]]:
        """Query connected Gmail accounts inside a strict date window and cache results in KV."""
        aliases = self._gmail.list_account_aliases()
        if not aliases:
            return []

        if rate_limit_tx_key is not None:
            self._enforce_rate_limit(rate_limit_tx_key, account_count=len(aliases))

        b_date = booked_at.date() if isinstance(booked_at, datetime) else booked_at
        if (
            days_before is None
            and rate_limit_tx_key is None
            and not extra_keywords
            and is_sepa_or_invoice_tx(merchant_text, description)
        ):
            # Server-internal SEPA/invoice matching gets a 30-day lookback (invoices often
            # arrive 2-4 weeks before bank transfer/debit); agent calls stay clamped to 14d.
            d_before = max(self._default_days_before, 30)
        else:
            d_before = min(
                max(days_before if days_before is not None else self._default_days_before, 0),
                self._max_window_days,
            )
        d_after = min(
            max(days_after if days_after is not None else self._default_days_after, 0),
            self._max_window_days,
        )

        # Validate keywords via shared EvidenceSearchRequest guardrail (covers both REST & MCP)
        validated = EvidenceSearchRequest(
            keywords=extra_keywords or [],
            days_before=min(d_before, self._max_window_days),
            days_after=d_after,
            max_per_account=max(1, min(max_per_account, 10)),
        )

        narrow_q = build_deterministic_gmail_query(
            booked_date=b_date,
            amount=amount,
            merchant_text=merchant_text,
            description=description,
            days_before=d_before,
            days_after=validated.days_after,
            extra_keywords=validated.keywords or None,
            narrow_by_merchant=not validated.keywords,
        )
        broad_q = build_deterministic_gmail_query(
            booked_date=b_date,
            amount=amount,
            merchant_text=merchant_text,
            description=description,
            days_before=d_before,
            days_after=validated.days_after,
            extra_keywords=validated.keywords or None,
            narrow_by_merchant=False,
        )
        queries = [narrow_q, broad_q] if narrow_q != broad_q else [broad_q]

        for query in queries:
            matched: list[dict[str, Any]] = []
            failed_accounts = 0
            for alias in aliases:
                try:
                    messages = await self._gmail.search_and_fetch(
                        account_alias=alias,
                        query=query,
                        max_results=validated.max_per_account,
                    )
                except GmailConnectorError as exc:
                    failed_accounts += 1
                    logger.warning("Gmail evidence search failed for alias %r: %s", alias, exc)
                    continue
                for msg in messages:
                    key = str(msg["evidence_key"])
                    self._kv.put(key, msg)
                    matched.append(msg)

            if failed_accounts == len(aliases):
                raise GmailConnectorError(
                    "All connected Gmail accounts failed during evidence search"
                )
            if matched:
                return matched
        return []

    def get_evidence_items(self, evidence_keys: list[str]) -> list[dict[str, Any]]:
        gmail_keys = [k for k in evidence_keys if k.startswith("gmail:")]
        amz_keys = [k for k in evidence_keys if k.startswith("amazon_csv:")]
        out: list[dict[str, Any]] = []
        if gmail_keys:
            out.extend(self._kv.get_many(gmail_keys, source_type="gmail_receipt"))
        if amz_keys:
            out.extend(self._kv.get_many(amz_keys, source_type="amazon_order_csv"))
        return out

    async def backfill_amazon_by_date_amount(
        self,
        transactions: list[dict[str, Any]],
        *,
        max_txs: int = 200,
        pause_seconds: float = 1.2,
        per_msg_pause: float = 0.06,
        on_tx_links: Any = None,
    ) -> dict[str, Any]:
        """Fallback Gmail backfill matching card/Visa Amazon debits by purchase date + exact amount.

        First checks locally cached Gmail items (zero API calls), then queries Gmail politely
        for remaining transactions using strict date-bounded amount queries.
        """
        import asyncio

        if not transactions:
            return {
                "txs_scanned": 0,
                "local_matches": 0,
                "gmail_queries": 0,
                "emails_cached": 0,
                "matched_txs": 0,
                "matched_links": [],
                "errors": 0,
            }

        def _tx_eff_date(t: dict[str, Any]) -> date:
            desc = str(t.get("description") or "")
            m = _CARD_DATE_VOM_RE.search(desc)
            if m:
                try:
                    return date(int(m.group(3)), int(m.group(2)), int(m.group(1)))
                except ValueError:
                    pass
            vd = t.get("value_date")
            if isinstance(vd, date) and not isinstance(vd, datetime):
                return vd
            if isinstance(vd, str) and len(vd) >= 10:
                try:
                    return date.fromisoformat(vd[:10])
                except ValueError:
                    pass
            ba = t["booked_at"]
            return ba.date() if isinstance(ba, datetime) else date.fromisoformat(str(ba)[:10])

        scoped = transactions[: max(1, max_txs)]
        known_keys: set[str] = set()
        cached_amz: list[tuple[str, str, date | None, str]] = []
        for item in self._kv.iter_items(source_type="gmail_receipt"):
            key = str(item.get("evidence_key") or "").strip()
            if not key:
                continue
            known_keys.add(key)
            hay = (
                f"{item.get('from') or ''} {item.get('subject') or ''} "
                f"{item.get('snippet') or ''} {item.get('text_body') or ''}"
            )
            if "amazon" in hay.lower():
                cached_amz.append(
                    (key, str(item.get("account_alias") or "gmail"), parse_evidence_date(item), hay)
                )

        matched_links: list[tuple[UUID, str, str]] = []
        matched_tx_ids: set[UUID] = set()
        seen_pairs: set[tuple[UUID, str]] = set()
        local_matches = 0

        # Pass 1: Zero-cost local KV match by exact amount + date window
        unmatched_for_gmail: list[tuple[UUID, date, Decimal, dict[str, Any]]] = []
        local_batch: list[tuple[UUID, str, str]] = []
        for tx in scoped:
            tx_id = UUID(str(tx["id"]))
            amt = Decimal(str(tx["amount"]))
            if amt >= 0:
                continue
            eff_d = _tx_eff_date(tx)
            variants = format_amount_variants(amt)
            found_local = False
            for key, alias, ev_d, hay in cached_amz:
                if ev_d is not None and not (-3 <= (eff_d - ev_d).days <= 9):
                    continue
                if any(v in hay for v in variants):
                    if (tx_id, key) not in seen_pairs:
                        seen_pairs.add((tx_id, key))
                        link = (tx_id, key, alias)
                        matched_links.append(link)
                        local_batch.append(link)
                    matched_tx_ids.add(tx_id)
                    found_local = True
            if found_local:
                local_matches += 1
            else:
                unmatched_for_gmail.append((tx_id, eff_d, amt, tx))

        if local_batch and on_tx_links is not None:
            await on_tx_links(local_batch)

        # Pass 2: Polite Gmail date + exact amount search for remaining Amazon card debits
        aliases = self._gmail.list_account_aliases()
        gmail_queries = 0
        emails_cached = 0
        errors = 0

        if aliases and unmatched_for_gmail:
            for idx, (tx_id, eff_d, amt, tx) in enumerate(unmatched_for_gmail):
                if idx > 0 and pause_seconds > 0:
                    await asyncio.sleep(pause_seconds)
                query = build_deterministic_gmail_query(
                    booked_date=eff_d,
                    amount=amt,
                    merchant_text="amazon",
                    description=str(tx.get("description") or ""),
                    days_before=7,
                    days_after=3,
                )
                tx_batch: list[tuple[UUID, str, str]] = []
                for alias in aliases:
                    gmail_queries += 1
                    try:
                        messages = await self._gmail.search_and_fetch(
                            account_alias=alias,
                            query=query,
                            max_results=5,
                            skip_keys=known_keys,
                            per_msg_pause=per_msg_pause,
                        )
                    except GmailConnectorError as exc:
                        errors += 1
                        logger.warning(
                            "Amazon date+amount Gmail fallback failed for tx %s (%s): %s",
                            tx_id,
                            alias,
                            exc,
                        )
                        continue
                    for msg in messages:
                        key = str(msg.get("evidence_key") or "").strip()
                        if not key:
                            continue
                        self._kv.put(key, msg)
                        known_keys.add(key)
                        emails_cached += 1
                        if (tx_id, key) not in seen_pairs:
                            seen_pairs.add((tx_id, key))
                            link = (tx_id, key, alias)
                            matched_links.append(link)
                            tx_batch.append(link)
                        matched_tx_ids.add(tx_id)
                if tx_batch and on_tx_links is not None:
                    await on_tx_links(tx_batch)

        return {
            "txs_scanned": len(scoped),
            "local_matches": local_matches,
            "gmail_queries": gmail_queries,
            "emails_cached": emails_cached,
            "matched_txs": len(matched_tx_ids),
            "matched_links": matched_links,
            "errors": errors,
        }

    async def backfill_amazon_orders(
        self,
        order_id_to_tx_ids: dict[str, list[UUID]],
        *,
        chunk_size: int = 8,
        max_chunks: int = 80,
        pause_seconds: float = 1.5,
        per_msg_pause: float = 0.06,
        on_chunk_links: Any = None,
    ) -> dict[str, Any]:
        """Batch-fetch Gmail receipts for historical Amazon Order IDs and cache them in KV.

        1. First matches against already-cached KV receipts (zero Gmail calls).
        2. Queries Gmail politely in small OR chunks for remaining Order IDs, skipping
           already-cached message IDs and committing links incrementally via ``on_chunk_links``.
        """
        import asyncio

        if not order_id_to_tx_ids:
            return {
                "orders_scanned": 0,
                "chunks_queried": 0,
                "emails_cached": 0,
                "matched_orders": 0,
                "matched_links": [],
                "errors": 0,
            }

        valid_ids = [
            oid for oid in order_id_to_tx_ids if _STRICT_AMAZON_ORDER_ID_RE.fullmatch(oid.strip())
        ]
        target_set = set(valid_ids)
        seen_links: set[tuple[UUID, str]] = set()
        matched_links: list[tuple[UUID, str, str]] = []
        matched_order_ids: set[str] = set()

        # Pass 1: Zero-cost match against already-cached KV receipts
        local_chunk_links: list[tuple[UUID, str, str]] = []
        known_keys: set[str] = set()
        for cached in self._kv.iter_items(source_type="gmail_receipt"):
            key = str(cached.get("evidence_key") or "").strip()
            if key:
                known_keys.add(key)
            haystack = (
                f"{cached.get('subject') or ''} "
                f"{cached.get('snippet') or ''} "
                f"{cached.get('text_body') or ''}"
            )
            found_oids = set(_AMAZON_ORDER_ID_RE.findall(haystack)) & target_set
            if not found_oids or not key:
                continue
            alias = str(cached.get("account_alias") or "gmail")
            for oid in found_oids:
                matched_order_ids.add(oid)
                for tx_id in order_id_to_tx_ids.get(oid, []):
                    pair = (tx_id, key)
                    if pair not in seen_links:
                        seen_links.add(pair)
                        link = (tx_id, key, alias)
                        matched_links.append(link)
                        local_chunk_links.append(link)

        if local_chunk_links and on_chunk_links is not None:
            await on_chunk_links(local_chunk_links)
        local_matched_count = len(matched_order_ids)

        # Pass 2: Query Gmail only for Order IDs not yet found in KV
        aliases = self._gmail.list_account_aliases()
        remaining_ids = [oid for oid in valid_ids if oid not in matched_order_ids]
        if not aliases or not remaining_ids:
            return {
                "orders_scanned": len(valid_ids),
                "chunks_queried": 0,
                "emails_cached": 0,
                "matched_orders": len(matched_order_ids),
                "matched_links": matched_links,
                "errors": 0,
            }

        safe_chunk = max(1, min(chunk_size, 10))
        chunks = [
            remaining_ids[i : i + safe_chunk] for i in range(0, len(remaining_ids), safe_chunk)
        ][: max(1, max_chunks)]

        emails_cached = 0
        chunks_queried = 0
        errors = 0

        for idx, chunk in enumerate(chunks):
            if idx > 0 and pause_seconds > 0:
                await asyncio.sleep(pause_seconds)
            query = build_amazon_order_batch_query(chunk)
            chunk_set = set(chunk)
            chunks_queried += 1
            chunk_links: list[tuple[UUID, str, str]] = []
            for alias in aliases:
                try:
                    messages = await self._gmail.search_and_fetch(
                        account_alias=alias,
                        query=query,
                        max_results=min(25, len(chunk) * 3),
                        skip_keys=known_keys,
                        per_msg_pause=per_msg_pause,
                    )
                except GmailConnectorError as exc:
                    errors += 1
                    logger.warning(
                        "Amazon order backfill chunk %d failed (%s): %s", idx, alias, exc
                    )
                    continue

                for msg in messages:
                    key = str(msg.get("evidence_key") or "").strip()
                    if not key:
                        continue
                    self._kv.put(key, msg)
                    known_keys.add(key)
                    emails_cached += 1
                    haystack = (
                        f"{msg.get('subject') or ''} "
                        f"{msg.get('snippet') or ''} "
                        f"{msg.get('text_body') or ''}"
                    )
                    found_oids = set(_AMAZON_ORDER_ID_RE.findall(haystack)) & chunk_set
                    for oid in found_oids:
                        matched_order_ids.add(oid)
                        for tx_id in order_id_to_tx_ids.get(oid, []):
                            pair = (tx_id, key)
                            if pair not in seen_links:
                                seen_links.add(pair)
                                link = (tx_id, key, alias)
                                matched_links.append(link)
                                chunk_links.append(link)
            if chunk_links and on_chunk_links is not None:
                await on_chunk_links(chunk_links)

        return {
            "orders_scanned": local_matched_count + sum(len(c) for c in chunks),
            "chunks_queried": chunks_queried,
            "emails_cached": emails_cached,
            "matched_orders": len(matched_order_ids),
            "matched_links": matched_links,
            "errors": errors,
        }

    async def run_continuous_backfill_step(
        self,
        unlinked_txs: list[dict[str, Any]],
        *,
        done_merchants: set[str],
        anchor_txs: list[dict[str, Any]] | None = None,
        max_merchants: int = 12,
        min_merchant_txs: int = 3,
        max_single_txs: int = 60,
        pause_seconds: float = 0.0,
        per_msg_pause: float = 0.0,
        concurrency: int = 5,
        skip_local_rematch: bool = False,
        on_links: Any = None,
        on_bundle_links: Any = None,
    ) -> dict[str, Any]:
        """Run one resumable, quota-safe step of the continuous backwards Gmail backfill.

        Walks strictly year-by-year backwards (e.g. finish 2026 bulk -> 2026 one-offs -> 2025 bulk):
        0. Optional zero-API-cost local KV rematch against already-cached Gmail receipts.
        1. Phase 1 — Recurring merchant bulk sweep for the newest active year.
        2. Phase 2 — Concurrent single-tx sweep for remaining one-offs in that year (or earlier).
        """
        import asyncio

        workers = max(1, min(concurrency, 8))
        eligible = [
            tx
            for tx in unlinked_txs
            if Decimal(str(tx["amount"])) != 0
            and not is_likely_offline_pos(
                str(tx.get("counterparty_name") or tx.get("merchant_raw") or ""),
                str(tx.get("description") or ""),
            )
        ]

        # --- Step 0: Zero-API-cost local KV rematch (skipped when KV count unchanged) ---
        cached_all: list[dict[str, Any]] | None = None
        local_links: list[tuple[UUID, str, str, date | None]] = []
        local_linked_ids: set[UUID] = set()
        if skip_local_rematch:
            known_keys = set(self._kv.list_keys(source_type="gmail_receipt"))
        else:
            cached_all = self._kv.iter_items(source_type="gmail_receipt")
            known_keys = {
                str(m.get("evidence_key") or "").strip()
                for m in cached_all
                if m.get("evidence_key")
            }
            local_links = match_cached_emails_to_txs(
                eligible, cached_all, require_merchant_overlap=True
            )
            seen_local = {(tid, key) for tid, key, _, _ in local_links}
            bundle_links = [
                link
                for link in match_split_travel_bundles(eligible, cached_all, anchor_txs=anchor_txs)
                if (link[0], link[1]) not in seen_local
            ]
            local_linked_ids = {tid for tid, _, _, _ in local_links} | {
                tid for tid, _, _, _ in bundle_links
            }
            if local_links and on_links is not None:
                await on_links(local_links)
            bundle_cb = on_bundle_links if on_bundle_links is not None else on_links
            if bundle_links and bundle_cb is not None:
                await bundle_cb(bundle_links)
            local_links = [*local_links, *bundle_links]
            if local_linked_ids:
                self._kv.mark_txs_checked([(str(tid), 1) for tid in local_linked_ids])

        checked_ids = self._kv.get_checked_tx_ids()
        remaining = [
            tx
            for tx in eligible
            if UUID(str(tx["id"])) not in local_linked_ids and str(tx["id"]) not in checked_ids
        ]
        aliases = self._gmail.list_account_aliases()
        if not aliases or not remaining:
            return {
                "phase": "completed" if not remaining else "no_gmail",
                "local_links": len(local_links),
                "merchants_swept": [],
                "merchant_links": 0,
                "single_txs_checked": 0,
                "single_links": 0,
                "emails_cached": 0,
                "gmail_queries": 0,
                "remaining_merchants": 0,
                "remaining_txs": len(remaining),
                "cursor_date": None,
                "rate_limited": False,
                "errors": 0,
            }

        # Determine the newest year with unfinished eligible transactions so we complete
        # each calendar year (recurring bulk + one-offs) before moving back to the prior year.
        active_year = max(_tx_effective_date(tx).year for tx in remaining)

        # --- Phase 1: Recurring Merchant Bulk Sweep (merchant+year shards, newest -> oldest) ---
        merchant_groups: dict[str, tuple[str, int, list[dict[str, Any]]]] = {}
        for tx in remaining:
            mk = extract_bulk_merchant_key(tx)
            if mk is None:
                continue
            bkey, bphrase = mk
            yr = _tx_effective_date(tx).year
            shard_key = f"{bkey}:{yr}"
            if shard_key in done_merchants or bkey in done_merchants:
                continue
            entry = merchant_groups.setdefault(shard_key, (bphrase, yr, []))
            entry[2].append(tx)

        ranked_merchants = [
            (shard_key, bphrase, yr, mtxs)
            for shard_key, (bphrase, yr, mtxs) in merchant_groups.items()
            if len(mtxs) >= min_merchant_txs
        ]
        ranked_merchants.sort(key=lambda item: (-item[2], -len(item[3]), item[0]))
        active_year_merchants = [m for m in ranked_merchants if m[2] == active_year]

        merchants_swept: list[str] = []
        merchant_links_total = 0
        emails_cached = 0
        gmail_queries = 0
        errors = 0
        rate_limited = False
        newly_linked_ids: set[UUID] = set()

        if active_year_merchants:
            if cached_all is None:
                cached_all = self._kv.iter_items(source_type="gmail_receipt")
            for m_idx, (shard_key, bphrase, _yr, mtxs) in enumerate(
                active_year_merchants[:max_merchants]
            ):
                if m_idx > 0 and pause_seconds > 0:
                    await asyncio.sleep(pause_seconds)
                bkey = shard_key.split(":", 1)[0]
                dates = [_tx_effective_date(t) for t in mtxs]
                min_d, max_d = min(dates), max(dates)
                try:
                    query = build_merchant_bulk_gmail_query(bphrase, min_date=min_d, max_date=max_d)
                except ValueError:
                    done_merchants.add(shard_key)
                    continue

                fetched_for_merchant: list[dict[str, Any]] = []
                merchant_failed = False
                for alias in aliases:
                    gmail_queries += 1
                    try:
                        msgs = await self._gmail.search_and_fetch_paginated(
                            account_alias=alias,
                            query=query,
                            max_results=150,
                            skip_keys=known_keys,
                            per_msg_pause=per_msg_pause,
                            concurrency=workers,
                        )
                    except GmailConnectorError as exc:
                        errors += 1
                        msg_txt = str(exc).lower()
                        if "429" in msg_txt or "rate" in msg_txt or "403" in msg_txt:
                            rate_limited = True
                        merchant_failed = True
                        logger.warning(
                            "Merchant bulk Gmail sweep failed for %r (%s): %s",
                            shard_key,
                            alias,
                            exc,
                        )
                        break
                    for msg in msgs:
                        key = str(msg.get("evidence_key") or "").strip()
                        if not key:
                            continue
                        self._kv.put(key, msg)
                        known_keys.add(key)
                        cached_all.append(msg)
                        fetched_for_merchant.append(msg)
                        emails_cached += 1
                if rate_limited:
                    break
                if merchant_failed:
                    continue

                brand_pool = [
                    m
                    for m in cached_all
                    if bkey
                    in (
                        f"{m.get('from') or ''} {m.get('subject') or ''} "
                        f"{m.get('snippet') or ''} {m.get('text_body') or ''}"
                    ).lower()
                ]
                m_links = match_cached_emails_to_txs(
                    mtxs, brand_pool or fetched_for_merchant, require_merchant_overlap=False
                )
                if m_links and on_links is not None:
                    await on_links(m_links)
                merchant_links_total += len(m_links)
                m_linked_txs = {tid for tid, _, _, _ in m_links}
                newly_linked_ids.update(m_linked_txs)
                self._kv.mark_txs_checked(
                    [(str(t["id"]), 1 if UUID(str(t["id"])) in m_linked_txs else 0) for t in mtxs]
                )
                done_merchants.add(shard_key)
                merchants_swept.append(f"{shard_key} ({len(m_linked_txs)}/{len(mtxs)})")

        rem_active_merchants = max(0, len(active_year_merchants) - len(merchants_swept))
        rem_merchants = max(0, len(ranked_merchants) - len(merchants_swept))

        # --- Phase 2: Concurrent Single-Tx Sweep for newest active year (once its bulk is done) ---
        single_txs_checked = 0
        single_links_total = 0
        cursor_date: str | None = None
        checked_now = self._kv.get_checked_tx_ids()
        remaining_single = [
            tx
            for tx in remaining
            if UUID(str(tx["id"])) not in newly_linked_ids and str(tx["id"]) not in checked_now
        ]
        remaining_single.sort(key=lambda t: (_tx_effective_date(t), str(t["id"])), reverse=True)

        # Scope Phase 2 to the newest active year when older years still have bulk shards pending
        if rem_merchants > 0:
            p2_candidates = [
                tx for tx in remaining_single if _tx_effective_date(tx).year == active_year
            ]
        else:
            p2_candidates = remaining_single

        if not rate_limited and rem_active_merchants == 0 and p2_candidates and max_single_txs > 0:
            batch_single = p2_candidates[:max_single_txs]
            sem = asyncio.Semaphore(workers)

            async def _probe_tx(
                tx: dict[str, Any],
            ) -> tuple[UUID, date, list[dict[str, Any]], bool, bool]:
                nonlocal rate_limited, gmail_queries
                tx_id = UUID(str(tx["id"]))
                eff_d = _tx_effective_date(tx)
                if rate_limited:
                    return tx_id, eff_d, [], False, True
                amt = Decimal(str(tx["amount"]))
                merchant = str(tx.get("counterparty_name") or tx.get("merchant_raw") or "")
                desc = str(tx.get("description") or "")
                async with sem:
                    if rate_limited:
                        return tx_id, eff_d, [], False, True
                    gmail_queries += len(aliases)
                    try:
                        msgs = await self.match_for_transaction(
                            booked_at=eff_d,
                            amount=amt,
                            merchant_text=merchant,
                            description=desc,
                        )
                        return tx_id, eff_d, msgs, False, False
                    except GmailConnectorError as exc:
                        msg_txt = str(exc).lower()
                        if "429" in msg_txt or "rate" in msg_txt or "403" in msg_txt:
                            rate_limited = True
                            return tx_id, eff_d, [], True, True
                        return tx_id, eff_d, [], True, False

            # Process in sub-chunks of 15 so links + progress commit incrementally
            chunk_sz = max(workers, 15)
            for c_start in range(0, len(batch_single), chunk_sz):
                if rate_limited:
                    break
                sub = batch_single[c_start : c_start + chunk_sz]
                if workers == 1:
                    results = []
                    for s_i, tx in enumerate(sub):
                        if (c_start + s_i) > 0 and pause_seconds > 0:
                            await asyncio.sleep(pause_seconds)
                        results.append(await _probe_tx(tx))
                        if rate_limited:
                            break
                else:
                    results = list(await asyncio.gather(*(_probe_tx(tx) for tx in sub)))

                chunk_links: list[tuple[UUID, str, str, date | None]] = []
                checked_batch: list[tuple[str, int]] = []
                for tx_id, eff_d, msgs, had_err, was_rl in results:
                    if was_rl:
                        if had_err:
                            errors += 1
                        continue
                    cursor_date = eff_d.isoformat()
                    if had_err:
                        errors += 1
                        checked_batch.append((str(tx_id), 0))
                        single_txs_checked += 1
                        continue
                    for msg in msgs:
                        key = str(msg.get("evidence_key") or "").strip()
                        if not key:
                            continue
                        if key not in known_keys:
                            known_keys.add(key)
                            emails_cached += 1
                        chunk_links.append(
                            (
                                tx_id,
                                key,
                                str(msg.get("account_alias") or "gmail"),
                                parse_evidence_date(msg),
                            )
                        )
                    if msgs:
                        newly_linked_ids.add(tx_id)
                    checked_batch.append((str(tx_id), len(msgs)))
                    single_txs_checked += 1

                if chunk_links and on_links is not None:
                    await on_links(chunk_links)
                single_links_total += len(chunk_links)
                if checked_batch:
                    self._kv.mark_txs_checked(checked_batch)

        final_checked = self._kv.get_checked_tx_ids()
        final_remaining = [
            tx
            for tx in eligible
            if UUID(str(tx["id"])) not in local_linked_ids
            and UUID(str(tx["id"])) not in newly_linked_ids
            and str(tx["id"]) not in final_checked
        ]
        if rate_limited:
            phase = "rate_limited"
        elif final_remaining:
            next_year = max(_tx_effective_date(tx).year for tx in final_remaining)
            has_next_bulk = any(
                m[2] == next_year and m[0] not in done_merchants for m in ranked_merchants
            )
            phase = "merchant_bulk" if has_next_bulk else "backwards_sweep"
        else:
            phase = "completed"

        return {
            "phase": phase,
            "local_links": len(local_links),
            "merchants_swept": merchants_swept,
            "merchant_links": merchant_links_total,
            "single_txs_checked": single_txs_checked,
            "single_links": single_links_total,
            "emails_cached": emails_cached,
            "gmail_queries": gmail_queries,
            "remaining_merchants": rem_merchants,
            "remaining_txs": len(final_remaining),
            "cursor_date": cursor_date,
            "rate_limited": rate_limited,
            "errors": errors,
        }
