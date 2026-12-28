"""Deterministic agent discovery helpers: opaque-merchant hints & vacation candidate clustering."""

from __future__ import annotations

import re
from datetime import date, datetime
from decimal import Decimal
from typing import Any

_OPAQUE_MERCHANT_RE = re.compile(
    r"(?:\bamazon\b|\bamzn\b|^paypal(?:\s*\(?europe\)?.*)?$|apple\.com|klarna|bargeld|"
    r"geldautomat|\batm\b|barauszahlung|sumup|zettle|adyen|stripe|mollie|unzer|"
    r"lastschrift\s+aus\s+kartenzahlung|kartenverf(?:ue|ü)gung|visa\s+debitkartenumsatz|"
    r"google[\.\s]+play|google\s+payment|^google$|microsoft\s+payments)",
    re.IGNORECASE,
)

# Merchant-specific DKB PayPal rows ('PAYPAL..ACME.SHOP', 'PAYPAL .GROCERY') carry the actual
# merchant name, so after Stage 2 deduplication they are clean rule candidates (not opaque).
_PAYPAL_NAMED_MERCHANT_RE = re.compile(r"^paypal[\.\s]{1,3}[a-z0-9]{3,}", re.IGNORECASE)

_BOOKING_MERCHANT_RE = re.compile(
    r"(?:lufthansa|ryanair|easyjet|eurowings|swiss\s+int|austrian\s+air|air\s+france|"
    r"\bklm\b|british\s+airways|united\s+air|delta\s+air|american\s+air|emirates|"
    r"qatar\s+air|condor|tuifly|vueling|iberia|ita\s+airways|tap\s+portugal|finnair|"
    r"scandinavian\s+air|norwegian\s+air|singapore\s+air|ana\s+air|\bjal\b|booking\.com|"
    r"airbnb|expedia|hotels\.com|agoda|vrbo|fewo[\-\s]?direkt|\btui\b|dertour|"
    r"check24\s+reise|aida\s+cruises|mein\s+schiff|reiseb(?:ue|ü)ro|flugladen|opodo|"
    r"skyscanner|travel\s+insurance|reiseversicherung|reiser(?:ue|ü)cktritt|"
    r"euro\s*disney|disneyland|tokyo\s+disney)",
    re.IGNORECASE,
)

_ONTRIP_TRAVEL_RE = re.compile(
    r"(?:\bhotel\b|\bresort\b|\bhostel\b|\bpension\b|ferienwohnung|chalet|gast(?:hof|haus)|"
    r"\bsixt\b|europcar|\bhertz\b|\bavis\b|\balamo\b|enterprise\s+rent|mietwagen|"
    r"bergbahn|seilbahn|skipass|skilift|skischule|skiverleih|gondelbahn|"
    r"flughafen|airport|duty\s*free|vignette|asfinag|autostrada|peage|tollticket|"
    r"oebb|\böbb\b|\bsbb\b|trenitalia|sncf|eurostar|\bferry\b|f(?:ae|ä)hre)",
    re.IGNORECASE,
)

# Embedded FX strings inside EUR-settled German bank/Visa statements:
# e.g. comdirect Visa "Betrag: -557,00 SGD Kurs: 1,4423" or DKB "in Fremdwährung"
_EMBEDDED_FX_CODE_RE = re.compile(
    r"(?:Betrag:\s*-?[\d.,]+\s*([A-Z]{3})\b|"
    r"\b([A-Z]{3})\s+[\d.,]+\s+Kurs\b|"
    r"\bKurs:\s*[\d.,]+\s*([A-Z]{3})\b)",
    re.IGNORECASE,
)
_EMBEDDED_FX_GENERIC_RE = re.compile(
    r"(?:in\s+fremdw(?:ae|ä)hrung|fremdw(?:ae|ä)hrungsumsatz|auslandseinsatz)",
    re.IGNORECASE,
)

# Digital / SaaS / remote e-commerce merchants charged in USD/GBP that are NOT physical travel
_REMOTE_FX_SAAS_RE = re.compile(
    r"(?:netflix|headspace|cloudflare|blizzard|steam|valve|spotify|apple\.com|"
    r"google|microsoft|github|openai|anthropic|adobe|dropbox|notion|figma|"
    r"digitalocean|amazon|amzn|patreon|substack|nabu\s+casa|namecheap|gandi|"
    r"hetzner|fastmail|1password|proton|audible|kindle|nytimes|economist|medium|"
    r"youtube|twitch|discord|playstation|nintendo|xbox|epic\s+games|itch\.io|"
    r"humblebundle|udemy|coursera|barnes\s*&?\s*noble)",
    re.IGNORECASE,
)

_CARD_DATE_VOM_RE = re.compile(r"\bvom\s+(\d{2})\.(\d{2})\.(\d{4})\b", re.IGNORECASE)


def is_opaque_merchant(counterparty: str, sample_descriptions: list[str] | None = None) -> bool:
    """Return True if a merchant is a multi-category aggregator (skip blanket static rules)."""
    cp = counterparty.strip()
    if _PAYPAL_NAMED_MERCHANT_RE.match(cp) and not re.search(
        r"paypal[\.\s]+(europe|inst|amazon|amzn|google|apple|ebay|klarna)", cp, re.IGNORECASE
    ):
        return False
    if _OPAQUE_MERCHANT_RE.search(cp):
        return True
    hay = " ".join(sample_descriptions or [])
    return bool(
        re.search(
            r"(?:\bamazon\b|\bamzn\b|apple\.com/bill|klarna|lastschrift\s+aus\s+kartenzahlung)",
            hay,
            re.IGNORECASE,
        )
    )


def _effective_tx_date(tx: dict[str, Any]) -> date:
    """Prefer embedded German card purchase date ('vom DD.MM.YYYY') or value_date over booked_at."""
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
    return _to_date(tx["booked_at"])


def _to_date(val: Any) -> date:
    if isinstance(val, datetime):
        return val.date()
    if isinstance(val, date):
        return val
    return date.fromisoformat(str(val)[:10])


def _tx_text(tx: dict[str, Any]) -> str:
    return " ".join(
        str(x)
        for x in (
            tx.get("counterparty_name") or "",
            tx.get("merchant_raw") or "",
            tx.get("description") or "",
        )
        if x
    )


def _extract_embedded_fx(txt: str) -> str | None:
    m = _EMBEDDED_FX_CODE_RE.search(txt)
    if m:
        for grp in m.groups():
            if grp and grp.upper() != "EUR":
                return grp.upper()
    if _EMBEDDED_FX_GENERIC_RE.search(txt):
        return "FX"
    return None


def _norm_merchant_key(tx: dict[str, Any]) -> str:
    raw = str(tx.get("counterparty_name") or tx.get("merchant_raw") or "").strip().lower()
    return re.sub(r"\s+", " ", raw)


def discover_vacation_candidates(
    transactions: list[dict[str, Any]],
    accounts: list[dict[str, Any]],
    *,
    gap_days: int = 5,
    min_year: int | None = None,
    max_year: int | None = None,
    max_clusters: int = 80,
    max_bookings: int = 150,
) -> dict[str, Any]:
    """Identify probable vacation date windows & pre-trip bookings from transaction signals.

    Signals used (zero PII hardcoded):
    - Native non-EUR card/checking spending AND embedded FX strings inside EUR-settled German
      Visa/DKB statements (e.g. 'Betrag: -557,00 SGD Kurs:', 'in Fremdwährung')
    - Excludes known remote SaaS/digital merchants & recurring monthly merchants (>=3 months)
      from FX-only travel clustering so monthly USD subscriptions never create fake trips
    - Airlines, lodging platforms, tour operators, theme parks (booking signals)
    - Hotels, resorts, rental cars, ski lifts, tolls, airports, foreign rail (on-trip signals)
    """
    acct_by_id = {str(a["id"]): a for a in accounts}

    # Pre-scan recurring merchant cadence: any merchant billed across >= 3 distinct YYYY-MM months
    # is treated as a recurring subscription/local merchant, NOT an FX-only travel trigger.
    merchant_months: dict[str, set[str]] = {}
    for tx in transactions:
        mk = _norm_merchant_key(tx)
        if mk:
            dt = _effective_tx_date(tx)
            merchant_months.setdefault(mk, set()).add(f"{dt.year}-{dt.month:02d}")
    recurring_merchants = {mk for mk, months in merchant_months.items() if len(months) >= 3}

    on_trip_hits: list[dict[str, Any]] = []
    booking_hits: list[dict[str, Any]] = []

    for tx in transactions:
        amt = Decimal(str(tx["amount"]))
        if amt >= 0:
            continue
        aid = str(tx["account_id"])
        acct = acct_by_id.get(aid, {})
        if acct.get("account_type") == "brokerage":
            continue
        dt = _effective_tx_date(tx)
        if min_year is not None and dt.year < min_year:
            continue
        if max_year is not None and dt.year > max_year:
            continue

        ccy = str(tx.get("currency") or "EUR").strip().upper()
        txt = _tx_text(tx)
        mk = _norm_merchant_key(tx)
        embedded_fx = _extract_embedded_fx(txt) if ccy == "EUR" else None
        raw_fx_code = ccy if ccy != "EUR" else embedded_fx

        is_booking = bool(_BOOKING_MERCHANT_RE.search(txt))
        is_ontrip_kw = bool(_ONTRIP_TRAVEL_RE.search(txt))
        is_remote_saas = bool(_REMOTE_FX_SAAS_RE.search(txt)) or (mk in recurring_merchants)
        # Only count FX as a physical travel signal if NOT a recurring/remote SaaS subscription
        is_travel_fx = (raw_fx_code is not None) and (not is_remote_saas)

        if not (is_travel_fx or is_booking or is_ontrip_kw):
            continue

        signals: list[str] = []
        if is_travel_fx and raw_fx_code:
            signals.append(f"fx:{raw_fx_code}")
        if is_booking:
            signals.append("booking")
        if is_ontrip_kw:
            signals.append("travel_merchant")

        entry = {
            "tx_id": str(tx["id"]),
            "date": dt,
            "account_alias": str(tx.get("account_alias") or acct.get("alias") or ""),
            "counterparty": str(tx.get("counterparty_name") or tx.get("merchant_raw") or "—")[:70],
            "description": str(tx.get("description") or "")[:110],
            "amount": abs(amt).quantize(Decimal("0.01")),
            "currency": ccy,
            "signals": signals,
            "evidence_count": int(tx.get("evidence_count") or 0),
        }
        if is_booking and not is_travel_fx and not is_ontrip_kw:
            booking_hits.append(entry)
        else:
            on_trip_hits.append(entry)

    on_trip_hits.sort(key=lambda e: (e["date"], e["tx_id"]))
    raw_clusters: list[list[dict[str, Any]]] = []
    for item in on_trip_hits:
        if not raw_clusters or (item["date"] - raw_clusters[-1][-1]["date"]).days > gap_days:
            raw_clusters.append([item])
        else:
            raw_clusters[-1].append(item)

    candidate_trips: list[dict[str, Any]] = []
    single_day_travel: list[dict[str, Any]] = []

    for grp in raw_clusters:
        start_d = grp[0]["date"]
        end_d = grp[-1]["date"]
        dur = (end_d - start_d).days + 1
        totals: dict[str, Decimal] = {}
        sigs: set[str] = set()
        merchants: list[str] = []
        for g in grp:
            totals[g["currency"]] = totals.get(g["currency"], Decimal("0.00")) + g["amount"]
            sigs.update(g["signals"])
            m = g["counterparty"]
            if m and m != "—" and m not in merchants and len(merchants) < 8:
                merchants.append(m)

        summary = {
            "start_date": start_d.isoformat(),
            "end_date": end_d.isoformat(),
            "duration_days": dur,
            "tx_count": len(grp),
            "currencies": sorted(totals.keys()),
            "totals_by_currency": {
                k: str(v.quantize(Decimal("0.01"))) for k, v in sorted(totals.items())
            },
            "signals": sorted(sigs),
            "sample_merchants": merchants,
            "evidence_tx_count": sum(1 for g in grp if g["evidence_count"] > 0),
            "sample_tx_ids": [g["tx_id"] for g in grp[:12]],
        }
        # Require >=2 travel-signal transactions OR a travel_merchant + fx combo to avoid lone noise
        if len(grp) >= 2:
            candidate_trips.append(summary)
        else:
            g0 = grp[0]
            single_day_travel.append(
                {
                    "tx_id": g0["tx_id"],
                    "booked_date": g0["date"].isoformat(),
                    "account_alias": g0["account_alias"],
                    "counterparty": g0["counterparty"],
                    "description": g0["description"],
                    "amount": str(g0["amount"]),
                    "currency": g0["currency"],
                    "signals": g0["signals"],
                    "evidence_count": g0["evidence_count"],
                }
            )

    candidate_trips.sort(key=lambda c: c["start_date"], reverse=True)

    bookings_out = [
        {
            "tx_id": b["tx_id"],
            "booked_date": b["date"].isoformat(),
            "account_alias": b["account_alias"],
            "counterparty": b["counterparty"],
            "description": b["description"],
            "amount": str(b["amount"]),
            "currency": b["currency"],
            "signals": b["signals"],
            "evidence_count": b["evidence_count"],
        }
        for b in sorted(booking_hits, key=lambda x: x["date"], reverse=True)
    ]
    all_bookings = sorted(
        bookings_out + single_day_travel, key=lambda x: x["booked_date"], reverse=True
    )

    return {
        "scanned_transactions": len(transactions),
        "candidate_trips_count": len(candidate_trips),
        "candidate_trips_truncated": len(candidate_trips) > max_clusters,
        "standalone_bookings_count": len(all_bookings),
        "standalone_bookings_truncated": len(all_bookings) > max_bookings,
        "candidate_trips": candidate_trips[:max_clusters],
        "standalone_bookings": all_bookings[:max_bookings],
    }
