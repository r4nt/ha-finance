"""Deterministic agent discovery helpers: opaque-merchant hints & vacation candidate clustering."""

from __future__ import annotations

import re
from datetime import date, datetime
from decimal import Decimal
from typing import Any

_OPAQUE_MERCHANT_RE = re.compile(
    r"(?:\bamazon\b|\bamzn\b|^paypal(?:\s*\(?europe\)?.*)?$|spaeter[\.\s]?zahlen|"
    r"später[\.\s]?zahlen|pay[\.\s]?in[\.\s]?3|apple\.com|klarna|bargeld|"
    r"geldautomat|\batm\b|barauszahlung|sumup|zettle|adyen|stripe|mollie|unzer|"
    r"lastschrift\s+aus\s+kartenzahlung|kartenverf(?:ue|ü)gung|visa\s+debitkartenumsatz|"
    r"google[\.\s]+play|google\s+payment|^google$|microsoft\s+payments)",
    re.IGNORECASE,
)

# Merchant-specific DKB PayPal rows ('PAYPAL..ACME.SHOP', 'PAYPAL .GROCERY') carry the actual
# merchant name, so after Stage 2 deduplication they are clean rule candidates (not opaque).
_PAYPAL_NAMED_MERCHANT_RE = re.compile(r"^paypal[\.\s]{1,3}[a-z0-9]{3,}", re.IGNORECASE)
_PAYPAL_PREFIX_RE = re.compile(r"^paypal[\.\s]+(.+)$", re.IGNORECASE)
_PAYPAL_SELF_WRAPPER_RE = re.compile(
    r"^(?:paypal(?:\s*\(?europe\)?.*)?|\(?europe\)?\s*s\.?\s*a\.?\s*r\.?\s*l\.?|"
    r"s\.?\s*a\.?\s*r\.?\s*l\.?|luxembourg|inst\b)",
    re.IGNORECASE,
)
_PP_EINKAUF_SEP_RE = re.compile(
    r",?\s*I\s?h\s?r\s+E\s?i\s?n\s?k\s?a\s?u\s?f\s+b\s?e\s?i\b",
    re.IGNORECASE,
)
_PP_PREFIX_NOISE_RE = re.compile(
    r"^(?:\d{4,}\s*/?\s*)?(?:PP\.\d{4}\.PP\s*/?\s*)?\.?\s*",
    re.IGNORECASE,
)
_PP_TRAILER_RE = re.compile(
    r"\s*(?:/\s*)?(?:ABBUCHUNG\s+VOM\s+PAY\s?PAL|End-to-End-Ref|Lastschrift\s*/\s*Belastung|"
    r"CORE\s*/\s*Mandatsref|Mandatsref|Gl(?:ä|ae)ubiger-ID)\b.*$",
    re.IGNORECASE,
)
_PP_VISA_SUFFIX_RE = re.compile(
    r"(?:/\d{6,}.*$|\s+\d{3}-\d{3}-\d{4,}(?:\s+\d{1,4})?$|\s+\d{7,}(?:\s+\d{1,4})?$)"
)


def _clean_sepa_fragment(raw: str) -> str:
    cleaned = re.sub(r";+", "", raw)
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" .,;:/|-")
    return cleaned


def _split_chars_and_spaces(text: str) -> tuple[list[str], set[int]]:
    chars: list[str] = []
    spaces: set[int] = set()
    for ch in text:
        if ch.isspace():
            if chars:
                spaces.add(len(chars))
        else:
            chars.append(ch)
    return chars, spaces


def _reconstruct_with_spaces(chars: list[str], spaces: set[int]) -> str:
    out: list[str] = []
    for idx, ch in enumerate(chars, start=1):
        out.append(ch)
        if idx in spaces and idx < len(chars):
            out.append(" ")
    return "".join(out)


def _reconcile_sepa_wrapped_copies(copy1: str, copy2: str) -> str:
    """Heal 27-char German SEPA line-wrap splits by intersecting space positions of two copies."""
    c1 = _clean_sepa_fragment(copy1)
    c2 = _clean_sepa_fragment(copy2)
    if not c1:
        return c2
    if not c2:
        return c1

    chars1, sp1 = _split_chars_and_spaces(c1)
    chars2, sp2 = _split_chars_and_spaces(c2)
    ns1 = "".join(chars1).lower()
    ns2 = "".join(chars2).lower()

    if ns1 == ns2:
        # Prefer mixed-case copy if one is all-caps, else copy2 (typically after 'Ihr Einkauf bei')
        base_chars = chars2 if (not c2.isupper() or c1.isupper()) else chars1
        return _reconstruct_with_spaces(base_chars, sp1 & sp2)
    if len(ns1) >= 4 and ns2.startswith(ns1):
        keep = (sp1 & sp2) | {pos for pos in sp2 if pos > len(ns1)}
        return _reconstruct_with_spaces(chars2, keep)
    if len(ns2) >= 4 and ns1.startswith(ns2):
        keep = (sp1 & sp2) | {pos for pos in sp1 if pos > len(ns2)}
        return _reconstruct_with_spaces(chars1, keep)
    # Truncated second copy (e.g. 'K' at end of 140-char memo): prefer the longer readable copy
    if len(ns1) >= 4 and len(ns2) < 4:
        return c1
    if len(ns2) >= 4 and len(ns1) < 4:
        return c2
    return c2 if len(c2) >= len(c1) else c1


def extract_effective_counterparty(
    counterparty: str | None,
    merchant_raw: str | None = None,
    description: str | None = None,
) -> tuple[str, bool]:
    """Unwrap German bank PayPal wrappers into the real inner merchant name.

    Returns ``(effective_merchant, unwrapped_from_paypal)``:
    - DKB Visa Debit ``PAYPAL..ACME.SHOP/35314369001`` -> ``("ACME.SHOP", True)``
    - Comdirect Visa ``PAYPAL ACMESHOP 35314369001 007`` -> ``("ACMESHOP", True)``
    - SEPA Direct Debit ``PayPal Europe S.a.r.l.`` with ``PP.1234.PP/. Acme, Ihr Einkauf bei Acme``
      -> ``("Acme", True)`` (with SEPA 27-char line-wrap spaces healed!)
    - Bare/unlabelled PayPal rows or self-wrappers -> ``(original_counterparty, False)``
    """
    raw_cp = re.sub(r"\s+", " ", (counterparty or merchant_raw or "").strip())
    desc = re.sub(r"\s+", " ", (description or "").strip())

    # 1. Card-level PayPal prefix ('PAYPAL..MERCHANT/digits' or 'PAYPAL MERCHANT 35314369001')
    m_pref = _PAYPAL_PREFIX_RE.match(raw_cp)
    if m_pref:
        rest = m_pref.group(1).strip()
        if rest and not _PAYPAL_SELF_WRAPPER_RE.match(rest):
            cleaned = _PP_VISA_SUFFIX_RE.sub("", rest)
            cleaned = re.sub(r"\s+", " ", cleaned).strip(" .,;:/|-")
            if len(cleaned) >= 2 and not _PAYPAL_SELF_WRAPPER_RE.match(cleaned):
                return cleaned, True

    # 2. SEPA Direct Debit PayPal wrapper ('PayPal (Europe) S.a.r.l. ...') -> inspect description
    is_sepa_pp = bool(re.match(r"^paypal\b", raw_cp, re.IGNORECASE)) or (
        not raw_cp and bool(re.search(r"\bPP\.\d{4}\.PP\b", desc, re.IGNORECASE))
    )
    if is_sepa_pp and desc:
        sep = _PP_EINKAUF_SEP_RE.search(desc)
        copy1 = ""
        copy2 = ""
        if sep:
            before = _PP_PREFIX_NOISE_RE.sub("", desc[: sep.start()]).strip()
            after = _PP_TRAILER_RE.sub("", desc[sep.end() :]).strip()
            copy1 = before
            copy2 = after
        else:
            # Fallback for memos with PP.xxxx.PP/. MERCHANT or 123456/. MERCHANT without separator
            m_no_sep = re.match(
                r"^(?:\d{4,}\s*/?\s*PP\.\d{4}\.PP\s*/?\s*\.?\s*|\d{4,}/\.\s*|PP\.\d{4}\.PP\s*/?\s*\.?\s*)(.+)$",
                desc,
                re.IGNORECASE,
            )
            if m_no_sep:
                copy1 = _PP_TRAILER_RE.sub("", m_no_sep.group(1)).strip()

        healed = _reconcile_sepa_wrapped_copies(copy1, copy2)
        if len(healed) >= 2 and not _PAYPAL_SELF_WRAPPER_RE.match(healed):
            return healed, True

    # 3. Default non-PayPal or bare unlabelled PayPal row
    fallback = raw_cp or desc[:40].strip()
    return fallback, False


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


def aggregate_unclassified_counterparties(
    rows: list[dict[str, Any]],
    *,
    limit: int = 80,
    min_count: int = 2,
) -> list[dict[str, Any]]:
    """Aggregate unclassified rows by PayPal-unwrapped effective counterparty."""
    capped_limit = max(1, min(limit, 250))
    capped_min = max(1, min(min_count, 500))

    buckets: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        cp_raw = row.get("counterparty_name")
        mr_raw = row.get("merchant_raw")
        desc_raw = row.get("description")
        eff_cp, unwrapped = extract_effective_counterparty(cp_raw, mr_raw, desc_raw)
        if not eff_cp:
            continue
        ccy = str(row.get("currency") or "EUR").strip().upper()
        key = (eff_cp.lower(), ccy)
        amt = Decimal(str(row["amount"]))
        bdate = _to_date(row["booked_at"])
        short_desc = re.sub(r"\s+", " ", str(desc_raw or "").strip())[:90]
        has_ev = bool(row.get("has_evidence"))

        b = buckets.get(key)
        if b is None:
            b = {
                "display_counts": {eff_cp: 1},
                "currency": ccy,
                "tx_count": 0,
                "paypal_wrapped_count": 0,
                "total_amount": Decimal("0"),
                "min_amount": amt,
                "max_amount": amt,
                "first_date": bdate,
                "last_date": bdate,
                "evidence_count": 0,
                "sample_descriptions": [],
                "raw_sample_descriptions": [],
            }
            buckets[key] = b
        else:
            b["display_counts"][eff_cp] = b["display_counts"].get(eff_cp, 0) + 1

        b["tx_count"] += 1
        if unwrapped:
            b["paypal_wrapped_count"] += 1
        b["total_amount"] += amt
        if amt < b["min_amount"]:
            b["min_amount"] = amt
        if amt > b["max_amount"]:
            b["max_amount"] = amt
        if bdate < b["first_date"]:
            b["first_date"] = bdate
        if bdate > b["last_date"]:
            b["last_date"] = bdate
        if has_ev:
            b["evidence_count"] += 1
        if short_desc and short_desc not in b["sample_descriptions"]:
            if len(b["sample_descriptions"]) < 3:
                b["sample_descriptions"].append(short_desc)
            if not unwrapped and len(b["raw_sample_descriptions"]) < 3:
                b["raw_sample_descriptions"].append(short_desc)

    out: list[dict[str, Any]] = []
    for b in buckets.values():
        if b["tx_count"] < capped_min:
            continue
        # Pick the most frequent display spelling (prefer mixed-case on tie)
        display_cp = max(
            b["display_counts"].items(),
            key=lambda kv: (kv[1], not kv[0].isupper(), len(kv[0])),
        )[0]
        min_a = b["min_amount"]
        max_a = b["max_amount"]
        tx_dir = "out" if max_a < 0 else ("in" if min_a > 0 else "mixed")
        total_amt = b["total_amount"]
        avg_amt = total_amt / Decimal(b["tx_count"])
        # For PayPal-unwrapped rows, evaluate opacity on the inner merchant itself (plus non-PayPal
        # descriptions if any) so 'Netflix.com' unwrapped from 'PayPal Europe' is NOT marked opaque,
        # while 'Amazon EU S.a.r.l.' unwrapped from PayPal STILL stays opaque!
        opaque_descs = (
            b["raw_sample_descriptions"]
            if b["paypal_wrapped_count"] > 0
            else b["sample_descriptions"]
        )
        out.append(
            {
                "counterparty": display_cp,
                "currency": b["currency"],
                "tx_count": b["tx_count"],
                "paypal_wrapped_count": b["paypal_wrapped_count"],
                "direction": tx_dir,
                "total_amount": total_amt.quantize(Decimal("0.01")),
                "avg_amount": avg_amt.quantize(Decimal("0.01")),
                "first_date": b["first_date"],
                "last_date": b["last_date"],
                "evidence_count": b["evidence_count"],
                "sample_descriptions": b["sample_descriptions"],
                "is_opaque_hint": is_opaque_merchant(display_cp, opaque_descs),
            }
        )

    out.sort(key=lambda r: (-int(r["tx_count"]), -abs(Decimal(str(r["total_amount"])))))
    return out[:capped_limit]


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
