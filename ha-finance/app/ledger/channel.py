"""Deterministic transaction channel classifier (Online / Offline POS / Direct Debit & Bank)."""

from __future__ import annotations

import re

TX_CHANNEL_LABELS: dict[str, str] = {
    "online": "Online",
    "offline": "Offline POS",
    "bank_debit": "Direct Debit / Bank",
}
VALID_TX_CHANNELS = frozenset(TX_CHANNEL_LABELS)

# Online platforms, e-commerce, subscriptions, app stores, & explicit web domains
_ONLINE_PATTERN = (
    r"(amazon|amzn|paypal|klarna|ebay|apple\.com|\bitunes\b|google\.?play|youtube|"
    r"netflix|spotify|disney\s*\+|disneyplus|eurodisneya|audible|hellofresh|takeaway|"
    r"lieferando|lieferheld|knuspr|flink|zalando|zooplus|mediamarkt|alternate|"
    r"computeruniverse|buecher\.de|docmorris|shop[\-\s]?apotheke|nespresso|tchibo|"
    r"smyths|steam|nintendo|playstation|blizzard|battle\.net|anthropic|openai|github|"
    r"hetzner|cloudflare|domainfactory|booking\.com|airbnb|expedia|lufthansa|"
    r"eurowings|\buber\b|eventim|wowtv|nabu[\s._-]+casa|headspace|runtastic|"
    r"unblockus|temu|lotto24|getyourguid|prime[\s._-]+video|spiegel|\bwhoop\b|"
    r"www\.|\.(com|de|io|net|org|eu|app|co\.uk)\b)"
)

# SEPA bills that mention a portal URL (www.*) in description but are pure bank direct debits
_PORTAL_DEBIT_PATTERN = r"(rundfunk|beitragsservice|vodafone\.de/m\s*e\s*i\s*n\s*k\s*a\s*b\s*e\s*l)"

# Card-present POS cues (Girocard, ELV, supermarkets, pharmacies, bakeries, dining, fuel, clinics)
_OFFLINE_PATTERN = (
    r"(\bgir\s+\d|//[a-zäöüß\-\s]+/de\b|\belv\d*|\bec[\-\s]?karte\b|\bfil\.\d+|"
    r"bargeld\s*auszahlung|geldautomat|barauszahlung|\batm\b|cashgroup|"
    r"\brewe\b|rewemarkt|\bedeka\b|\baldi\b|\blidl\b|\bpenny\b|netto\s+marken|"
    r"\bkaufland\b|\balnatura\b|\bvollcorner\b|basic\s+bio|denn'?s\s+bio|"
    r"\bsimmel\b|\bhit\b.*(elv|markt|vielen)|dm[\-.\s]?drogerie|drogeriemarkt|"
    r"\brossmann\b|\bbudni\b|m(ue|ü)ller[\-.\s]+(drogerie|sagt|\d)|"
    r"b(ae|ä)ckerei|konditorei|backstube|\bbackhaus?\b|metzgerei|landmetzgerei|"
    r"\bapothek\w*\b|\bstarbucks\b|\bmcdonald'?s\b|burger\s+king|\bburger\b|"
    r"le[\s._]crobag|restaurant|bistro|pizzeria|trattoria|osteria|gelateria|"
    r"eiscafe|caf[eé]|gasthaus|gasthof|brauhaus|wirtshaus|sushi|kebab|d(oe|ö)ner|"
    r"canteen|kantine|\baral\b|\bshell\b|\besso\b|total\s*energies?|jet\s+tank|"
    r"\bomv\b|\bagip\b|tankstelle|parkhaus|parkplatz|tiefgarage|\bapcoa\b|"
    r"park[\-.\s]+ride|\bparken\b|\bph[\s._]+|tierarzt|arztpraxis|zahnarzt|"
    r"\bdr\.\s*med\.|\bklinik\b|krankenhaus|\blabor\b|\bmedas\b|\boptik\b|"
    r"friseur|\bkino\b|cinema|museum|tierpark|therme|schwimmbad|sportpark|"
    r"hugendubel|schuh\.|mvg\s+handy|s[\-\s]?bahn|mvv\.|cabcharge|\btaxi\b)"
)

# Direct debits, SEPA transfers, salary, utilities, insurance, taxes, interest, bank statements
_BANK_DEBIT_PATTERN = (
    r"(lastschrift|(ue|ü)berweisung|(ue|ü)bertrag|dauerauftrag|gutschrift|"
    r"mandatsref|lohn|gehalt|salary|zinsen|kupon|dividende|entgelt|"
    r"rechnungsabschluss|monatsabrechnung|kartenabrechnung|kreditkartenabrechnung|"
    r"abschlag|beitrag|krankenversicherung|krankenkasse|stadtwerke|"
    r"stadtentw(ae|ä)sserung|versorgungs|infrastruktur|rundfunk|beitragsservice|"
    r"finanzamt|familienkasse|bundesagentur|kindergeld|schulgeld|mietkonto|"
    r"miete\b|spende|plan\s+international|energie\s+gmbh|vhs\s+)"
)

_CARD_FALLBACK_PATTERN = r"(visa\s+debit(?:kartenumsatz)?|kartenzahlung|ec\-?umsatz)"

_ONLINE_RE = re.compile(_ONLINE_PATTERN, re.IGNORECASE)
_PORTAL_DEBIT_RE = re.compile(_PORTAL_DEBIT_PATTERN, re.IGNORECASE)
_OFFLINE_RE = re.compile(_OFFLINE_PATTERN, re.IGNORECASE)
_BANK_DEBIT_RE = re.compile(_BANK_DEBIT_PATTERN, re.IGNORECASE)
_CARD_FALLBACK_RE = re.compile(_CARD_FALLBACK_PATTERN, re.IGNORECASE)


def _pg_escape(pattern: str) -> str:
    # PostgreSQL POSIX regex uses \y for word boundary (\b is backspace 0x08 in PG!)
    return pattern.replace(r"\b", r"\y").replace("'", "''")


# Canonical SQL CASE expression (expects table aliases `t` = transactions, `a` = accounts).
# Contains zero literal `%` characters so it is safe inside psycopg3 parameterized queries.
TX_CHANNEL_SQL = f"""
CASE
    WHEN a.account_type = 'brokerage'
      OR EXISTS (
          SELECT 1 FROM finance.transaction_allocations al
          WHERE al.transaction_id = t.id
            AND al.flow_type IN (
                'transfer_internal', 'transfer_own_untracked', 'investment_flow', 'fee_tax'
            )
      )
      OR COALESCE(t.counterparty_name, '') || ' '
         || COALESCE(t.description, '') ~* '{_pg_escape(_PORTAL_DEBIT_PATTERN)}'
    THEN 'bank_debit'
    WHEN a.provider = 'paypal'
      OR COALESCE(t.counterparty_name, '') || ' '
         || COALESCE(t.merchant_raw, '') || ' '
         || COALESCE(t.description, '') ~* '{_pg_escape(_ONLINE_PATTERN)}'
    THEN 'online'
    WHEN COALESCE(t.counterparty_name, '') || ' '
         || COALESCE(t.merchant_raw, '') || ' '
         || COALESCE(t.description, '') ~* '{_pg_escape(_OFFLINE_PATTERN)}'
    THEN 'offline'
    WHEN EXISTS (SELECT 1 FROM finance.evidence_links el WHERE el.transaction_id = t.id)
    THEN 'online'
    WHEN a.account_type = 'credit_card'
      OR COALESCE(t.description, '') ~* '{_pg_escape(_CARD_FALLBACK_PATTERN)}'
    THEN 'offline'
    WHEN COALESCE(t.counterparty_name, '') || ' '
         || COALESCE(t.description, '') ~* '{_pg_escape(_BANK_DEBIT_PATTERN)}'
      OR (t.counterparty_iban IS NOT NULL AND a.account_type = 'checking')
    THEN 'bank_debit'
    ELSE 'bank_debit'
END
""".strip()  # noqa: S608 - constant module regex literals only


def classify_tx_channel(
    *,
    counterparty_name: str | None = None,
    merchant_raw: str | None = None,
    description: str | None = None,
    account_type: str = "checking",
    account_provider: str = "",
    counterparty_iban: str | None = None,
    flow_types: set[str] | None = None,
    has_evidence: bool = False,
) -> str:
    """Classify a transaction into 'online', 'offline', or 'bank_debit' (mirrors TX_CHANNEL_SQL)."""
    flows = flow_types or set()
    cp = counterparty_name or ""
    mraw = merchant_raw or ""
    desc = description or ""
    if (
        account_type == "brokerage"
        or bool(
            flows & {"transfer_internal", "transfer_own_untracked", "investment_flow", "fee_tax"}
        )
        or bool(_PORTAL_DEBIT_RE.search(f"{cp} {desc}"))
    ):
        return "bank_debit"

    combined = f"{cp} {mraw} {desc}"

    if account_provider == "paypal" or _ONLINE_RE.search(combined):
        return "online"
    if _OFFLINE_RE.search(combined):
        return "offline"
    if has_evidence:
        return "online"
    if account_type == "credit_card" or _CARD_FALLBACK_RE.search(desc):
        return "offline"
    if _BANK_DEBIT_RE.search(f"{cp} {desc}") or (
        bool(counterparty_iban) and account_type == "checking"
    ):
        return "bank_debit"
    return "bank_debit"
