"""Deterministic static classification pipeline: transfers, PayPal pass-throughs, FX wires & rules.

All matching is pure, deterministic, dry-runnable, and commits through the standard audited
classification batch path so every static run supports one-click rollback.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from decimal import Decimal
from typing import Any
from uuid import UUID, uuid4

from app.domain.models import (
    AllocationInput,
    ClassifyItemInput,
    FlowType,
    StaticStage,
)
from app.ledger.discovery import extract_effective_counterparty, is_opaque_merchant

FxLookup = Callable[[str, date], tuple[Decimal, date]]

_AMAZON_ORDER_ID_RE = re.compile(r"\b(?:(?:\d{3}|D\d{2})-\d{7}-\d{7})\b", re.IGNORECASE)
_AMAZON_TX_RE = re.compile(r"(?:\bamazon\b|\bamzn\b)", re.IGNORECASE)
_AMAZON_SHIP_SUBJ_RE = re.compile(
    r"(?:Versendet|Shipped|Dispatched|Zugestellt|Delivered|In\s+Zustellung|Amazon\s+Order\s+CSV):\s*"
    r"(?:\d+\s*)?[„\"“](.+?)[“\"”](.*)$",
    re.IGNORECASE,
)
_AMAZON_ORDER_SUBJ_RE = re.compile(
    r"(?:Bestellt|Ordered|Amazon\s+Order\s+CSV):\s*(?:\d+\s*)?[„\"“](.+?)[“\"”](.*)$",
    re.IGNORECASE,
)
_AMAZON_MULTI_ITEM_RE = re.compile(
    r"(?:und\s+\d+\s+(?:mehr|weitere[rn]?)\s+Artikel|and\s+\d+\s+more\s+item)",
    re.IGNORECASE,
)
_AMAZON_DIGITAL_SUBJ_RE = re.compile(
    r"(?:prime\s+video|amazon\s+prime|kindle|audible|amazon\s+music)",
    re.IGNORECASE,
)
_AMAZON_ITEM_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "subscriptions_digital",
        re.compile(
            r"(?:prime\s+video|amazon\s+prime|kindle|audible|amazon\s+music|mitgliedschaft)",
            re.IGNORECASE,
        ),
    ),
    (
        "groceries_household",
        re.compile(
            r"(?:espresso|kaffee|coffee|\btee\b|bio\s+gute\s+nacht|babynahrung|"
            r"feuchtnahrung|trockenfutter|katzenfutter|hundefutter|h(?:ae|ä)hnchenfilet|"
            r"regeneriersalz|hygienemittel|waschmittel|sp(?:ue|ü)lmaschinen|reiniger|"
            r"toilettenpapier|\b\d+\s+rollen\b|k(?:ue|ü)chenrolle|m(?:ue|ü)llbeutel|"
            r"bodenwischer|kehrt(?:ue|ü)cher|trockenkehrt(?:ue|ü)cher|rohrfrei|abfluss|"
            r"aufbewahrungsbox|gl(?:ue|ü)hbirne|batterien|windeln|feuchtt(?:ue|ü)cher|"
            r"wasserfilter|kaffeefilter|streusel)",
            re.IGNORECASE,
        ),
    ),
    (
        "health_medical",
        re.compile(
            r"(?:apotheke|vitamin|magnesium|omega[\-\s]?3|pflaster|verband|desinfektion|"
            r"fieberthermometer|blutdruck|nasenspray|hustensaft|medizin|sonnencreme|"
            r"gesichtscreme|feuchtigkeitspflege|zahnb(?:ue|ü)rste|zahnpasta|"
            r"nahrungserg(?:ae|ä)nzung)",
            re.IGNORECASE,
        ),
    ),
    (
        "shopping",
        re.compile(
            r"(?:usb[\-\s]?c|\busb\b|ladeger(?:ae|ä)t|netzteil|\bkabel\b|\badapter\b|"
            r"\bhdmi\b|\bssd\b|kopfh(?:oe|ö)rer|tastatur|mikrofon|\blego\b|playmobil|"
            r"ravensburger|brettspiel|\bgames\b|spielzeug|live\s+pets|sporttasche|"
            r"powergeschirr|hundegeschirr|hundeleine|rucksack|koffer|\bschuhe\b|"
            r"\bjacke\b|\bhose\b|t[\-\s]?shirt|h(?:oe|ö)rspiel|taschenbuch|hardcover|"
            r"gebundene\s+ausgabe|\bbuch\b|stifte|l(?:oe|ö)schbaren|puzzle|\blogic\b)",
            re.IGNORECASE,
        ),
    ),
]
_PKV_REIMBURSEMENT_RE = re.compile(
    r"(?:leistun\s*gsabrechnung|kv[\-\s]?teilerstattung|"
    r"erstattung\s+der\s+eingereichten\s+belege|krankenversicherung|"
    r"krankenkasse|beihilfe|privatkranken)",
    re.IGNORECASE,
)
_PKV_EXCLUDE_OUTFLOW_RE = re.compile(
    r"(?:bargeld|geldautomat|barauszahlung|\batm\b|\bamazon\b|\bamzn\b|"
    r"^paypal\b|uebertrag|übertrag|umbuchung)",
    re.IGNORECASE,
)
_BANK_REVERSAL_RE = re.compile(
    r"(?:\bstorno\b|r(?:ue|ü)ckbuchung|r(?:ue|ü)cklastschrift|r(?:ue|ü)ckgabegrund|"
    r"\breversal\b|\bchargeback\b)",
    re.IGNORECASE,
)
_REFUND_CUE_RE = re.compile(
    r"(?:erstattung|r(?:ue|ü)ckerstattung|r(?:ue|ü)ckzahlung|retoure|gutschrift|\bstorno\b|"
    r"\brefund\b|doppelt\s+bezahlt|abbuchung\s+vom\s+pay\s?pal)",
    re.IGNORECASE,
)
_SEPA_BOILERPLATE_STRIP_RE = re.compile(
    r"(?:End-to-End-Ref\.?:.*$|Mandatsref\.?:.*$|Gl(?:ä|ae)ubiger-ID:.*$|\bPP\.\d{4}\.PP\b)",
    re.IGNORECASE,
)
_INVOICE_REF_RE = re.compile(
    r"\b(?=[A-Z0-9\-/]*[A-Z])(?=[A-Z0-9\-/]*\d)[A-Z0-9][A-Z0-9\-/]{5,24}\b",
    re.IGNORECASE,
)
_REFUND_GENERIC_TOKENS = frozenset(
    {
        "paypal",
        "europe",
        "sarl",
        "gmbh",
        "limited",
        "payments",
        "payment",
        "amazon",
        "amzn",
        "mktp",
        "apple",
        "klarna",
        "deutschland",
        "germany",
        "online",
        "service",
        "services",
        "group",
        "holding",
        "store",
        "shop",
        "market",
        "markt",
        "banking",
        "bank",
        "visa",
        "karte",
        "konto",
        "giro",
        "debitkartenumsatz",
        "lastschrift",
        "einkauf",
        "verlag",
        "media",
        "handel",
        "technik",
        "system",
        "partner",
        "center",
        "berlin",
        "muenchen",
        "munchen",
        "hamburg",
        "frankfurt",
        "london",
        "ireland",
        "luxembourg",
        "nicht",
        "angegeben",
    }
)

_TRANSFER_CUE_RE = re.compile(
    r"(?:uebertrag|übertrag|umbuchung|eigenuebertrag|eigenübertrag|"
    r"kreditkartenabrechnung|visa[\-\s]?abrechnung|abrechnung\s+visa|visa[\-\s]?karte|"
    r"verrechnungskonto|tagesgeld|einzahlung|auszahlung|einlage|clearing|"
    r"trade\s*republic|comdirect|dkb\b|deutsche\s+kreditbank|"
    r"girokonto|kontoausgleich|ausgleich\s+visa|abbuchung\s+vom\s+girokonto)",
    re.IGNORECASE,
)

_CARD_SETTLEMENT_CUE_RE = re.compile(
    r"(?:kreditkartenabrechnung|monatsabrechnung|visa[\-\s]?abr\.?|"
    r"visa[\-\s]?abrechnung|abrechnung\s+visa|abbuchung\s+vom\s+girokonto|"
    r"einzug\s+vom\s+girokonto|ausgleich\s+(?:visa|kreditkarte|konto)|"
    r"(?:uebertrag|übertrag|ueberweisung|überweisung)\s+(?:von\s+girokonto\s+)?auf\s+"
    r"(?:visa|kreditkarte|mastercard)|"
    r"lastschr(?:ift|\.)?\s*kreditkarte|credit\s+card\s+(?:payment|settlement|bill))",
    re.IGNORECASE,
)
_CARD_STANDALONE_CREDIT_RE = re.compile(
    r"^\s*(?:lastschrift|abbuchung\s+vom\s+girokonto|summe\s+monatsabrechnung\s+visa|"
    r"einzug\s+vom\s+girokonto|ausgleich\s+(?:visa|kreditkarte))\s*$",
    re.IGNORECASE,
)
_CARD_SURPLUS_PAYOUT_RE = re.compile(
    r"(?:guthabenauszahlung|kreditkartenabrechnung|monatsabrechnung|"
    r"umbuchung|überweisung\s+vom\s+kreditkartenkonto|ueberweisung\s+vom\s+kreditkartenkonto)",
    re.IGNORECASE,
)
_PAYPAL_WALLET_TRANSFER_RE = re.compile(
    r"(?:transfer\s+(?:to|from)\s+bank|abbuchung\s+auf\s+bankkonto|"
    r"guthaben\s*(?:auflad|abbuch|auszahl)|bank\s+account\s+(?:transfer|withdrawal|top[\-\s]?up))",
    re.IGNORECASE,
)
_PAYPAL_MERCHANT_BANK_RE = re.compile(
    r"(?:ihr\s+einkauf\s+bei|pp\.\d{4}\.pp|paypal\.\.)",
    re.IGNORECASE,
)

_PAYPAL_RE = re.compile(r"paypal", re.IGNORECASE)
_WIRE_OUT_RE = re.compile(r"(?:wire\s+transfer|auslandsueberweisung|auslandsüberweisung)", re.I)
_WIRE_IN_CUE_RE = re.compile(
    r"(?:schwab|citibank|jpmorgan|wire|ausland|swift|foreign|usd|depot)", re.IGNORECASE
)


# Clean, generic German/EU starter taxonomy (zero PII — works from scratch on any HA instance)
STARTER_CATEGORIES: list[tuple[str, str, str | None, str]] = [
    # (slug, name, parent_slug, default_flow_type)
    ("income", "Income", None, "income"),
    ("income_salary", "Salary & Payroll", "income", "income"),
    ("income_family_benefits", "Family Benefits (Kindergeld / Elterngeld)", "income", "income"),
    ("income_tax_refund", "Tax Refunds", "income", "income"),
    ("income_interest_dividends", "Interest & Dividends", "income", "income"),
    ("income_other", "Other Income", "income", "income"),
    ("investments", "Investments & Taxes", None, "investment_flow"),
    ("investments_trades", "Securities Buy & Sell", "investments", "investment_flow"),
    ("investments_taxes", "Investment & Capital Gains Taxes", "investments", "fee_tax"),
    ("govt_taxes", "Income & Municipal Taxes", "investments", "fee_tax"),
    ("bank_fees", "Bank & Card Fees", "investments", "fee_tax"),
    ("vacation", "Vacation & Travel", None, "expense"),
    ("vacation_flights_rail", "Flights & Rail", "vacation", "expense"),
    ("vacation_lodging", "Lodging & Rentals", "vacation", "expense"),
    ("vacation_food_dining", "Food & Dining", "vacation", "expense"),
    ("vacation_activities", "Activities & Day Trips", "vacation", "expense"),
    ("vacation_local_transport", "Local Transport & Car", "vacation", "expense"),
    ("vacation_souvenirs_shopping", "Souvenirs & Shopping", "vacation", "expense"),
    ("vacation_insurance_fees", "Insurance, Visa & Fees", "vacation", "expense"),
    ("housing_utilities", "Housing & Utilities", None, "expense"),
    ("groceries_household", "Groceries & Household", None, "expense"),
    ("dining_delivery", "Dining & Delivery", None, "expense"),
    ("subscriptions_digital", "Subscriptions & Digital", None, "expense"),
    ("mobility_transport", "Mobility & Transport", None, "expense"),
    ("health_insurance", "Health & Insurance", None, "expense"),
    ("health_medical", "Doctors, Pharmacy & Medical", "health_insurance", "expense"),
    ("pets", "Pets & Vet", None, "expense"),
    ("entertainment_culture", "Culture, Cinema & Leisure", None, "expense"),
    ("shopping", "Shopping", None, "expense"),
    ("cash_atm", "Cash & ATM", None, "expense"),
]


# High-precision built-in accounting rules (zero PII, safe for any German/EU + Schwab user)
STARTER_RULES: list[dict[str, Any]] = [
    {
        "slug": "builtin_schwab_share_sale",
        "name": "Schwab Share Sale / Option Exercise",
        "priority": 10,
        "provider": "schwab",
        "direction": "in",
        "description_regex": r"(?:share\s+sale|exercise\s+and\s+sell|option\s+exercise)",
        "flow_type": "investment_flow",
        "category_slug": "investments_trades",
        "tags": ["static_rule", "brokerage"],
        "note": "Brokerage equity sale proceeds",
    },
    {
        "slug": "builtin_schwab_dividend",
        "name": "Schwab Dividend Credit",
        "priority": 12,
        "provider": "schwab",
        "direction": "in",
        "description_regex": r"dividend",
        "flow_type": "income",
        "category_slug": "income_interest_dividends",
        "tags": ["static_rule", "dividend"],
        "note": "Brokerage dividend payout",
    },
    {
        "slug": "builtin_schwab_tax_withholding",
        "name": "Schwab Tax Withholding",
        "priority": 14,
        "provider": "schwab",
        "direction": "out",
        "description_regex": r"tax\s+withholding",
        "flow_type": "fee_tax",
        "category_slug": "investments_taxes",
        "tags": ["static_rule", "withholding_tax"],
        "note": "US withholding tax debit",
    },
    {
        "slug": "builtin_schwab_journal",
        "name": "Schwab Internal Journal",
        "priority": 16,
        "provider": "schwab",
        "direction": "any",
        "description_regex": r"journal\s+(?:to|from)\s+account",
        "flow_type": "transfer_own_untracked",
        "category_slug": None,
        "tags": ["static_rule", "brokerage_journal"],
        "note": "Internal Schwab sub-account journal",
    },
    {
        "slug": "builtin_de_securities_trades",
        "name": "German Brokerage Buy / Sell / Sparplan",
        "priority": 20,
        "direction": "any",
        "full_text_regex": (
            r"(?:wertpapierkauf|wertpapierverkauf|wertpapierabrechnung|"
            r"wertpapiersparplan|wp[\-\s]?abrechnung|ausf(?:ue|ü)hrung\s+sparplan|"
            r"\bkauforder\b|\bverkaufsorder\b|limit[\-\s]?(?:buy|sell)[\-\s]?order|"
            r"stop[\-\s]?(?:buy|sell)[\-\s]?order|\bipo\s+zuteilung\b|"
            r"endg(?:ue|ü)ltige\s+f(?:ae|ä)lligkeit|\btilgung\b|\bwertpapiere\b)"
        ),
        "flow_type": "investment_flow",
        "category_slug": "investments_trades",
        "tags": ["static_rule", "brokerage"],
        "note": "Securities trade / savings plan cashflow",
    },
    {
        "slug": "builtin_de_dividends_interest",
        "name": "Dividends, Distributions & Interest Inflows",
        "priority": 22,
        "direction": "in",
        "full_text_regex": (
            r"(?:dividendengutschrift|ertragsgutschrift|aussch(?:ue|ü)ttung|"
            r"zinsgutschrift|habenzinsen|zinsabschluss|kupon(?:gutschrift)?|"
            r"\binterest\s+payment\b|\bzinsen\b|\bdividende\b)"
        ),
        "flow_type": "income",
        "category_slug": "income_interest_dividends",
        "tags": ["static_rule", "investment_income"],
        "note": "Interest or dividend inflow",
    },
    {
        "slug": "builtin_de_capital_gains_tax",
        "name": "Capital Gains Tax / Vorabpauschale",
        "priority": 24,
        "direction": "out",
        "full_text_regex": (
            r"(?:kapitalertragsteuer|vorabpauschale|steuerausgleich|abgeltungsteuer)"
        ),
        "flow_type": "fee_tax",
        "category_slug": "investments_taxes",
        "tags": ["static_rule", "tax"],
        "note": "German investment tax settlement",
    },
    {
        "slug": "builtin_de_salary",
        "name": "Salary & Payroll Inflows",
        "priority": 30,
        "account_type": "checking",
        "direction": "in",
        "full_text_regex": (
            r"(?:\blohn\s*/\s*gehalt\b|\bgehalt\b|\bentgeltabrechnung\b|"
            r"\bpayroll\b|\bsalary\b|\bgehaltsabrechnung\b|\bmonatsgehalt\b)"
        ),
        "flow_type": "income",
        "category_slug": "income_salary",
        "tags": ["static_rule", "salary"],
        "note": "Salary / payroll inflow",
    },
    {
        "slug": "builtin_de_family_benefits",
        "name": "Kindergeld / Elterngeld / Familienkasse",
        "priority": 32,
        "account_type": "checking",
        "direction": "in",
        "full_text_regex": (
            r"(?:kindergeld|familien\s*kasse|elterngeld|bundesagentur\s+f(?:ue|ü)r\s+arbeit)"
        ),
        "flow_type": "income",
        "category_slug": "income_family_benefits",
        "tags": ["static_rule", "family_benefits"],
        "note": "Statutory family benefit inflow",
    },
    {
        "slug": "builtin_de_tax_refund",
        "name": "Finanzamt Tax Refunds",
        "priority": 34,
        "account_type": "checking",
        "direction": "in",
        "full_text_regex": (
            r"(?:finanzamt|finanzkasse|steuererstattung|einkommensteuer.*erstattung)"
        ),
        "flow_type": "income",
        "category_slug": "income_tax_refund",
        "tags": ["static_rule", "tax_refund"],
        "note": "Tax authority refund",
    },
    {
        "slug": "builtin_de_bank_fees",
        "name": "Bank Account & Card Fees",
        "priority": 36,
        "direction": "out",
        "full_text_regex": (
            r"(?:entgelt\s*abschluss|kontof(?:ue|ü)hrungs\s*e\s*ntgelt|karten\s*entgelt|"
            r"jahrespreis\s+(?:visa|girocard|kreditkarte)|fremdw(?:ae|ä)hrungsentgelt|"
            r"^\s*entgelte\b)"
        ),
        "flow_type": "fee_tax",
        "category_slug": "bank_fees",
        "tags": ["static_rule", "bank_fee"],
        "note": "Bank or card fee",
    },
    {
        "slug": "builtin_schwab_wire_untracked",
        "name": "Schwab Historical Wire (Unpaired Destination)",
        "priority": 38,
        "provider": "schwab",
        "direction": "out",
        "description_regex": r"wire\s+transfer",
        "flow_type": "transfer_own_untracked",
        "category_slug": None,
        "tags": ["static_rule", "fx_wire_untracked"],
        "note": "Historical Schwab wire outside tracked checking history",
    },
    {
        "slug": "builtin_de_cash_atm",
        "name": "Cash & ATM Withdrawals",
        "priority": 40,
        "direction": "out",
        "full_text_regex": r"(?:bargeld\s*auszahlung|geldautomat|barauszahlung|\batm\b|cashgroup)",
        "flow_type": "expense",
        "category_slug": "cash_atm",
        "tags": ["static_rule", "cash"],
        "note": "ATM / cash withdrawal",
    },
    {
        "slug": "builtin_de_govt_taxes",
        "name": "Finanzamt & Municipal Tax Payments",
        "priority": 42,
        "account_type": "checking",
        "direction": "out",
        "full_text_regex": (
            r"(?:finanzamt|finanzkasse|steuerkasse|grundsteuer|kfz[\-\s]?steuer|zollamt)"
        ),
        "flow_type": "fee_tax",
        "category_slug": "govt_taxes",
        "tags": ["static_rule", "govt_tax"],
        "note": "Tax authority payment",
    },
    # --- Generic German/EU Everyday Merchant Starter Rules (Zero PII) ---
    {
        "slug": "builtin_de_supermarkets",
        "name": "Supermarkets & Drugstores (DE/EU)",
        "priority": 50,
        "direction": "out",
        "full_text_regex": (
            r"(?:\brewe\b|rewemarkt\w*|\bedeka\b|\baldi\b|\blidl\b|\bpenny\b|"
            r"netto\s+marken|\bkaufland\b|\balnatura\b|\bvollcorner\b|basic\s+bio|"
            r"denn'?s\s+bio|knuspr(?:\.de)?|\bflink\b|\btegut\b|\bglobus\b|"
            r"v[\-\s]?markt|\bfeneberg\b|\bsimmel\b|dm[\-\s]?drogerie|\brossmann\b|"
            r"\bbudni\b|m(?:ue|ü)ller\s+drogerie)"
        ),
        "flow_type": "expense",
        "category_slug": "groceries_household",
        "tags": ["static_rule", "groceries"],
        "note": "Supermarket / drugstore purchase",
    },
    {
        "slug": "builtin_de_delivery_chains",
        "name": "Food Delivery & Quick-Service Chains",
        "priority": 52,
        "direction": "out",
        "full_text_regex": (
            r"(?:lieferando|takeaway(?:\.com|com)?|uber\s*eats|\bwolt\b|deliveroo|"
            r"hellofresh|marley\s+spoon|starbucks|mcdonald'?s|burger\s+king|"
            r"\bnordsee\b|vapiano|domino'?s)"
        ),
        "flow_type": "expense",
        "category_slug": "dining_delivery",
        "tags": ["static_rule", "dining"],
        "note": "Food delivery or dining chain",
    },
    {
        "slug": "builtin_de_fuel_transit",
        "name": "Fuel, Rail, Urban Transit & Parking",
        "priority": 54,
        "direction": "out",
        "full_text_regex": (
            r"(?:\baral\b|\bshell\b|\besso\b|total\s*energies?|jet\s+tank|\bomv\b|"
            r"\bagip\b|eni\s+tank|hem\s+tank|tankstelle|db\s+vertrieb|deutsche\s+bahn|"
            r"\bmvg\b|\bmvv\b|\bbvg\b|\bhvv\b|\bvgn\b|\bvvs\b|"
            r"\buber(?:\s+payments|\s+technologies|\s+trip|\s+bv)?\b|"
            r"freenow|free\s+now|\bbolt\b|share\s*now|miles\s+mobility|"
            r"parkhaus|parkplatz|tiefgarage|\bapcoa\b|easypark|parkster|"
            r"\bph\s+(?:[a-zäöü]{3,}\s+)?(?:zentrum|mitte|nord|sued|ost|west|"
            r"bahnhof|flughafen|arcaden|galerie|hof)\b)"
        ),
        "flow_type": "expense",
        "category_slug": "mobility_transport",
        "tags": ["static_rule", "mobility"],
        "note": "Fuel, rail, transit, or parking",
    },
    {
        "slug": "builtin_de_streaming_digital",
        "name": "Streaming, News & Digital Subscriptions",
        "priority": 56,
        "direction": "out",
        "full_text_regex": (
            r"(?:netflix(?:\.com)?|spotify|disney\s*\+|disneyplus|sky\s+deutschland|"
            r"\bdazn\b|\baudible\b|kindle\s+svcs|pri\s*me\s*video|amazon\s+prime|amznprime|"
            r"headspace|nytimes|new\s+york\s+times|spiegel(?:\s+verlag)?|"
            r"s(?:ue|ü)ddeutsche|zeit\s+online|dpv\s*deutsche|rtl\s*interact|"
            r"\bwaipu\b|\bjoyn\b|crunchyroll|\bgithub\b|cloudflare|\bopenai\b|"
            r"\banthropic\b|1password|\bproton\b|\bdropbox\b|\badobe\b|"
            r"playstation|nintendo|\bsteam\b|blizzard|patreon|substack|nabu\s+casa)"
        ),
        "flow_type": "expense",
        "category_slug": "subscriptions_digital",
        "tags": ["static_rule", "subscription"],
        "note": "Streaming or digital subscription",
    },
    {
        "slug": "builtin_de_telecom_utilities",
        "name": "Telecom, Utilities, Energy & Waste",
        "priority": 58,
        "direction": "out",
        "full_text_regex": (
            r"(?:\btelekom\b|vodafone|telefonica|\bo2\b|1&1|congstar|\bfraenk\b|"
            r"m[\-\s]?net|\bpyur\b|stadtwerke|\bswm\b|vattenfall|\be\.?on\b|"
            r"lichtblick|\benvia\b|octopus\s+energy|\benergie\s+gmbh\b|"
            r"abfallwirtschaft|entsorgungsbetrieb|stadtreinigung|"
            r"stadtentw(?:ae|ä)sserung|wasserversorgung|"
            r"fernw(?:ae|ä)rme|rundfunk|ard\s+zdf|beitragsservice)"
        ),
        "flow_type": "expense",
        "category_slug": "housing_utilities",
        "tags": ["static_rule", "utilities"],
        "note": "Telecom, utility, energy, waste, or broadcast fee",
    },
    {
        "slug": "builtin_de_health_medical",
        "name": "Pharmacies, Doctors & Medical Billing",
        "priority": 60,
        "direction": "out",
        "full_text_regex": (
            r"(?:apotheke|onlineapo|shop[\-\s]?apotheke|docmorris|"
            r"\bmedas\b|\bmediserv\b|\bpvs\b|abz[\-\s]?zr|\bunimed\b|bfs\s+health|"
            r"\bdr\.?\s*med\.?|zahnarzt|kinder(?:ae|ä)rzt\w*|klinikum?|krankenhaus|"
            r"radiolog\w*|orthop(?:ae|ä)d\w*|physiotherap\w*|heilprakt\w*|"
            r"sanit(?:ae|ä)tshaus)"
        ),
        "flow_type": "expense",
        "category_slug": "health_medical",
        "tags": ["static_rule", "medical"],
        "note": "Pharmacy, doctor, or medical bill",
    },
    {
        "slug": "builtin_de_pkv_reimbursement_in",
        "name": "Health Insurance (PKV) Reimbursements",
        "priority": 61,
        "direction": "in",
        "full_text_regex": (
            r"(?:leistun\s*gsabrechnung|kv[\-\s]?teilerstattung|"
            r"erstattung\s+der\s+eingereichten\s+belege|beihilfe\s+festsetzung|"
            r"krankenversicherung)"
        ),
        "flow_type": "refund_offset",
        "category_slug": "health_medical",
        "tags": ["static_rule", "pkv_reimbursement"],
        "note": "Private health insurance / Beihilfe reimbursement",
    },
    {
        "slug": "builtin_de_insurance",
        "name": "Health & Personal Insurance Premiums",
        "priority": 62,
        "direction": "out",
        "full_text_regex": (
            r"(?:krankenversicherung|krankenkasse|haftpflicht|hausratversicherung|"
            r"rechtsschutz|kfz[\-\s]?versicherung|berufsunf(?:ae|ä)higkeit|"
            r"unfallversicherung|lebensversicherung|huk[\-\s]?coburg|"
            r"allianz\s+(?:vers|privat|lebens)|\bdebeka\b|\bdkv\b|barmenia|"
            r"signal\s+iduna|ergo\s+vers|axa\s+vers|generali|\bdevk\b|"
            r"techniker\s+kranken|\bbarmer\b|\baok\b)"
        ),
        "flow_type": "expense",
        "category_slug": "health_insurance",
        "tags": ["static_rule", "insurance"],
        "note": "Insurance premium",
    },
    {
        "slug": "builtin_de_retail_chains",
        "name": "Major Retail, Home, Books & Electronics Chains",
        "priority": 64,
        "direction": "out",
        "full_text_regex": (
            r"(?:\bikea\b|\bobi\b|hornbach|bauhaus|\btoom\b|hagebau|"
            r"mediamarkt|\bsaturn\b|cyberport|zalando|\bh&m\b|\bzara\b|uniqlo|"
            r"decathlon|sportscheck|globetrotter|\btchibo\b|\bthalia\b|hugendubel|"
            r"galeria|\bdouglas\b|sephora|about\s+you|breuninger|otto\s+gmbh)"
        ),
        "flow_type": "expense",
        "category_slug": "shopping",
        "tags": ["static_rule", "retail"],
        "note": "Retail / home / electronics chain",
    },
    {
        "slug": "builtin_de_pets",
        "name": "Pets, Pet Supplies & Veterinarians",
        "priority": 65,
        "direction": "out",
        "full_text_regex": (
            r"(?:zooplus(?:\.[a-z]{2})?|fressnapf|futterhaus|tierarzt\w*|tierklinik\w*|"
            r"hundeschule|hundesalon)"
        ),
        "flow_type": "expense",
        "category_slug": "pets",
        "tags": ["static_rule", "pets"],
        "note": "Pet supplies or veterinarian",
    },
    {
        "slug": "builtin_de_culture_leisure",
        "name": "Books, Cinema, Tickets & Leisure",
        "priority": 66,
        "direction": "out",
        "full_text_regex": (
            r"(?:buchhandlung|\bb(?:ue|ü)cher\b|\bkino\b|cinemaxx|cineplex|"
            r"eventim|ticketmaster|\bmuseum\b|tierpark|\bzoo\b|schwimm(?:bad|halle)|"
            r"\btherme\b|lotto24|westlotto|tipp24)"
        ),
        "flow_type": "expense",
        "category_slug": "entertainment_culture",
        "tags": ["static_rule", "leisure"],
        "note": "Books, cinema, tickets, or leisure",
    },
    {
        "slug": "builtin_de_dining_keywords",
        "name": "Bakeries, Cafes & Restaurants",
        "priority": 68,
        "direction": "out",
        "full_text_regex": (
            r"(?:b(?:ae|ä)ckerei|konditorei|\bcaf(?:e|é)\b|coffee\s+shop|"
            r"espresso\s+bar|restaurant|trattoria|pizzeria|osteria|wirtshaus|"
            r"biergarten|brauhaus|gasthof|\bsushi\b|\bramen\b|\bimbiss\b|"
            r"eisdiele|gelateria|\bbistro\b)"
        ),
        "flow_type": "expense",
        "category_slug": "dining_delivery",
        "tags": ["static_rule", "dining"],
        "note": "Bakery, cafe, or restaurant",
    },
]


@dataclass
class StaticMatchPlan:
    items: list[ClassifyItemInput] = field(default_factory=list)
    stage_counts: dict[str, int] = field(default_factory=dict)
    rule_hit_counts: dict[str, int] = field(default_factory=dict)
    samples_by_stage: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    total_unclassified_scanned: int = 0
    overwritten_agent_count: int = 0

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "total_unclassified_scanned": self.total_unclassified_scanned,
            "matched_transactions": len(self.items),
            "overwritten_agent_count": self.overwritten_agent_count,
            "stage_counts": dict(self.stage_counts),
            "rule_hit_counts": dict(self.rule_hit_counts),
            "samples_by_stage": dict(self.samples_by_stage),
        }


def _norm_iban(val: str | None) -> str:
    if not val:
        return ""
    return re.sub(r"\s+", "", val).upper()


_CARD_DATE_VOM_RE = re.compile(r"\bvom\s+(\d{2})\.(\d{2})\.(\d{4})\b", re.IGNORECASE)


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
    return _to_dt(tx["booked_at"]).date()


def _to_dt(val: Any) -> datetime:
    if isinstance(val, datetime):
        return val
    return datetime.fromisoformat(str(val))


def _full_text(tx: dict[str, Any]) -> str:
    return " ".join(
        str(x)
        for x in (
            tx.get("counterparty_name") or "",
            tx.get("merchant_raw") or "",
            tx.get("description") or "",
        )
        if x
    )


def _sample_entry(tx: dict[str, Any], *, reason: str, flow_type: str) -> dict[str, Any]:
    return {
        "tx_id": str(tx["id"]),
        "booked_at": _to_dt(tx["booked_at"]).date().isoformat(),
        "account_alias": str(tx.get("account_alias") or ""),
        "counterparty": str(tx.get("counterparty_name") or tx.get("merchant_raw") or "—")[:60],
        "description": str(tx.get("description") or "")[:90],
        "amount": str(Decimal(str(tx["amount"])).quantize(Decimal("0.01"))),
        "currency": str(tx.get("currency") or "EUR").strip(),
        "flow_type": flow_type,
        "reason": reason,
    }


def _is_paypal_account(acct: dict[str, Any]) -> bool:
    hay = " ".join(
        str(acct.get(k) or "") for k in ("provider", "institution_name", "alias")
    ).lower()
    return "paypal" in hay


def _account_known_ibans(acct: dict[str, Any]) -> set[str]:
    ibans: set[str] = set()
    ext = _norm_iban(acct.get("external_id"))
    if len(ext) >= 15 and re.match(r"^[A-Z]{2}\d{2}", ext):
        ibans.add(ext)
    for raw in acct.get("known_ibans") or ():
        norm = _norm_iban(str(raw))
        if len(norm) >= 15:
            ibans.add(norm)
    return ibans


def _same_holder_name_signal(out_tx: dict[str, Any], in_tx: dict[str, Any]) -> bool:
    cp_out = re.sub(r"[^a-z0-9]+", " ", str(out_tx.get("counterparty_name") or "").lower()).strip()
    cp_in = re.sub(r"[^a-z0-9]+", " ", str(in_tx.get("counterparty_name") or "").lower()).strip()
    if len(cp_out) < 5 or len(cp_in) < 5:
        return False
    if cp_out == cp_in or cp_out in cp_in or cp_in in cp_out:
        return True
    toks_out = {w for w in cp_out.split() if len(w) >= 3}
    toks_in = {w for w in cp_in.split() if len(w) >= 3}
    return len(toks_out & toks_in) >= 2


def _has_strong_self_transfer_signal(
    out_tx: dict[str, Any],
    in_tx: dict[str, Any],
    out_acct: dict[str, Any],
    in_acct: dict[str, Any],
) -> bool:
    """True when legs match via tracked IBAN or shared account-holder name."""
    out_iban = _norm_iban(out_tx.get("counterparty_iban"))
    in_iban = _norm_iban(in_tx.get("counterparty_iban"))
    if (out_iban and out_iban in _account_known_ibans(in_acct)) or (
        in_iban and in_iban in _account_known_ibans(out_acct)
    ):
        return True
    return _same_holder_name_signal(out_tx, in_tx)


def _pair_has_transfer_signal(
    out_tx: dict[str, Any],
    in_tx: dict[str, Any],
    out_acct: dict[str, Any],
    in_acct: dict[str, Any],
) -> bool:
    out_type = str(out_acct.get("account_type") or "")
    in_type = str(in_acct.get("account_type") or "")
    out_is_pp = _is_paypal_account(out_acct)
    in_is_pp = _is_paypal_account(in_acct)
    out_txt = _full_text(out_tx)
    in_txt = _full_text(in_tx)

    # 0. PayPal accounts: pass-through merchant purchases/refunds are SAME-SIGN and handled by
    # Stage 2. In Stage 1 (opposite-sign), ONLY allow explicit wallet top-up / bank withdrawal legs,
    # never merchant purchases or refunds (which otherwise collide with unrelated bank debits).
    if out_is_pp or in_is_pp:
        if out_type == "credit_card" or in_type == "credit_card":
            return False
        pp_txt = out_txt if out_is_pp else in_txt
        bank_txt = in_txt if out_is_pp else out_txt
        if _PAYPAL_MERCHANT_BANK_RE.search(bank_txt):
            return False
        return bool(_PAYPAL_WALLET_TRANSFER_RE.search(pp_txt))

    # 1. Credit card settlement: strictly between checking/savings and credit_card with explicit
    # settlement wording (never card<->card, never arbitrary equal-amount merchant refunds).
    if out_type == "credit_card" or in_type == "credit_card":
        other_type = out_type if in_type == "credit_card" else in_type
        if other_type not in {"checking", "savings"}:
            return False
        if in_type == "credit_card":
            # Normal monthly card payoff: checking outflow -> credit_card inflow
            in_desc = str(in_tx.get("description") or "").strip()
            in_cp = str(in_tx.get("counterparty_name") or "").strip()
            return bool(
                _CARD_SETTLEMENT_CUE_RE.search(out_txt)
                or _CARD_SETTLEMENT_CUE_RE.search(in_txt)
                or (
                    _CARD_STANDALONE_CREDIT_RE.match(in_desc)
                    and (not in_cp or _CARD_STANDALONE_CREDIT_RE.match(in_cp))
                )
            )
        # Reverse direction: credit_card surplus payout -> checking inflow
        return bool(
            _CARD_SURPLUS_PAYOUT_RE.search(out_txt) or _CARD_SURPLUS_PAYOUT_RE.search(in_txt)
        )

    # 2. Exact counterparty IBAN matches any known IBAN of the other tracked account
    if _has_strong_self_transfer_signal(out_tx, in_tx, out_acct, in_acct):
        return True

    # 3. Own-transfer cue or the PARTNER institution name appearing on the opposite leg
    # (never match an account's own institution name inside its own booking text, e.g. DKB card!)
    txt = f"{out_txt} {in_txt}"
    if _TRANSFER_CUE_RE.search(txt):
        return True
    out_inst = str(out_acct.get("institution_name") or "").strip().lower()
    in_inst = str(in_acct.get("institution_name") or "").strip().lower()
    if len(out_inst) >= 3 and out_inst in in_txt.lower():
        return True
    return len(in_inst) >= 3 and in_inst in out_txt.lower()


def _extract_invoice_refs(text: str) -> set[str]:
    stripped = _SEPA_BOILERPLATE_STRIP_RE.sub("", text)
    refs: set[str] = set()
    for m in _INVOICE_REF_RE.finditer(stripped):
        tok = m.group(0).upper()
        if re.match(r"^(?:DE|LU|AT|CH|FR|NL|GB|IE)\d{2}", tok):
            continue
        if re.match(r"^(?:EUR|USD|GBP|CHF)\d", tok):
            continue
        if tok.startswith("YYW"):
            continue
        refs.add(tok)
    return refs


def _same_effective_merchant(out_cp: str, in_cp: str) -> bool:
    if not out_cp or not in_cp:
        return False
    if is_opaque_merchant(out_cp) or is_opaque_merchant(in_cp):
        return False
    o_norm = re.sub(r"[^a-z0-9]+", "", out_cp.lower())
    i_norm = re.sub(r"[^a-z0-9]+", "", in_cp.lower())
    if (
        len(o_norm) >= 4
        and len(i_norm) >= 4
        and (o_norm == i_norm or o_norm.startswith(i_norm) or i_norm.startswith(o_norm))
    ):
        return True
    o_toks = [
        w
        for w in re.findall(r"[a-z0-9]{4,}", out_cp.lower())
        if w not in _REFUND_GENERIC_TOKENS and not w.isdigit()
    ]
    i_toks = [
        w
        for w in re.findall(r"[a-z0-9]{4,}", in_cp.lower())
        if w not in _REFUND_GENERIC_TOKENS and not w.isdigit()
    ]
    if not o_toks or not i_toks:
        return False
    # Require matching leading merchant token OR >=2 shared tokens so two different people sharing
    # a surname ('Alice Smith' vs 'Bob Smith') never false-match as a merchant refund.
    if o_toks[0] == i_toks[0] and len(o_toks[0]) >= 5:
        return True
    return len(set(o_toks) & set(i_toks)) >= 2


def _refund_pair_signal(
    out_tx: dict[str, Any],
    in_tx: dict[str, Any],
    diff_days: int,
) -> tuple[int, str, str] | None:
    """Return (rank, reason, extra_tag) if (out_tx, in_tx) is a high-precision refund/return."""
    out_full = _full_text(out_tx)
    in_full = _full_text(in_tx)

    # 1. Exact shared Amazon Order ID (safe even for opaque 'AMAZON PAYMENTS EUROPE S.C.A.')
    shared_orders = set(_AMAZON_ORDER_ID_RE.findall(out_full)) & set(
        _AMAZON_ORDER_ID_RE.findall(in_full)
    )
    if shared_orders:
        order_id = sorted(shared_orders)[0]
        return (0, f"Amazon order refund ({order_id}, {diff_days}d)", "amazon_refund")

    out_cp, _ = extract_effective_counterparty(
        out_tx.get("counterparty_name"), out_tx.get("merchant_raw"), out_tx.get("description")
    )
    in_cp, _ = extract_effective_counterparty(
        in_tx.get("counterparty_name"), in_tx.get("merchant_raw"), in_tx.get("description")
    )

    # 2. Explicit same-day / <=3d bank reversal / Storno
    if 0 <= diff_days <= 3 and _BANK_REVERSAL_RE.search(in_full):
        o_clean = _SEPA_BOILERPLATE_STRIP_RE.sub("", out_full).lower()
        i_clean = _SEPA_BOILERPLATE_STRIP_RE.sub("", in_full).lower()
        o_toks = {
            w
            for w in re.findall(r"[a-z0-9\-]{4,}", o_clean)
            if w not in _REFUND_GENERIC_TOKENS and not w.isdigit()
        }
        i_toks = {
            w
            for w in re.findall(r"[a-z0-9\-]{4,}", i_clean)
            if w not in _REFUND_GENERIC_TOKENS and not w.isdigit()
        }
        if diff_days == 0 or bool(o_toks & i_toks):
            label = out_cp[:40] if out_cp else "bank transfer"
            return (1, f"Bank reversal / Storno ({label}, {diff_days}d)", "bank_reversal")

    # 3. Same effective non-opaque merchant (PayPal inner merchants unwrapped first!)
    if _same_effective_merchant(out_cp, in_cp):
        return (2, f"Same-merchant refund ({out_cp[:45]}, {diff_days}d)", "merchant_refund")

    # 4. Shared invoice / reference code + explicit refund/duplicate cue (e.g. 'doppelt bezahlt')
    shared_refs = _extract_invoice_refs(out_full) & _extract_invoice_refs(in_full)
    if shared_refs and _REFUND_CUE_RE.search(in_full):
        ref = sorted(shared_refs)[0]
        return (3, f"Invoice refund ({ref}, {diff_days}d)", "invoice_refund")

    return None


def _extract_single_amazon_item(
    tx: dict[str, Any],
    emails: list[dict[str, Any]],
) -> tuple[str, list[str], str | None] | None:
    """Return (item_title, evidence_keys, order_id) for unambiguous single-item Amazon emails."""
    if not emails:
        return None
    tx_full = _full_text(tx)
    order_m = _AMAZON_ORDER_ID_RE.search(tx_full)
    order_id = order_m.group(0) if order_m else None

    scoped = emails
    if order_id:
        by_order = [
            e
            for e in emails
            if order_id
            in f"{e.get('subject') or ''} {e.get('snippet') or ''} {e.get('text_body') or ''}"
        ]
        if by_order:
            scoped = by_order

    # 1. Digital single-item subscriptions / Prime Video / Kindle / Audible emails
    for e in scoped:
        subj = re.sub(r"\s+", " ", str(e.get("subject") or "").strip())
        if subj and _AMAZON_DIGITAL_SUBJ_RE.search(subj) and not _AMAZON_MULTI_ITEM_RE.search(subj):
            key = str(e.get("evidence_key") or "").strip()
            return subj[:120], ([key] if key else []), order_id

    # 2. Single-item shipment emails ('Versendet:' / 'Shipped:' / 'Delivered:') take priority
    ship_single: dict[str, tuple[str, list[str]]] = {}
    has_multi_ship = False
    order_single: dict[str, tuple[str, list[str]]] = {}
    has_multi_order = False

    for e in scoped:
        subj = re.sub(r"\s+", " ", str(e.get("subject") or "").strip())
        key = str(e.get("evidence_key") or "").strip()
        if not subj:
            continue
        ms = _AMAZON_SHIP_SUBJ_RE.search(subj)
        if ms:
            if _AMAZON_MULTI_ITEM_RE.search(ms.group(2)):
                has_multi_ship = True
                continue
            title = re.sub(r"\s+", " ", ms.group(1)).strip(" .…")
            if title:
                norm = title.lower()
                entry = ship_single.setdefault(norm, (title, []))
                if key and key not in entry[1]:
                    entry[1].append(key)
            continue
        mo = _AMAZON_ORDER_SUBJ_RE.search(subj)
        if mo:
            if _AMAZON_MULTI_ITEM_RE.search(mo.group(2)):
                has_multi_order = True
                continue
            title = re.sub(r"\s+", " ", mo.group(1)).strip(" .…")
            if title:
                norm = title.lower()
                entry = order_single.setdefault(norm, (title, []))
                if key and key not in entry[1]:
                    entry[1].append(key)

    if len(ship_single) == 1 and not has_multi_ship:
        title, keys = next(iter(ship_single.values()))
        return title, keys, order_id
    if len(ship_single) > 1 or has_multi_ship:
        return None
    if len(order_single) == 1 and not has_multi_order:
        title, keys = next(iter(order_single.values()))
        return title, keys, order_id
    return None


def _classify_amazon_item(item_title: str) -> str | None:
    for cat_slug, pattern in _AMAZON_ITEM_RULES:
        if pattern.search(item_title):
            return cat_slug
    return None


def _paypal_fx_merchant_overlap(bank_tx: dict[str, Any], pp_tx: dict[str, Any]) -> bool:
    """Strict merchant overlap for FX-converted PayPal pass-through matching.

    Strips whitespace/punctuation so German SEPA line-wrapped merchant names (e.g.
    'Expressc o Services, LLC' or 'PAYPAL..BLAKEELEARN') still match PayPal's counterparty name.
    """
    pp_cp = str(pp_tx.get("counterparty_name") or pp_tx.get("merchant_raw") or "").strip()
    if not pp_cp:
        return False
    b_full = _full_text(bank_tx)
    p_compact = re.sub(r"[^a-z0-9]+", "", pp_cp.lower())
    b_compact = re.sub(r"[^a-z0-9]+", "", b_full.lower())
    if len(p_compact) >= 5 and (p_compact in b_compact or p_compact[:7] in b_compact):
        return True
    # Leading meaningful token (handles truncated PayPal Visa descriptors like 'SEEEDDENWGW')
    p_toks = [
        w
        for w in re.findall(r"[a-z0-9]{5,}", pp_cp.lower())
        if w not in _REFUND_GENERIC_TOKENS and not w.isdigit()
    ]
    return bool(p_toks and p_toks[0] in b_compact)


def _matches_own_iban_or_de_blz_kto(tx: dict[str, Any], known_ibans: set[str]) -> str | None:
    """Match a tx against known own IBANs by exact counterparty_iban or German BLZ+Kto in text."""
    if not known_ibans:
        return None
    cp_iban = _norm_iban(tx.get("counterparty_iban"))
    if cp_iban and cp_iban in known_ibans:
        return cp_iban
    # Fallback for German closing/legacy wires where banks omit counterparty_iban and print
    # 'BLZ <8-digit> Kto <acct-no>' (often line-wrapped across counterparty + description).
    compact = re.sub(r"\s+", "", _full_text(tx))
    if not compact:
        return None
    for iban in sorted(known_ibans):
        if len(iban) == 22 and iban.startswith("DE") and iban[4:].isdigit():
            blz = iban[4:12]
            kto = iban[12:22].lstrip("0")
            if len(kto) >= 6 and blz in compact and kto in compact:
                return iban
    return None


def build_static_match_plan(
    *,
    unclassified_txs: list[dict[str, Any]],
    all_paypal_outflows: list[dict[str, Any]],
    accounts: list[dict[str, Any]],
    rules: list[dict[str, Any]],
    stages: list[StaticStage],
    days_window: int = 5,
    refund_window_days: int = 60,
    pkv_window_days: int = 90,
    fx_lookup: FxLookup | None = None,
    category_ids_by_slug: dict[str, UUID] | None = None,
    evidence_by_tx_id: dict[str, list[dict[str, Any]]] | None = None,
    existing_agent_by_tx_id: dict[str, dict[str, Any]] | None = None,
    untracked_wire_outs: list[dict[str, Any]] | None = None,
    untracked_own_accounts: list[dict[str, Any]] | None = None,
    sample_limit: int = 25,
) -> StaticMatchPlan:
    """Build a deterministic, conflict-free classification plan across enabled stages."""
    acct_by_id = {str(a["id"]): a for a in accounts}
    paypal_acct_ids = {str(a["id"]) for a in accounts if _is_paypal_account(a)}

    plan = StaticMatchPlan(
        stage_counts={st: 0 for st in stages},
        samples_by_stage={st: [] for st in stages},
        total_unclassified_scanned=len(unclassified_txs),
    )
    claimed_ids: set[str] = set()
    max_delta_sec = days_window * 86400

    # --- Stage 1: Exact Opposite-Sign Internal Transfers & Credit Card Settlements ---
    if "transfers" in stages:
        outs = [t for t in unclassified_txs if Decimal(str(t["amount"])) < 0]
        ins_by_key: dict[tuple[str, Decimal], list[dict[str, Any]]] = {}
        for t in unclassified_txs:
            amt = Decimal(str(t["amount"]))
            if amt > 0:
                ccy = str(t.get("currency") or "EUR").strip().upper()
                ins_by_key.setdefault((ccy, amt), []).append(t)

        candidates: list[tuple[float, Decimal, dict[str, Any], dict[str, Any]]] = []
        for ot in outs:
            o_amt = Decimal(str(ot["amount"]))
            o_ccy = str(ot.get("currency") or "EUR").strip().upper()
            o_aid = str(ot["account_id"])
            o_dt = _to_dt(ot["booked_at"])
            o_acct = acct_by_id.get(o_aid, {})
            for it in ins_by_key.get((o_ccy, -o_amt), []):
                i_aid = str(it["account_id"])
                if i_aid == o_aid:
                    continue
                i_acct = acct_by_id.get(i_aid, {})
                is_card_pair = (
                    o_acct.get("account_type") == "credit_card"
                    or i_acct.get("account_type") == "credit_card"
                )
                strong_self = not is_card_pair and _has_strong_self_transfer_signal(
                    ot, it, o_acct, i_acct
                )
                if is_card_pair:
                    pair_max_sec = (days_window + 3) * 86400
                elif strong_self:
                    # Clearing/brokerage self-transfers occasionally settle 6-10 calendar days apart
                    pair_max_sec = max(days_window + 5, 10) * 86400
                else:
                    pair_max_sec = max_delta_sec
                delta = abs((_to_dt(it["booked_at"]) - o_dt).total_seconds())
                if delta > pair_max_sec:
                    continue
                if not _pair_has_transfer_signal(ot, it, o_acct, i_acct):
                    continue
                candidates.append((delta, -abs(o_amt), ot, it))

        candidates.sort(key=lambda c: (c[0], c[1], str(c[2]["id"])))
        for _, _, ot, it in candidates:
            oid, iid = str(ot["id"]), str(it["id"])
            if oid in claimed_ids or iid in claimed_ids:
                continue
            claimed_ids.add(oid)
            claimed_ids.add(iid)
            grp = uuid4()
            is_card = (
                acct_by_id.get(str(ot["account_id"]), {}).get("account_type") == "credit_card"
                or acct_by_id.get(str(it["account_id"]), {}).get("account_type") == "credit_card"
            )
            tag = "card_settlement" if is_card else "internal_transfer"
            note = (
                f"Credit card settlement ({ot['account_alias']} ↔ {it['account_alias']})"
                if is_card
                else f"Internal transfer ({ot['account_alias']} → {it['account_alias']})"
            )
            plan.items.append(
                ClassifyItemInput(
                    tx_id=UUID(oid),
                    allocations=[
                        AllocationInput(
                            amount=Decimal(str(ot["amount"])),
                            flow_type=FlowType.TRANSFER_INTERNAL,
                            transfer_group_id=grp,
                            counterparty_account_id=UUID(str(it["account_id"])),
                            tags=["static_matcher", tag],
                            note=note,
                        )
                    ],
                )
            )
            plan.items.append(
                ClassifyItemInput(
                    tx_id=UUID(iid),
                    allocations=[
                        AllocationInput(
                            amount=Decimal(str(it["amount"])),
                            flow_type=FlowType.TRANSFER_INTERNAL,
                            transfer_group_id=grp,
                            counterparty_account_id=UUID(str(ot["account_id"])),
                            tags=["static_matcher", tag],
                            note=note,
                        )
                    ],
                )
            )
            plan.stage_counts["transfers"] += 2
            if len(plan.samples_by_stage["transfers"]) < sample_limit:
                plan.samples_by_stage["transfers"].append(
                    _sample_entry(ot, reason=note, flow_type="transfer_internal")
                )

        # 1b. Credit-card replacement balance rollovers (e.g. comdirect 'UMBUCHUNG' moving an
        # outgoing card's open balance onto the replacement card inside a merged card account)
        _card_rollover_re = re.compile(
            r"^\s*(?:umbuchung|saldo[üu]bertrag|kartenumbuchung)\s*$", re.I
        )
        for t in unclassified_txs:
            tid = str(t["id"])
            if tid in claimed_ids:
                continue
            acct = acct_by_id.get(str(t["account_id"]), {})
            if acct.get("account_type") != "credit_card":
                continue
            desc = str(t.get("description") or "").strip()
            cp = str(t.get("counterparty_name") or "").strip()
            if _card_rollover_re.match(desc) and (not cp or _card_rollover_re.match(cp)):
                claimed_ids.add(tid)
                note = (
                    f"Credit card internal balance rollover ({acct.get('alias') or 'credit_card'})"
                )
                plan.items.append(
                    ClassifyItemInput(
                        tx_id=UUID(tid),
                        allocations=[
                            AllocationInput(
                                amount=Decimal(str(t["amount"])),
                                flow_type=FlowType.TRANSFER_INTERNAL,
                                counterparty_account_id=UUID(str(t["account_id"])),
                                tags=["static_matcher", "card_rollover"],
                                note=note,
                            )
                        ],
                    )
                )
                plan.stage_counts["transfers"] += 1
                if len(plan.samples_by_stage["transfers"]) < sample_limit:
                    plan.samples_by_stage["transfers"].append(
                        _sample_entry(t, reason=note, flow_type="transfer_internal")
                    )

        # 1c. Standalone pre-history credit card payoff credits (e.g. monthly 'Lastschrift' on a
        # credit card older than the corresponding checking account's tracked history)
        checking_min_by_inst: dict[str, date] = {}
        for a in accounts:
            if a.get("account_type") not in {"checking", "savings"} or _is_paypal_account(a):
                continue
            inst_key = str(a.get("institution_name") or "").strip().lower()
            raw_min = a.get("min_booked_at")
            if not inst_key or raw_min is None:
                continue
            min_d = (
                raw_min.date()
                if isinstance(raw_min, datetime)
                else (raw_min if isinstance(raw_min, date) else _to_dt(raw_min).date())
            )
            prev_min = checking_min_by_inst.get(inst_key)
            if prev_min is None or min_d < prev_min:
                checking_min_by_inst[inst_key] = min_d

        for t in unclassified_txs:
            tid = str(t["id"])
            if tid in claimed_ids:
                continue
            amt = Decimal(str(t["amount"]))
            if amt <= 0:
                continue
            acct = acct_by_id.get(str(t["account_id"]), {})
            if acct.get("account_type") != "credit_card":
                continue
            desc = str(t.get("description") or "").strip()
            cp = str(t.get("counterparty_name") or "").strip()
            if not (
                _CARD_STANDALONE_CREDIT_RE.match(desc)
                and (not cp or _CARD_STANDALONE_CREDIT_RE.match(cp))
            ):
                continue
            inst_key = str(acct.get("institution_name") or "").strip().lower()
            min_chk = checking_min_by_inst.get(inst_key)
            tx_date = _to_dt(t["booked_at"]).date()
            # Only classify as untracked when there is NO tracked checking history covering this
            # date for the card's institution (prevents swallowing missed tracked settlements).
            if min_chk is not None and tx_date >= min_chk:
                continue
            claimed_ids.add(tid)
            note = (
                f"Pre-history credit card payoff ({acct.get('alias') or 'credit_card'}, "
                f"checking side outside tracked history)"
            )
            plan.items.append(
                ClassifyItemInput(
                    tx_id=UUID(tid),
                    allocations=[
                        AllocationInput(
                            amount=amt,
                            flow_type=FlowType.TRANSFER_OWN_UNTRACKED,
                            tags=["static_matcher", "card_settlement_untracked"],
                            note=note,
                        )
                    ],
                )
            )
            plan.stage_counts["transfers"] += 1
            if len(plan.samples_by_stage["transfers"]) < sample_limit:
                plan.samples_by_stage["transfers"].append(
                    _sample_entry(t, reason=note, flow_type="transfer_own_untracked")
                )

        # 1d. Transfers to/from registered untracked own IBANs (e.g. closed broker clearing
        # account, external savings account) OR to/from a tracked account outside its synced range
        untracked_iban_targets: list[tuple[dict[str, Any], set[str]]] = [
            (ua, ibans)
            for ua in (untracked_own_accounts or ())
            if (ibans := _account_known_ibans(ua))
        ]
        tracked_bounds: list[tuple[dict[str, Any], set[str], date | None, date | None]] = []
        for a in accounts:
            ibans = _account_known_ibans(a)
            if not ibans:
                continue
            rmin, rmax = a.get("min_booked_at"), a.get("max_booked_at")
            dmin = (
                rmin.date()
                if isinstance(rmin, datetime)
                else (rmin if isinstance(rmin, date) else (_to_dt(rmin).date() if rmin else None))
            )
            dmax = (
                rmax.date()
                if isinstance(rmax, datetime)
                else (rmax if isinstance(rmax, date) else (_to_dt(rmax).date() if rmax else None))
            )
            tracked_bounds.append((a, ibans, dmin, dmax))

        if untracked_iban_targets or tracked_bounds:
            for t in unclassified_txs:
                tid = str(t["id"])
                if tid in claimed_ids:
                    continue
                t_aid = str(t["account_id"])
                tx_date = _to_dt(t["booked_at"]).date()
                matched_target: dict[str, Any] | None = None
                match_label = ""

                for ua, ibans in untracked_iban_targets:
                    if str(ua["id"]) == t_aid:
                        continue
                    if _matches_own_iban_or_de_blz_kto(t, ibans):
                        matched_target = ua
                        match_label = (
                            f"Own untracked account transfer ({ua.get('alias') or 'untracked'})"
                        )
                        break

                if matched_target is None:
                    cp_iban = _norm_iban(t.get("counterparty_iban"))
                    if cp_iban:
                        for ta, ibans, dmin, dmax in tracked_bounds:
                            if str(ta["id"]) == t_aid or cp_iban not in ibans:
                                continue
                            # Outside tracked account's synced history (Stage 1a already paired
                            # transfers whose opposite leg fell inside [dmin, dmax]).
                            if (dmin is not None and tx_date < dmin - timedelta(days=1)) or (
                                dmax is not None and tx_date > dmax
                            ):
                                matched_target = ta
                                match_label = (
                                    f"Transfer with own account ({ta.get('alias') or 'account'}, "
                                    f"outside tracked date range)"
                                )
                                break

                if matched_target is None:
                    continue
                claimed_ids.add(tid)
                plan.items.append(
                    ClassifyItemInput(
                        tx_id=UUID(tid),
                        allocations=[
                            AllocationInput(
                                amount=Decimal(str(t["amount"])),
                                flow_type=FlowType.TRANSFER_OWN_UNTRACKED,
                                counterparty_account_id=UUID(str(matched_target["id"])),
                                tags=["static_matcher", "own_iban_untracked"],
                                note=match_label,
                            )
                        ],
                    )
                )
                plan.stage_counts["transfers"] += 1
                if len(plan.samples_by_stage["transfers"]) < sample_limit:
                    plan.samples_by_stage["transfers"].append(
                        _sample_entry(t, reason=match_label, flow_type="transfer_own_untracked")
                    )

    # --- Stage 2: Bidirectional PayPal Pass-Through Bank/Card Deduplication ---
    if "paypal_passthrough" in stages and paypal_acct_ids:
        pp_by_key: dict[tuple[str, Decimal], list[dict[str, Any]]] = {}
        for pt in all_paypal_outflows:
            p_amt = Decimal(str(pt["amount"]))
            if p_amt != 0 and str(pt["account_id"]) in paypal_acct_ids:
                p_ccy = str(pt.get("currency") or "EUR").strip().upper()
                pp_by_key.setdefault((p_ccy, p_amt), []).append(pt)

        pp_candidates: list[tuple[int, float, dict[str, Any], dict[str, Any]]] = []
        for bt in unclassified_txs:
            bid = str(bt["id"])
            if bid in claimed_ids:
                continue
            baid = str(bt["account_id"])
            if baid in paypal_acct_ids:
                continue
            b_acct = acct_by_id.get(baid, {})
            if b_acct.get("account_type") not in {"checking", "savings", "credit_card"}:
                continue
            b_amt = Decimal(str(bt["amount"]))
            if b_amt == 0:
                continue
            b_full = _full_text(bt)
            has_pp_mention = bool(_PAYPAL_RE.search(b_full))
            is_cc = b_acct.get("account_type") == "credit_card"
            if not has_pp_mention and not is_cc:
                continue
            b_ccy = str(bt.get("currency") or "EUR").strip().upper()
            b_eff_d = _effective_tx_date(bt)
            b_booked_d = _to_dt(bt["booked_at"]).date()
            b_toks = {
                w
                for w in re.findall(r"[a-z0-9]{4,}", b_full.lower())
                if w not in {"paypal", "europe", "sarl", "visa", "debitkartenumsatz", "lastschrift"}
            }
            max_fwd = days_window + 2 if b_amt > 0 else days_window + 1
            for pt in pp_by_key.get((b_ccy, b_amt), []):
                p_eff_d = _effective_tx_date(pt)
                diff_eff = (b_eff_d - p_eff_d).days
                diff_booked = (b_booked_d - p_eff_d).days
                p_toks = {
                    w
                    for w in re.findall(r"[a-z0-9]{4,}", _full_text(pt).lower())
                    if w not in {"paypal", "gmbh", "limited", "payments", "deutsche"}
                }
                token_overlap = bool(b_toks & p_toks)
                if has_pp_mention:
                    eff_ok = -1 <= diff_eff <= max_fwd
                    # Card-funded PayPal purchases: card value_date/'vom' is often the order
                    # authorization date (2-6d BEFORE PayPal captures on shipment), while the
                    # card booked_at posts 0-6d AFTER PayPal capture.
                    booked_ok = -1 <= diff_booked <= max_fwd and -7 <= diff_eff <= max_fwd
                    if not (eff_ok or booked_ok):
                        continue
                else:
                    # Credit card leg without 'PAYPAL' text: require tight +-3d window AND
                    # explicit merchant token overlap (e.g. Visa 'LUFTHANSA' <-> PayPal 'Lufthansa')
                    if not (-3 <= diff_eff <= 3 and token_overlap):
                        continue
                mismatch_rank = 0 if token_overlap else 1
                best_diff = (
                    min(abs(diff_eff), abs(diff_booked)) if has_pp_mention else abs(diff_eff)
                )
                pp_candidates.append((mismatch_rank, float(best_diff), bt, pt))

        pp_candidates.sort(key=lambda c: (c[0], c[1], str(c[2]["id"])))
        used_pp_ids: set[str] = set()
        for _, _, bt, pt in pp_candidates:
            bid, pid = str(bt["id"]), str(pt["id"])
            if bid in claimed_ids or pid in used_pp_ids:
                continue
            claimed_ids.add(bid)
            used_pp_ids.add(pid)
            b_amt = Decimal(str(bt["amount"]))
            pp_merchant = str(pt.get("counterparty_name") or pt.get("description") or "PayPal")[:50]
            if b_amt > 0:
                note = f"PayPal pass-through refund from {pp_merchant} (tracked on PayPal account)"
                tags = ["static_matcher", "paypal_passthrough", "paypal_refund_passthrough"]
            else:
                note = f"PayPal pass-through funding for {pp_merchant} (tracked on PayPal account)"
                tags = ["static_matcher", "paypal_passthrough"]
            plan.items.append(
                ClassifyItemInput(
                    tx_id=UUID(bid),
                    allocations=[
                        AllocationInput(
                            amount=b_amt,
                            flow_type=FlowType.TRANSFER_INTERNAL,
                            counterparty_account_id=UUID(str(pt["account_id"])),
                            tags=tags,
                            note=note,
                        )
                    ],
                )
            )
            plan.stage_counts["paypal_passthrough"] += 1
            if len(plan.samples_by_stage["paypal_passthrough"]) < sample_limit:
                plan.samples_by_stage["paypal_passthrough"].append(
                    _sample_entry(bt, reason=note, flow_type="transfer_internal")
                )

        # 2b. Cross-currency PayPal pass-throughs (e.g. PayPal USD/GBP charge -> Bank/Card EUR)
        # Requires explicit 'PayPal' mention on bank leg, strict merchant overlap, and FX match
        # within 8% (covers PayPal's ~3.5-4.5% currency conversion spread over ECB rates).
        if fx_lookup is not None:
            fx_pp_non_eur = [
                pt
                for pt in all_paypal_outflows
                if str(pt["id"]) not in used_pp_ids
                and Decimal(str(pt["amount"])) != 0
                and str(pt["account_id"]) in paypal_acct_ids
                and str(pt.get("currency") or "EUR").strip().upper() != "EUR"
            ]
            if fx_pp_non_eur:
                fx_pp_candidates: list[tuple[Decimal, float, dict[str, Any], dict[str, Any]]] = []
                for bt in unclassified_txs:
                    bid = str(bt["id"])
                    if bid in claimed_ids:
                        continue
                    baid = str(bt["account_id"])
                    if baid in paypal_acct_ids:
                        continue
                    b_acct = acct_by_id.get(baid, {})
                    if b_acct.get("account_type") not in {"checking", "savings", "credit_card"}:
                        continue
                    b_amt = Decimal(str(bt["amount"]))
                    if b_amt == 0:
                        continue
                    if str(bt.get("currency") or "EUR").strip().upper() != "EUR":
                        continue
                    if not _PAYPAL_RE.search(_full_text(bt)):
                        continue
                    b_eff_d = _effective_tx_date(bt)
                    b_booked_d = _to_dt(bt["booked_at"]).date()
                    max_fwd = days_window + 2 if b_amt > 0 else days_window + 1
                    for pt in fx_pp_non_eur:
                        p_amt = Decimal(str(pt["amount"]))
                        if (b_amt < 0) != (p_amt < 0):
                            continue
                        p_eff_d = _effective_tx_date(pt)
                        diff_eff = (b_eff_d - p_eff_d).days
                        diff_booked = (b_booked_d - p_eff_d).days
                        eff_ok = -1 <= diff_eff <= max_fwd
                        booked_ok = -1 <= diff_booked <= max_fwd and -7 <= diff_eff <= max_fwd
                        if not (eff_ok or booked_ok):
                            continue
                        if not _paypal_fx_merchant_overlap(bt, pt):
                            continue
                        p_ccy = str(pt.get("currency") or "").strip().upper()
                        try:
                            rate, _ = fx_lookup(p_ccy, p_eff_d)
                        except Exception:  # noqa: BLE001
                            rate = Decimal("0")
                        if rate <= 0:
                            continue
                        expected_eur = abs(p_amt) / rate
                        rel_diff = abs(abs(b_amt) - expected_eur) / expected_eur
                        if rel_diff <= Decimal("0.08"):
                            best_diff = min(abs(diff_eff), abs(diff_booked))
                            fx_pp_candidates.append((rel_diff, float(best_diff), bt, pt))

                fx_pp_candidates.sort(key=lambda c: (c[0], c[1], str(c[2]["id"])))
                for _, _, bt, pt in fx_pp_candidates:
                    bid, pid = str(bt["id"]), str(pt["id"])
                    if bid in claimed_ids or pid in used_pp_ids:
                        continue
                    claimed_ids.add(bid)
                    used_pp_ids.add(pid)
                    b_amt = Decimal(str(bt["amount"]))
                    p_ccy = str(pt.get("currency") or "").strip().upper()
                    pp_merchant = str(
                        pt.get("counterparty_name") or pt.get("description") or "PayPal"
                    )[:50]
                    note = (
                        f"PayPal FX pass-through ({p_ccy}→EUR) for {pp_merchant} "
                        f"(tracked on PayPal account)"
                    )
                    tags = ["static_matcher", "paypal_passthrough", "paypal_fx_passthrough"]
                    if b_amt > 0:
                        tags.append("paypal_refund_passthrough")
                    plan.items.append(
                        ClassifyItemInput(
                            tx_id=UUID(bid),
                            allocations=[
                                AllocationInput(
                                    amount=b_amt,
                                    flow_type=FlowType.TRANSFER_INTERNAL,
                                    counterparty_account_id=UUID(str(pt["account_id"])),
                                    tags=tags,
                                    note=note,
                                )
                            ],
                        )
                    )
                    plan.stage_counts["paypal_passthrough"] += 1
                    if len(plan.samples_by_stage["paypal_passthrough"]) < sample_limit:
                        plan.samples_by_stage["paypal_passthrough"].append(
                            _sample_entry(bt, reason=note, flow_type="transfer_internal")
                        )

    # --- Stage 3: Cross-Currency Brokerage Wire Transfers (e.g. Schwab USD -> DE Bank EUR) ---
    if "fx_wires" in stages and fx_lookup is not None:
        seen_wire_out_ids: set[str] = set()
        wire_outs: list[dict[str, Any]] = []
        for t in unclassified_txs:
            tid = str(t["id"])
            if (
                tid not in claimed_ids
                and Decimal(str(t["amount"])) < 0
                and str(t.get("currency") or "EUR").strip().upper() != "EUR"
                and (
                    acct_by_id.get(str(t["account_id"]), {}).get("account_type") == "brokerage"
                    or _WIRE_OUT_RE.search(_full_text(t))
                )
            ):
                seen_wire_out_ids.add(tid)
                wire_outs.append(t)
        # Also include previously classified transfer_own_untracked brokerage wires so importing
        # historical checking data later automatically upgrades them to paired transfer_internal!
        for t in untracked_wire_outs or ():
            tid = str(t["id"])
            if (
                tid not in claimed_ids
                and tid not in seen_wire_out_ids
                and Decimal(str(t["amount"])) < 0
                and str(t.get("currency") or "EUR").strip().upper() != "EUR"
            ):
                seen_wire_out_ids.add(tid)
                wire_outs.append(t)
        eur_ins = [
            t
            for t in unclassified_txs
            if str(t["id"]) not in claimed_ids
            and Decimal(str(t["amount"])) > 0
            and str(t.get("currency") or "EUR").strip().upper() == "EUR"
            and acct_by_id.get(str(t["account_id"]), {}).get("account_type")
            in {"checking", "savings"}
            and _WIRE_IN_CUE_RE.search(_full_text(t))
        ]
        fx_candidates: list[tuple[Decimal, float, dict[str, Any], dict[str, Any]]] = []
        for wt in wire_outs:
            w_ccy = str(wt.get("currency") or "").strip().upper()
            w_dt = _to_dt(wt["booked_at"])
            try:
                rate, _ = fx_lookup(w_ccy, w_dt.date())
            except Exception:  # noqa: BLE001
                rate = Decimal("0")
            if rate <= 0:
                continue
            expected_eur = abs(Decimal(str(wt["amount"]))) / rate
            for et in eur_ins:
                if str(et["account_id"]) == str(wt["account_id"]):
                    continue
                diff_sec = (_to_dt(et["booked_at"]) - w_dt).total_seconds()
                if not (-86400 <= diff_sec <= (days_window + 3) * 86400):
                    continue
                actual_eur = Decimal(str(et["amount"]))
                rel_diff = abs(actual_eur - expected_eur) / expected_eur
                if rel_diff <= Decimal("0.04"):
                    fx_candidates.append((rel_diff, abs(diff_sec), wt, et))

        fx_candidates.sort(key=lambda c: (c[0], c[1], str(c[2]["id"])))
        for _, _, wt, et in fx_candidates:
            wid, eid = str(wt["id"]), str(et["id"])
            if wid in claimed_ids or eid in claimed_ids:
                continue
            claimed_ids.add(wid)
            claimed_ids.add(eid)
            grp = uuid4()
            note = f"Cross-currency wire transfer ({wt['account_alias']} → {et['account_alias']})"
            plan.items.append(
                ClassifyItemInput(
                    tx_id=UUID(wid),
                    allocations=[
                        AllocationInput(
                            amount=Decimal(str(wt["amount"])),
                            flow_type=FlowType.TRANSFER_INTERNAL,
                            transfer_group_id=grp,
                            counterparty_account_id=UUID(str(et["account_id"])),
                            tags=["static_matcher", "fx_wire"],
                            note=note,
                        )
                    ],
                )
            )
            plan.items.append(
                ClassifyItemInput(
                    tx_id=UUID(eid),
                    allocations=[
                        AllocationInput(
                            amount=Decimal(str(et["amount"])),
                            flow_type=FlowType.TRANSFER_INTERNAL,
                            transfer_group_id=grp,
                            counterparty_account_id=UUID(str(wt["account_id"])),
                            tags=["static_matcher", "fx_wire"],
                            note=note,
                        )
                    ],
                )
            )
            plan.stage_counts["fx_wires"] += 2
            if len(plan.samples_by_stage["fx_wires"]) < sample_limit:
                plan.samples_by_stage["fx_wires"].append(
                    _sample_entry(et, reason=note, flow_type="transfer_internal")
                )

    # --- Stage 3.5: Same-Account Exact & 2-to-1 Split Refund / Return Pairing ---
    if "refunds" in stages:
        eligible_acct_types = {"checking", "savings", "credit_card", "payment"}
        ref_outs_by_acct: dict[tuple[str, str], list[dict[str, Any]]] = {}
        ref_ins_by_acct_amt: dict[tuple[str, str, Decimal], list[dict[str, Any]]] = {}
        ref_ins_by_acct: dict[tuple[str, str], list[dict[str, Any]]] = {}

        for t in unclassified_txs:
            tid = str(t["id"])
            if tid in claimed_ids:
                continue
            aid = str(t["account_id"])
            if acct_by_id.get(aid, {}).get("account_type") not in eligible_acct_types:
                continue
            amt = Decimal(str(t["amount"]))
            ccy = str(t.get("currency") or "EUR").strip().upper()
            if amt < 0:
                ref_outs_by_acct.setdefault((aid, ccy), []).append(t)
            elif amt > 0:
                ref_ins_by_acct_amt.setdefault((aid, ccy, amt), []).append(t)
                ref_ins_by_acct.setdefault((aid, ccy), []).append(t)

        # Pass A: Exact 1-to-1 same-account refunds & bank reversals
        ref_candidates: list[
            tuple[int, int, Decimal, dict[str, Any], dict[str, Any], str, str]
        ] = []
        for (aid, ccy), outs in ref_outs_by_acct.items():
            for ot in outs:
                o_amt = Decimal(str(ot["amount"]))
                o_date = _effective_tx_date(ot)
                for it in ref_ins_by_acct_amt.get((aid, ccy, -o_amt), []):
                    diff_days = (_effective_tx_date(it) - o_date).days
                    if not (0 <= diff_days <= refund_window_days):
                        continue
                    sig = _refund_pair_signal(ot, it, diff_days)
                    if sig is None:
                        continue
                    rank, reason, extra_tag = sig
                    ref_candidates.append((rank, diff_days, -abs(o_amt), ot, it, reason, extra_tag))

        ref_candidates.sort(key=lambda c: (c[0], c[1], c[2], str(c[3]["id"]), str(c[4]["id"])))
        for _, _, _, ot, it, reason, extra_tag in ref_candidates:
            oid, iid = str(ot["id"]), str(it["id"])
            if oid in claimed_ids or iid in claimed_ids:
                continue
            claimed_ids.add(oid)
            claimed_ids.add(iid)
            grp = uuid4()
            tags = ["static_matcher", "refund_pair", extra_tag]
            for leg in (ot, it):
                plan.items.append(
                    ClassifyItemInput(
                        tx_id=UUID(str(leg["id"])),
                        allocations=[
                            AllocationInput(
                                amount=Decimal(str(leg["amount"])),
                                flow_type=FlowType.REFUND_OFFSET,
                                transfer_group_id=grp,
                                tags=tags,
                                note=reason,
                            )
                        ],
                    )
                )
            plan.stage_counts["refunds"] += 2
            if len(plan.samples_by_stage["refunds"]) < sample_limit:
                plan.samples_by_stage["refunds"].append(
                    _sample_entry(ot, reason=reason, flow_type="refund_offset")
                )

        # Pass B: Unambiguous 2-to-1 split refunds (2 credits summing exactly to 1 debit)
        for (aid, ccy), outs in ref_outs_by_acct.items():
            inflows = [
                t for t in ref_ins_by_acct.get((aid, ccy), []) if str(t["id"]) not in claimed_ids
            ]
            if len(inflows) < 2:
                continue
            for ot in sorted(outs, key=lambda x: (-abs(Decimal(str(x["amount"]))), str(x["id"]))):
                oid = str(ot["id"])
                if oid in claimed_ids:
                    continue
                o_abs = abs(Decimal(str(ot["amount"])))
                if o_abs < Decimal("20"):
                    continue
                o_date = _effective_tx_date(ot)
                matching_ins: list[dict[str, Any]] = []
                for it in inflows:
                    iid = str(it["id"])
                    if iid in claimed_ids:
                        continue
                    i_amt = Decimal(str(it["amount"]))
                    if not (Decimal("0") < i_amt < o_abs):
                        continue
                    diff_days = (_effective_tx_date(it) - o_date).days
                    if not (0 <= diff_days <= refund_window_days):
                        continue
                    sig = _refund_pair_signal(ot, it, diff_days)
                    # Require Amazon Order ID (rank 0) or exact same merchant (rank 2)
                    if sig is not None and sig[0] in {0, 2}:
                        matching_ins.append(it)
                if len(matching_ins) < 2:
                    continue
                valid_pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
                for idx1 in range(len(matching_ins)):
                    i1 = matching_ins[idx1]
                    a1 = Decimal(str(i1["amount"]))
                    for idx2 in range(idx1 + 1, len(matching_ins)):
                        i2 = matching_ins[idx2]
                        if a1 + Decimal(str(i2["amount"])) == o_abs:
                            valid_pairs.append((i1, i2))
                if len(valid_pairs) != 1:
                    continue
                i1, i2 = valid_pairs[0]
                i1_id, i2_id = str(i1["id"]), str(i2["id"])
                if i1_id in claimed_ids or i2_id in claimed_ids:
                    continue
                claimed_ids.add(oid)
                claimed_ids.add(i1_id)
                claimed_ids.add(i2_id)
                grp = uuid4()
                out_cp, _ = extract_effective_counterparty(
                    ot.get("counterparty_name"), ot.get("merchant_raw"), ot.get("description")
                )
                reason = f"Split refund 2-to-1 ({out_cp[:45] or 'merchant'})"
                tags = ["static_matcher", "refund_pair", "split_refund"]
                for leg in (ot, i1, i2):
                    plan.items.append(
                        ClassifyItemInput(
                            tx_id=UUID(str(leg["id"])),
                            allocations=[
                                AllocationInput(
                                    amount=Decimal(str(leg["amount"])),
                                    flow_type=FlowType.REFUND_OFFSET,
                                    transfer_group_id=grp,
                                    tags=tags,
                                    note=reason,
                                )
                            ],
                        )
                    )
                plan.stage_counts["refunds"] += 3
                if len(plan.samples_by_stage["refunds"]) < sample_limit:
                    plan.samples_by_stage["refunds"].append(
                        _sample_entry(ot, reason=reason, flow_type="refund_offset")
                    )

        # Pass C (Option 4A): Exact 1-to-1 Medical Bill -> Health Insurance (PKV) Reimbursement
        # Books outflow as expense under health_medical + inflow as refund_offset under same
        # category (gross medical spend preserved, net out-of-pocket €0.00).
        cats_map = category_ids_by_slug or {}
        health_cat_id = cats_map.get("health_medical") or cats_map.get("health_insurance")
        pkv_candidates: list[tuple[int, Decimal, dict[str, Any], dict[str, Any]]] = []
        for (aid, ccy), outs in ref_outs_by_acct.items():
            for ot in outs:
                if str(ot["id"]) in claimed_ids:
                    continue
                if _PKV_EXCLUDE_OUTFLOW_RE.search(_full_text(ot)):
                    continue
                o_amt = Decimal(str(ot["amount"]))
                o_date = _effective_tx_date(ot)
                for it in ref_ins_by_acct_amt.get((aid, ccy, -o_amt), []):
                    if str(it["id"]) in claimed_ids:
                        continue
                    diff_days = (_effective_tx_date(it) - o_date).days
                    if not (0 <= diff_days <= pkv_window_days):
                        continue
                    if not _PKV_REIMBURSEMENT_RE.search(_full_text(it)):
                        continue
                    pkv_candidates.append((diff_days, -abs(o_amt), ot, it))

        pkv_candidates.sort(key=lambda c: (c[0], c[1], str(c[2]["id"]), str(c[3]["id"])))
        for diff_days, _, ot, it in pkv_candidates:
            oid, iid = str(ot["id"]), str(it["id"])
            if oid in claimed_ids or iid in claimed_ids:
                continue
            claimed_ids.add(oid)
            claimed_ids.add(iid)
            grp = uuid4()
            out_cp, _ = extract_effective_counterparty(
                ot.get("counterparty_name"), ot.get("merchant_raw"), ot.get("description")
            )
            label = out_cp[:40] or "medical bill"
            out_note = f"Medical bill reimbursed by health insurance ({label}, {diff_days}d)"
            in_note = f"Health insurance reimbursement ({label}, {diff_days}d)"
            plan.items.append(
                ClassifyItemInput(
                    tx_id=UUID(oid),
                    allocations=[
                        AllocationInput(
                            amount=Decimal(str(ot["amount"])),
                            flow_type=FlowType.EXPENSE,
                            category_id=health_cat_id,
                            transfer_group_id=grp,
                            tags=["static_matcher", "pkv_reimbursement", "medical_expense"],
                            note=out_note,
                        )
                    ],
                )
            )
            plan.items.append(
                ClassifyItemInput(
                    tx_id=UUID(iid),
                    allocations=[
                        AllocationInput(
                            amount=Decimal(str(it["amount"])),
                            flow_type=FlowType.REFUND_OFFSET,
                            category_id=health_cat_id,
                            transfer_group_id=grp,
                            tags=["static_matcher", "pkv_reimbursement"],
                            note=in_note,
                        )
                    ],
                )
            )
            plan.stage_counts["refunds"] += 2
            if len(plan.samples_by_stage["refunds"]) < sample_limit:
                plan.samples_by_stage["refunds"].append(
                    _sample_entry(ot, reason=out_note, flow_type="expense")
                )

        # Pass C2 (Option 4A): Unambiguous 2-Bill PKV Reimbursement Sum
        # Matches 1 PKV inflow == exact sum of 2 unclassified medical bills within pkv_window_days
        for (aid, ccy), outs in ref_outs_by_acct.items():
            rem_pkv_ins = [
                it
                for it in ref_ins_by_acct.get((aid, ccy), [])
                if str(it["id"]) not in claimed_ids and _PKV_REIMBURSEMENT_RE.search(_full_text(it))
            ]
            if not rem_pkv_ins:
                continue
            rem_outs = [
                ot
                for ot in outs
                if str(ot["id"]) not in claimed_ids
                and not _PKV_EXCLUDE_OUTFLOW_RE.search(_full_text(ot))
            ]
            if len(rem_outs) < 2:
                continue
            for it in sorted(
                rem_pkv_ins, key=lambda x: (-abs(Decimal(str(x["amount"]))), str(x["id"]))
            ):
                iid = str(it["id"])
                if iid in claimed_ids:
                    continue
                i_amt = Decimal(str(it["amount"]))
                i_date = _effective_tx_date(it)
                elig_outs = [
                    ot
                    for ot in rem_outs
                    if str(ot["id"]) not in claimed_ids
                    and Decimal("0") < abs(Decimal(str(ot["amount"]))) < i_amt
                    and 0 <= (i_date - _effective_tx_date(ot)).days <= pkv_window_days
                ]
                if len(elig_outs) < 2:
                    continue
                valid_2bills: list[tuple[dict[str, Any], dict[str, Any]]] = []
                for idx1 in range(len(elig_outs)):
                    o1 = elig_outs[idx1]
                    a1 = abs(Decimal(str(o1["amount"])))
                    for idx2 in range(idx1 + 1, len(elig_outs)):
                        o2 = elig_outs[idx2]
                        if a1 + abs(Decimal(str(o2["amount"]))) == i_amt:
                            valid_2bills.append((o1, o2))
                if len(valid_2bills) != 1:
                    continue
                o1, o2 = valid_2bills[0]
                o1_id, o2_id = str(o1["id"]), str(o2["id"])
                if o1_id in claimed_ids or o2_id in claimed_ids:
                    continue
                claimed_ids.add(iid)
                claimed_ids.add(o1_id)
                claimed_ids.add(o2_id)
                grp = uuid4()
                in_note = f"Health insurance reimbursement (2-bill bundle, {i_amt:.2f} {ccy})"
                for ot in (o1, o2):
                    ocp, _ = extract_effective_counterparty(
                        ot.get("counterparty_name"), ot.get("merchant_raw"), ot.get("description")
                    )
                    plan.items.append(
                        ClassifyItemInput(
                            tx_id=UUID(str(ot["id"])),
                            allocations=[
                                AllocationInput(
                                    amount=Decimal(str(ot["amount"])),
                                    flow_type=FlowType.EXPENSE,
                                    category_id=health_cat_id,
                                    transfer_group_id=grp,
                                    tags=[
                                        "static_matcher",
                                        "pkv_reimbursement",
                                        "pkv_reimbursement_2bill",
                                        "medical_expense",
                                    ],
                                    note=(
                                        f"Medical bill reimbursed in 2-bill PKV bundle ({ocp[:38]})"
                                    ),
                                )
                            ],
                        )
                    )
                plan.items.append(
                    ClassifyItemInput(
                        tx_id=UUID(iid),
                        allocations=[
                            AllocationInput(
                                amount=i_amt,
                                flow_type=FlowType.REFUND_OFFSET,
                                category_id=health_cat_id,
                                transfer_group_id=grp,
                                tags=[
                                    "static_matcher",
                                    "pkv_reimbursement",
                                    "pkv_reimbursement_2bill",
                                ],
                                note=in_note,
                            )
                        ],
                    )
                )
                plan.stage_counts["refunds"] += 3
                if len(plan.samples_by_stage["refunds"]) < sample_limit:
                    plan.samples_by_stage["refunds"].append(
                        _sample_entry(it, reason=in_note, flow_type="refund_offset")
                    )

    # --- Stage 4.5: Deterministic Single-Item Amazon Receipt Classification ---
    if "amazon_evidence" in stages and evidence_by_tx_id:
        cats_map = category_ids_by_slug or {}
        for tx in unclassified_txs:
            tid = str(tx["id"])
            if tid in claimed_ids:
                continue
            amt = Decimal(str(tx["amount"]))
            if amt >= 0:
                continue
            if not _AMAZON_TX_RE.search(_full_text(tx)):
                continue
            emails = evidence_by_tx_id.get(tid)
            if not emails:
                continue
            extracted = _extract_single_amazon_item(tx, emails)
            if extracted is None:
                continue
            item_title, ev_keys, order_id = extracted
            cat_slug = _classify_amazon_item(item_title)
            if cat_slug is None:
                continue
            claimed_ids.add(tid)
            cat_uuid = cats_map.get(cat_slug)
            order_suffix = f" [{order_id}]" if order_id else ""
            note = f"Amazon receipt: {item_title[:110]}{order_suffix}"
            plan.items.append(
                ClassifyItemInput(
                    tx_id=UUID(tid),
                    allocations=[
                        AllocationInput(
                            amount=amt,
                            flow_type=FlowType.EXPENSE,
                            category_id=cat_uuid,
                            evidence_keys=ev_keys[:10],
                            tags=["static_matcher", "amazon_receipt"],
                            note=note,
                        )
                    ],
                )
            )
            plan.stage_counts["amazon_evidence"] += 1
            if len(plan.samples_by_stage["amazon_evidence"]) < sample_limit:
                plan.samples_by_stage["amazon_evidence"].append(
                    _sample_entry(tx, reason=f"{cat_slug}: {item_title[:55]}", flow_type="expense")
                )

    # --- Stage 5: Priority-Ordered Static Classification Rules ---
    rule_key_by_tx_id: dict[str, str] = {}
    if "rules" in stages and rules:
        compiled: list[
            tuple[
                dict[str, Any],
                re.Pattern[str] | None,
                re.Pattern[str] | None,
                re.Pattern[str] | None,
            ]
        ] = []
        for r in rules:
            if not r.get("enabled", True):
                continue
            cp_re = (
                re.compile(r["counterparty_regex"], re.IGNORECASE)
                if r.get("counterparty_regex")
                else None
            )
            desc_re = (
                re.compile(r["description_regex"], re.IGNORECASE)
                if r.get("description_regex")
                else None
            )
            full_re = (
                re.compile(r["full_text_regex"], re.IGNORECASE)
                if r.get("full_text_regex")
                else None
            )
            compiled.append((r, cp_re, desc_re, full_re))

        for tx in unclassified_txs:
            tid = str(tx["id"])
            if tid in claimed_ids:
                continue
            amt = Decimal(str(tx["amount"]))
            abs_amt = abs(amt)
            ccy = str(tx.get("currency") or "EUR").strip().upper()
            aid = str(tx["account_id"])
            acct = acct_by_id.get(aid, {})
            eff_cp, unwrapped = extract_effective_counterparty(
                tx.get("counterparty_name"), tx.get("merchant_raw"), tx.get("description")
            )
            raw_cp = f"{tx.get('counterparty_name') or ''} {tx.get('merchant_raw') or ''}".strip()
            cp_txt = f"{eff_cp} {raw_cp}".strip() if unwrapped else raw_cp
            desc_txt = str(tx.get("description") or "")
            raw_full = _full_text(tx)
            full_txt = f"{eff_cp} {raw_full}".strip() if unwrapped else raw_full

            for r, cp_re, desc_re, full_re in compiled:
                if r.get("account_id") and str(r["account_id"]) != aid:
                    continue
                if (
                    r.get("provider")
                    and str(acct.get("provider") or "").lower() != str(r["provider"]).lower()
                ):
                    continue
                if (
                    r.get("account_type")
                    and str(acct.get("account_type") or "").lower()
                    != str(r["account_type"]).lower()
                ):
                    continue
                r_dir = str(r.get("direction") or "any")
                if r_dir == "in" and amt <= 0:
                    continue
                if r_dir == "out" and amt >= 0:
                    continue
                if r.get("currency") and str(r["currency"]).strip().upper() != ccy:
                    continue
                if r.get("min_amount") is not None and abs_amt < Decimal(str(r["min_amount"])):
                    continue
                if r.get("max_amount") is not None and abs_amt > Decimal(str(r["max_amount"])):
                    continue
                if cp_re is not None and not cp_re.search(cp_txt):
                    continue
                if desc_re is not None and not desc_re.search(desc_txt):
                    continue
                if full_re is not None and not full_re.search(full_txt):
                    continue

                claimed_ids.add(tid)
                rule_key = f"{r['name']} ({r['slug']})"
                rule_key_by_tx_id[tid] = rule_key
                plan.rule_hit_counts[rule_key] = plan.rule_hit_counts.get(rule_key, 0) + 1
                plan.stage_counts["rules"] += 1
                cat_uuid = UUID(str(r["category_id"])) if r.get("category_id") else None
                tags = list(dict.fromkeys(["static_rule", *(r.get("tags") or [])]))
                plan.items.append(
                    ClassifyItemInput(
                        tx_id=UUID(tid),
                        allocations=[
                            AllocationInput(
                                amount=amt,
                                flow_type=FlowType(str(r["flow_type"])),
                                category_id=cat_uuid,
                                tags=tags,
                                note=r.get("note") or f"Rule: {r['name']}",
                            )
                        ],
                    )
                )
                if len(plan.samples_by_stage["rules"]) < sample_limit:
                    plan.samples_by_stage["rules"].append(
                        _sample_entry(
                            tx,
                            reason=f"Rule: {r['name']}",
                            flow_type=str(r["flow_type"]),
                        )
                    )
                break

    # --- Post-process when overwrite_agent=True: preserve trip_id & drop no-op overwrites ---
    if existing_agent_by_tx_id:
        tx_stage_by_id: dict[str, str] = {}
        for item in plan.items:
            a0 = item.allocations[0]
            tid = str(item.tx_id)
            alloc_tags = set(a0.tags)
            if (
                "internal_transfer" in alloc_tags
                or "card_settlement" in alloc_tags
                or "card_rollover" in alloc_tags
                or "card_settlement_untracked" in alloc_tags
                or "own_iban_untracked" in alloc_tags
            ):
                tx_stage_by_id[tid] = "transfers"
            elif "paypal_passthrough" in alloc_tags:
                tx_stage_by_id[tid] = "paypal_passthrough"
            elif "fx_wire" in alloc_tags:
                tx_stage_by_id[tid] = "fx_wires"
            elif "refund_pair" in alloc_tags or "pkv_reimbursement" in alloc_tags:
                tx_stage_by_id[tid] = "refunds"
            elif "amazon_receipt" in alloc_tags:
                tx_stage_by_id[tid] = "amazon_evidence"
            else:
                tx_stage_by_id[tid] = "rules"

        kept_items: list[ClassifyItemInput] = []
        dropped_ids: set[str] = set()
        replaces_label_by_id: dict[str, str] = {}

        for item in plan.items:
            tid = str(item.tx_id)
            prev = existing_agent_by_tx_id.get(tid)
            if prev is None:
                kept_items.append(item)
                continue

            alloc = item.allocations[0]
            # Preserve existing vacation trip_id when upgrading a spending/refund allocation
            if (
                prev.get("trip_id")
                and alloc.trip_id is None
                and alloc.flow_type in {FlowType.EXPENSE, FlowType.FEE_TAX, FlowType.REFUND_OFFSET}
            ):
                alloc.trip_id = UUID(str(prev["trip_id"]))

            # For single-tx (non-grouped) allocations, skip pure no-ops (same flow & category)
            prev_cat = str(prev["category_id"]) if prev.get("category_id") else None
            new_cat = str(alloc.category_id) if alloc.category_id else None
            prev_ev = bool(prev.get("has_evidence_keys"))
            new_ev = bool(alloc.evidence_keys)
            is_noop = (
                alloc.transfer_group_id is None
                and int(prev.get("alloc_count") or 1) == 1
                and str(prev.get("flow_type") or "") == alloc.flow_type.value
                and prev_cat == new_cat
                and not (new_ev and not prev_ev)
            )
            # Preserve vacation-specific subcategories (e.g. Vacation -> Food & Dining) when
            # a generic everyday expense rule tries to overwrite them; still allow structural
            # corrections (transfers, PayPal dedup, refunds).
            prev_slug = str(prev.get("category_slug") or "").lower()
            is_protected_vacation_expense = (
                alloc.transfer_group_id is None
                and bool(prev.get("trip_id"))
                and prev_slug.startswith("vacation")
                and alloc.flow_type == FlowType.EXPENSE
            )
            if is_noop or is_protected_vacation_expense:
                dropped_ids.add(tid)
                st = tx_stage_by_id.get(tid)
                if st and plan.stage_counts.get(st, 0) > 0:
                    plan.stage_counts[st] -= 1
                rk = rule_key_by_tx_id.get(tid)
                if rk and rk in plan.rule_hit_counts:
                    plan.rule_hit_counts[rk] -= 1
                    if plan.rule_hit_counts[rk] <= 0:
                        del plan.rule_hit_counts[rk]
                continue

            plan.overwritten_agent_count += 1
            replaces_label_by_id[tid] = str(
                prev.get("category_label") or prev.get("flow_type") or "LLM"
            )
            kept_items.append(item)

        plan.items = kept_items
        for st_name, samps in plan.samples_by_stage.items():
            updated_samps: list[dict[str, Any]] = []
            for s in samps:
                sid = str(s["tx_id"])
                if sid in dropped_ids:
                    continue
                if sid in replaces_label_by_id:
                    s = {
                        **s,
                        "replaces_agent": replaces_label_by_id[sid],
                        "reason": f"[Replaces LLM: {replaces_label_by_id[sid]}] {s['reason']}",
                    }
                updated_samps.append(s)
            plan.samples_by_stage[st_name] = updated_samps

    return plan


_HOLDER_TOKEN_STOP = frozenset(
    {
        "bank",
        "giro",
        "konto",
        "girokonto",
        "visa",
        "karte",
        "kreditkarte",
        "comdirect",
        "dkb",
        "trade",
        "republic",
        "consorsbank",
        "flatex",
        "paypal",
        "oder",
        "und",
        "herr",
        "frau",
        "iban",
        "end",
        "ref",
        "nicht",
        "angegeben",
        "uebertrag",
        "übertrag",
        "umbuchung",
        "ausgleich",
        "kontoaufloesung",
        "kontoauflösung",
        "kontoschliessung",
        "kontoschließung",
        "gmbh",
        "ag",
        "einzug",
        "fuer",
        "für",
        "vom",
        "auszahlung",
        "einzahlung",
    }
)
_LOAN_DESC_RE = re.compile(r"\b(?:tilg|zins\s+\d|darlehen|hypothek)\b", re.IGNORECASE)


def _holder_name_tokens(text: str | None) -> list[str]:
    return [
        w for w in re.findall(r"[a-zäöüß]{3,}", (text or "").lower()) if w not in _HOLDER_TOKEN_STOP
    ]


def _is_valid_iban(iban: str) -> bool:
    if not re.match(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$", iban):
        return False
    # German IBANs are strictly 22 characters (DE + 2 check + 8 BLZ + 10 Kto)
    return not (iban.startswith("DE") and len(iban) != 22)


def suggest_untracked_own_ibans(
    *,
    holder_seed_names: list[str],
    unclassified_iban_groups: list[dict[str, Any]],
    known_ibans: set[str],
    bank_resolver: Callable[[str], str] | None = None,
    limit: int = 12,
) -> list[dict[str, Any]]:
    """Suggest unregistered own/household IBANs from unclassified transactions.

    Pure, deterministic helper: learns the account holder's name tokens from already-confirmed
    internal transfers / tracked-IBAN counterparties (zero hardcoded names), then ranks unknown
    counterparty IBANs whose counterparty name matches the holder or household surname.
    """
    tok_counts: Counter[str] = Counter()
    for name in holder_seed_names:
        for tok in set(_holder_name_tokens(name)):
            tok_counts[tok] += 1
    if not tok_counts:
        return []
    min_freq = max(2, int(len(holder_seed_names) * 0.15))
    holder_tokens = {t for t, c in tok_counts.items() if c >= min_freq}
    if not holder_tokens:
        # Small dataset bootstrap: take top 2 tokens
        holder_tokens = {t for t, _ in tok_counts.most_common(2)}

    norm_known = {_norm_iban(i) for i in known_ibans if i}
    suggestions: list[dict[str, Any]] = []

    for grp in unclassified_iban_groups:
        iban = _norm_iban(grp.get("iban"))
        if not iban or iban in norm_known or not _is_valid_iban(iban):
            continue
        n_tx = int(grp.get("tx_count") or 0)
        gross = Decimal(str(grp.get("gross_amount") or "0"))
        if n_tx < 2 and gross < Decimal("100"):
            continue
        descs = [str(d or "") for d in (grp.get("sample_descriptions") or ())]
        if any(_LOAN_DESC_RE.search(d) for d in descs[:5]):
            continue
        cps = [str(c or "") for c in (grp.get("counterparty_names") or ()) if c]
        if not cps:
            continue

        full_matches = 0
        surname_matches = 0
        for cp in cps:
            toks = set(_holder_name_tokens(cp))
            overlap = toks & holder_tokens
            if len(overlap) >= 2:
                full_matches += 1
            elif len(overlap) == 1 and len(toks) <= 3:
                surname_matches += 1

        if full_matches > 0:
            match_tier = "own_exact"
        elif surname_matches > 0 and (n_tx >= 3 or gross >= Decimal("1000")):
            match_tier = "household_surname"
        else:
            continue

        bank = bank_resolver(iban) if bank_resolver is not None else ""
        last4 = iban[-4:]
        if match_tier == "household_surname":
            # Use the distinct person's name + bank for household suggestions
            clean_cp = re.sub(r"\s+", " ", cps[0]).strip().title()[:32]
            suggested_alias = f"{clean_cp} ({bank or last4})"
        elif bank:
            suggested_alias = f"{bank} ({last4})"
        else:
            suggested_alias = f"Own Account ({last4})"

        suggestions.append(
            {
                "iban": iban,
                "iban_masked": f"{iban[:6]}…{last4}",
                "bank_name": bank,
                "suggested_alias": suggested_alias,
                "match_tier": match_tier,
                "tx_count": n_tx,
                "gross_amount": str(gross.quantize(Decimal("0.01"))),
                "first_date": str(grp.get("first_date") or ""),
                "last_date": str(grp.get("last_date") or ""),
                "sample_counterparty": cps[0][:40],
                "sample_description": (descs[0] if descs else "")[:65],
            }
        )

    suggestions.sort(
        key=lambda s: (
            0 if s["match_tier"] == "own_exact" else 1,
            -Decimal(s["gross_amount"]),
            -int(s["tx_count"]),
        )
    )
    return suggestions[:limit]
