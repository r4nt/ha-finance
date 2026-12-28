"""Deterministic static classification pipeline: transfers, PayPal pass-throughs, FX wires & rules.

All matching is pure, deterministic, dry-runnable, and commits through the standard audited
classification batch path so every static run supports one-click rollback.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal
from typing import Any
from uuid import UUID, uuid4

from app.domain.models import (
    AllocationInput,
    ClassifyItemInput,
    FlowType,
    StaticStage,
)

FxLookup = Callable[[str, date], tuple[Decimal, date]]

_TRANSFER_CUE_RE = re.compile(
    r"(?:uebertrag|übertrag|umbuchung|eigenuebertrag|eigenübertrag|"
    r"kreditkartenabrechnung|visa[\-\s]?abrechnung|abrechnung\s+visa|visa[\-\s]?karte|"
    r"verrechnungskonto|tagesgeld|einzahlung|auszahlung|einlage|clearing|"
    r"paypal|trade\s*republic|comdirect|dkb\b|deutsche\s+kreditbank|"
    r"girokonto|kontoausgleich|ausgleich\s+visa|abbuchung\s+vom\s+girokonto)",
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
            r"\bkauforder\b|\bverkaufsorder\b|\bwertpapiere\b)"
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
]


@dataclass
class StaticMatchPlan:
    items: list[ClassifyItemInput] = field(default_factory=list)
    stage_counts: dict[str, int] = field(default_factory=dict)
    rule_hit_counts: dict[str, int] = field(default_factory=dict)
    samples_by_stage: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    total_unclassified_scanned: int = 0

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "total_unclassified_scanned": self.total_unclassified_scanned,
            "matched_transactions": len(self.items),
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


def _pair_has_transfer_signal(
    out_tx: dict[str, Any],
    in_tx: dict[str, Any],
    out_acct: dict[str, Any],
    in_acct: dict[str, Any],
) -> bool:
    # 1. Credit card settlement (Girokonto <-> Visa/Mastercard) is always deterministic
    if (
        out_acct.get("account_type") == "credit_card"
        or in_acct.get("account_type") == "credit_card"
    ):
        return True
    # 2. Exact counterparty IBAN matches the other tracked account's external_id
    out_iban = _norm_iban(out_tx.get("counterparty_iban"))
    in_iban = _norm_iban(in_tx.get("counterparty_iban"))
    out_ext = _norm_iban(out_acct.get("external_id"))
    in_ext = _norm_iban(in_acct.get("external_id"))
    if (len(in_ext) >= 15 and out_iban == in_ext) or (len(out_ext) >= 15 and in_iban == out_ext):
        return True
    # 3. Self-transfer signature: both legs carry the same counterparty name (account holder)
    cp_out = re.sub(r"[^a-z0-9]+", " ", str(out_tx.get("counterparty_name") or "").lower()).strip()
    cp_in = re.sub(r"[^a-z0-9]+", " ", str(in_tx.get("counterparty_name") or "").lower()).strip()
    if len(cp_out) >= 5 and len(cp_in) >= 5:
        if cp_out == cp_in or cp_out in cp_in or cp_in in cp_out:
            return True
        toks_out = {w for w in cp_out.split() if len(w) >= 3}
        toks_in = {w for w in cp_in.split() if len(w) >= 3}
        if len(toks_out & toks_in) >= 2:
            return True
    # 4. Own-transfer cue or the partner institution name appears on either leg
    txt = f"{_full_text(out_tx)} {_full_text(in_tx)}"
    if _TRANSFER_CUE_RE.search(txt):
        return True
    for inst in (out_acct.get("institution_name"), in_acct.get("institution_name")):
        clean_inst = str(inst or "").strip()
        if len(clean_inst) >= 3 and clean_inst.lower() in txt.lower():
            return True
    return False


def build_static_match_plan(
    *,
    unclassified_txs: list[dict[str, Any]],
    all_paypal_outflows: list[dict[str, Any]],
    accounts: list[dict[str, Any]],
    rules: list[dict[str, Any]],
    stages: list[StaticStage],
    days_window: int = 5,
    fx_lookup: FxLookup | None = None,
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
                pair_max_sec = (days_window + 3) * 86400 if is_card_pair else max_delta_sec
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

    # --- Stage 2: PayPal Pass-Through Bank Funding Deduplication ---
    if "paypal_passthrough" in stages and paypal_acct_ids:
        pp_by_key: dict[tuple[str, Decimal], list[dict[str, Any]]] = {}
        for pt in all_paypal_outflows:
            p_amt = Decimal(str(pt["amount"]))
            if p_amt < 0 and str(pt["account_id"]) in paypal_acct_ids:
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
            if b_amt >= 0:
                continue
            b_full = _full_text(bt)
            has_pp_mention = bool(_PAYPAL_RE.search(b_full))
            is_cc = b_acct.get("account_type") == "credit_card"
            if not has_pp_mention and not is_cc:
                continue
            b_ccy = str(bt.get("currency") or "EUR").strip().upper()
            b_eff_d = _effective_tx_date(bt)
            b_toks = {
                w
                for w in re.findall(r"[a-z0-9]{4,}", b_full.lower())
                if w not in {"paypal", "europe", "sarl", "visa", "debitkartenumsatz", "lastschrift"}
            }
            for pt in pp_by_key.get((b_ccy, b_amt), []):
                p_eff_d = _effective_tx_date(pt)
                diff_days = (b_eff_d - p_eff_d).days
                p_toks = {
                    w
                    for w in re.findall(r"[a-z0-9]{4,}", _full_text(pt).lower())
                    if w not in {"paypal", "gmbh", "limited", "payments", "deutsche"}
                }
                token_overlap = bool(b_toks & p_toks)
                if has_pp_mention:
                    if not (-1 <= diff_days <= days_window + 1):
                        continue
                else:
                    # Credit card funding leg without 'PAYPAL' text: require tight +-3d window AND
                    # explicit merchant token overlap (e.g. Visa 'LUFTHANSA' <-> PayPal 'Lufthansa')
                    if not (-3 <= diff_days <= 3 and token_overlap):
                        continue
                mismatch_rank = 0 if token_overlap else 1
                pp_candidates.append((mismatch_rank, float(abs(diff_days)), bt, pt))

        pp_candidates.sort(key=lambda c: (c[0], c[1], str(c[2]["id"])))
        used_pp_ids: set[str] = set()
        for _, _, bt, pt in pp_candidates:
            bid, pid = str(bt["id"]), str(pt["id"])
            if bid in claimed_ids or pid in used_pp_ids:
                continue
            claimed_ids.add(bid)
            used_pp_ids.add(pid)
            pp_merchant = str(pt.get("counterparty_name") or pt.get("description") or "PayPal")[:50]
            note = f"PayPal pass-through funding for {pp_merchant} (tracked on PayPal account)"
            plan.items.append(
                ClassifyItemInput(
                    tx_id=UUID(bid),
                    allocations=[
                        AllocationInput(
                            amount=Decimal(str(bt["amount"])),
                            flow_type=FlowType.TRANSFER_INTERNAL,
                            counterparty_account_id=UUID(str(pt["account_id"])),
                            tags=["static_matcher", "paypal_passthrough"],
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
        wire_outs = [
            t
            for t in unclassified_txs
            if str(t["id"]) not in claimed_ids
            and Decimal(str(t["amount"])) < 0
            and str(t.get("currency") or "EUR").strip().upper() != "EUR"
            and (
                acct_by_id.get(str(t["account_id"]), {}).get("account_type") == "brokerage"
                or _WIRE_OUT_RE.search(_full_text(t))
            )
        ]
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

    # --- Stage 4: Priority-Ordered Static Classification Rules ---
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
            cp_txt = f"{tx.get('counterparty_name') or ''} {tx.get('merchant_raw') or ''}".strip()
            desc_txt = str(tx.get("description") or "")
            full_txt = _full_text(tx)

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

    return plan
