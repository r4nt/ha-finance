"""Deterministic German FIFO stock & capital-gains ledger (§ 20 Abs. 4 Satz 1 & 7 EStG).

Implements strict per-(account, security) FIFO lot matching with official central-bank FX
separate-date conversion (Method a — getrennte Umrechnung):
- Cost basis converted to EUR at acquisition/vest date official ECB/Bundesbank FX rate.
- Sale proceeds and selling fees converted to EUR at sale date official ECB/Bundesbank FX rate.
- Also reports the Method (b) difference (`fx_effect_eur`) for transparency and tax-audit clarity.
- Handles same-day option `Exercise and Sell` events without disturbing RSU FIFO lots.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

FxLookup = Callable[[str, date], tuple[Decimal, date]]

_GENERIC_SECURITY_NAMES: frozenset[str] = frozenset(
    {
        "rs",
        "rsu",
        "restricted stock",
        "share sale",
        "sale",
        "option exercise",
        "exercise and sell",
        "credit",
        "debit",
        "dividend",
        "deposit",
        "transfer",
        "inhaber-anteile",
        "registered shares",
        "registered shares o.n.",
        "reg. shares usd (acc) o.n.",
        "namens-aktien o.n.",
        "inhaber-aktien o.n.",
        "unknown",
    }
)
_ACTION_PREFIX_RE = re.compile(
    r"^\s*(?:\d+\s+)?(?:ausbuchung|einbuchung|wertpapierkauf|wertpapierverkauf)\s+",
    re.IGNORECASE,
)
_GENERIC_SHARE_CLASS_RE = re.compile(
    r"^(?:reg(?:istered)?\.?\s+shares|inhaber-?(?:anteile|aktien)|namens-?aktien)\b",
    re.IGNORECASE,
)

# Public BlackRock/iShares Clearstream Frankfurt Global Bearer Certificate ("DZ") -> Irish ICSD
# 1:1 tax-neutral ISIN migrations (2014-2017). Normalizing legacy DE000... DZ certificates to their
# surviving IE00... ISIN keeps FIFO acquisition lots intact across the migration without fake sales.
_CLEARSTREAM_DZ_TO_ICSD_ISIN: dict[str, str] = {
    "DE0002643889": "IE0031442068",  # iShares Core S&P 500 UCITS ETF USD (Dist)
    "DE000A0LGQB6": "IE00B1FZS798",  # iShares $ Treasury Bond 7-10yr UCITS ETF USD (Dist)
    "DE000A0YBR46": "IE00B4L5YC18",  # iShares MSCI EM UCITS ETF USD (Acc)
    "DE000A0YEEZ9": "IE00B4L60045",  # iShares EUR Corp Bond 1-5yr UCITS ETF EUR (Dist)
    "DE000A0HGV04": "IE00B0M62Q58",  # iShares MSCI World UCITS ETF USD (Dist)
    "DE000A0RPWH8": "IE00B4L5Y983",  # iShares Core MSCI World UCITS ETF USD (Acc)
    "DE000A0YEDG7": "IE00B5BMR087",  # iShares Core S&P 500 UCITS ETF USD (Acc)
    "DE000A0YEDL7": "IE00B53SZB19",  # iShares Nasdaq 100 UCITS ETF USD (Acc)
}


def canonical_security_key(raw: str | None) -> str:
    """Normalize security identifier, collapsing legacy Clearstream DE-DZ ISINs into ICSD ISINs."""
    key = (raw or "").strip().upper()
    if not key:
        return "UNKNOWN"
    return _CLEARSTREAM_DZ_TO_ICSD_ISIN.get(key, key)


def pick_best_security_name(security_key: str, candidates: list[str]) -> str:
    """Choose the cleanest human-readable instrument name, rejecting action/share-class noise."""
    cleaned: list[str] = []
    for raw in candidates:
        txt = _ACTION_PREFIX_RE.sub("", (raw or "").strip()).strip()
        if not txt:
            continue
        low = txt.lower()
        if low in _GENERIC_SECURITY_NAMES or _GENERIC_SHARE_CLASS_RE.match(txt):
            continue
        if low == security_key.strip().lower():
            continue
        cleaned.append(txt)
    if not cleaned:
        return security_key
    return max(cleaned, key=len)


_Q2 = Decimal("0.01")
_Q4 = Decimal("0.0001")
_Q6 = Decimal("0.000001")
_Q8 = Decimal("0.00000001")


def _r2(val: Decimal) -> Decimal:
    return val.quantize(_Q2, rounding=ROUND_HALF_UP)


def _r4(val: Decimal) -> Decimal:
    return val.quantize(_Q4, rounding=ROUND_HALF_UP)


def _r6(val: Decimal) -> Decimal:
    return val.quantize(_Q6, rounding=ROUND_HALF_UP)


def _r8(val: Decimal) -> Decimal:
    return val.quantize(_Q8, rounding=ROUND_HALF_UP)


def _to_dec(val: Any) -> Decimal | None:
    if val is None or val == "":
        return None
    if isinstance(val, Decimal):
        return val
    return Decimal(str(val))


@dataclass
class FifoLot:
    event_id: str
    acquired_date: date
    original_qty: Decimal
    remaining_qty: Decimal
    unit_cost_native: Decimal  # includes pro-rata buy fees in native currency
    currency: str
    acq_fx_rate: Decimal  # 1 EUR = X native
    acq_fx_date: date
    award_id: str | None = None

    @property
    def unit_cost_eur(self) -> Decimal:
        return self.unit_cost_native / self.acq_fx_rate


@dataclass
class ConsumedLotSlice:
    lot_date: date
    qty: Decimal
    unit_cost_native: Decimal
    cost_native: Decimal
    acq_fx_rate: Decimal
    acq_fx_date: date
    cost_eur: Decimal
    proceeds_native: Decimal
    fees_native: Decimal
    proceeds_eur: Decimal
    fees_eur: Decimal
    gain_loss_eur: Decimal
    gain_loss_method_b_eur: Decimal
    fx_effect_eur: Decimal
    award_id: str | None = None


@dataclass
class LedgerEntry:
    event_id: str
    account_id: str
    account_alias: str
    provider: str
    security_key: str
    security_name: str
    trade_date: date
    tax_year: int
    kind: str  # "acquire" | "sell" | "exercise_and_sell" | "split"
    event_type: str
    currency: str
    quantity: Decimal
    unit_price_native: Decimal | None
    gross_native: Decimal | None
    fees_native: Decimal
    net_native: Decimal | None
    fx_rate: Decimal
    fx_date: date
    gross_eur: Decimal | None
    fees_eur: Decimal
    cost_basis_eur: Decimal | None
    gain_loss_eur: Decimal | None
    gain_loss_method_b_eur: Decimal | None
    fx_effect_eur: Decimal | None
    running_qty: Decimal
    unmatched_qty: Decimal = Decimal("0")
    consumed_lots: list[ConsumedLotSlice] = field(default_factory=list)
    source_doc_key: str | None = None
    note: str = ""


@dataclass
class OpenPositionSummary:
    account_id: str
    account_alias: str
    provider: str
    security_key: str
    security_name: str
    currency: str
    open_qty: Decimal
    open_lot_count: int
    oldest_lot_date: date | None
    newest_lot_date: date | None
    cost_basis_native: Decimal
    cost_basis_eur: Decimal
    avg_cost_native: Decimal | None
    avg_cost_eur: Decimal | None
    broker_qty: Decimal | None = None
    qty_diff: Decimal | None = None
    reconciled: bool | None = None
    broker_market_value: Decimal | None = None
    broker_captured_at: str | None = None


@dataclass
class AnnualFifoSummary:
    tax_year: int
    account_id: str
    account_alias: str
    provider: str
    security_key: str
    security_name: str
    currency: str
    sale_count: int
    qty_sold: Decimal
    proceeds_eur: Decimal
    fees_eur: Decimal
    cost_basis_eur: Decimal
    gain_loss_eur: Decimal
    gain_loss_method_b_eur: Decimal
    fx_effect_eur: Decimal
    unmatched_qty: Decimal


@dataclass
class IncomeTaxEntry:
    event_id: str
    account_id: str
    account_alias: str
    provider: str
    institution_country: str
    trade_date: date
    tax_year: int
    event_type: str  # dividend | distribution | interest | vorabpauschale | tax_adjustment
    security_key: str
    security_name: str
    currency: str
    gross_native: Decimal
    fx_rate: Decimal
    fx_date: date
    gross_eur: Decimal
    foreign_wht_native: Decimal
    foreign_wht_eur: Decimal
    german_tax_eur: Decimal
    source_doc_key: str | None = None


@dataclass
class AnnualKapSummary:
    tax_year: int
    account_id: str
    account_alias: str
    provider: str
    institution_country: str
    is_foreign: bool
    sale_count: int
    stock_gains_eur: Decimal  # Anlage KAP Zeile 20 (positive stock gains)
    stock_losses_eur: Decimal  # Anlage KAP Zeile 23 (magnitude of stock losses)
    net_stock_gain_eur: Decimal
    dividends_eur: Decimal
    interest_eur: Decimal
    vorabpauschale_eur: Decimal
    total_capital_income_eur: Decimal  # Anlage KAP Zeile 19 (foreign) / Zeile 7 (DE)
    foreign_withholding_tax_eur: Decimal  # Anlage KAP Zeile 41
    german_tax_withheld_eur: Decimal
    fx_effect_eur: Decimal
    unmatched_qty: Decimal


@dataclass
class DepotTransferCandidate:
    source_account_id: str
    source_alias: str
    source_provider: str
    target_account_id: str
    target_alias: str
    target_provider: str
    suggested_date: date
    matched_securities: list[str]
    total_source_open_count: int
    total_cost_basis_eur: Decimal


@dataclass
class FifoLedgerReport:
    entries: list[LedgerEntry]
    open_positions: list[OpenPositionSummary]
    annual_summary: list[AnnualFifoSummary]
    annual_totals_eur: list[dict[str, Any]]
    warnings: list[str]
    income_entries: list[IncomeTaxEntry] = field(default_factory=list)
    kap_summary: list[AnnualKapSummary] = field(default_factory=list)
    depot_transfer_candidates: list[DepotTransferCandidate] = field(default_factory=list)


def _event_sort_rank(event_type: str, raw_action: str) -> int:
    if event_type == "split":
        return 0
    if event_type == "buy":
        return 1
    if event_type == "transfer_out":
        return 2
    if event_type == "transfer_in":
        return 3
    if raw_action.lower() == "exercise and sell":
        return 4
    return 5


def _pair_depot_transfers(
    sec_events: list[tuple[int, dict[str, Any]]],
) -> tuple[dict[int, tuple[int, str]], dict[int, tuple[int, str]], dict[int, date]]:
    """Pair cross-account (transfer_out, transfer_in) events for the same security & quantity."""
    outs: list[tuple[int, dict[str, Any], Decimal]] = []
    ins: list[tuple[int, dict[str, Any], Decimal]] = []
    for idx, ev in sec_events:
        qty = _to_dec(ev.get("quantity"))
        if qty is None or qty <= 0:
            continue
        et = str(ev.get("event_type") or "")
        if et == "transfer_out":
            outs.append((idx, ev, qty))
        elif et == "transfer_in":
            # Exclude paid/FMV RSU vests (which carry gross_amount/unit_price > 0)
            gross = _to_dec(ev.get("gross_amount"))
            upx = _to_dec(ev.get("unit_price"))
            raw_v = ev.get("raw_payload")
            raw_p: dict[str, Any] = raw_v if isinstance(raw_v, dict) else {}
            is_dt = raw_p.get("transfer_kind") == "depot_transfer" or (
                (gross is None or gross == 0) and (upx is None or upx == 0)
            )
            if is_dt:
                ins.append((idx, ev, qty))

    candidates: list[tuple[int, int, int, int]] = []  # (abs_days, diff_days, out_idx, in_idx)
    for o_idx, o_ev, o_qty in outs:
        o_acct = str(o_ev["account_id"])
        o_dt: date = o_ev["trade_date"]
        for i_idx, i_ev, i_qty in ins:
            if str(i_ev["account_id"]) == o_acct:
                continue
            if abs(o_qty - i_qty) > Decimal("0.0001"):
                continue
            diff = (i_ev["trade_date"] - o_dt).days
            if -2 <= diff <= 25:
                candidates.append((abs(diff), diff, o_idx, i_idx))

    candidates.sort()
    ev_by_idx = dict(sec_events)
    used_out: set[int] = set()
    used_in: set[int] = set()
    paired_out_to_in: dict[int, tuple[int, str]] = {}
    paired_in_to_out: dict[int, tuple[int, str]] = {}
    effective_sort_date: dict[int, date] = {}

    for _, _, o_idx, i_idx in candidates:
        if o_idx in used_out or i_idx in used_in:
            continue
        used_out.add(o_idx)
        used_in.add(i_idx)
        o_ev, i_ev = ev_by_idx[o_idx], ev_by_idx[i_idx]
        o_alias = str(o_ev.get("account_alias") or o_ev["account_id"])
        i_alias = str(i_ev.get("account_alias") or i_ev["account_id"])
        paired_out_to_in[o_idx] = (i_idx, i_alias)
        paired_in_to_out[i_idx] = (o_idx, o_alias)
        # Ensure transfer_out always executes before its paired transfer_in even if -1/-2d shifted
        if i_ev["trade_date"] < o_ev["trade_date"]:
            effective_sort_date[i_idx] = o_ev["trade_date"]

    return paired_out_to_in, paired_in_to_out, effective_sort_date


def compute_fifo_ledger(
    events: list[dict[str, Any]],
    *,
    fx_lookup: FxLookup,
    latest_positions: list[dict[str, Any]] | None = None,
    income_events: list[dict[str, Any]] | None = None,
) -> FifoLedgerReport:
    """Compute a complete German FIFO running ledger with tax-neutral Depotübertrag carry-over."""
    # Group by security_key across accounts so cross-account Depotüberträge carry original lots
    grouped_by_sec: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    for idx, ev in enumerate(events):
        ev_type = str(ev.get("event_type") or "")
        if ev_type not in {"buy", "sell", "transfer_in", "transfer_out", "split"}:
            continue
        sec_key = canonical_security_key(
            str(ev.get("isin") or ev.get("ticker") or ev.get("name") or "UNKNOWN")
        )
        grouped_by_sec.setdefault(sec_key, []).append((idx, ev))

    all_entries: list[LedgerEntry] = []
    open_positions: list[OpenPositionSummary] = []
    annual_buckets: dict[tuple[int, str, str], dict[str, Any]] = {}
    acct_country: dict[str, str] = {}
    acct_meta: dict[str, tuple[str, str, str]] = {}  # acct_id -> (alias, provider, country)
    warnings: list[str] = []

    for ev in events:
        aid = str(ev["account_id"])
        ctry = str(ev.get("institution_country") or "").strip().upper()
        if not ctry:
            ctry = "US" if str(ev.get("provider") or "") == "schwab" else "DE"
        acct_country[aid] = ctry
        acct_meta[aid] = (str(ev.get("account_alias") or aid), str(ev.get("provider") or ""), ctry)

    for sec_key, sec_indexed in sorted(grouped_by_sec.items()):
        paired_out_to_in, paired_in_to_out, eff_sort_dt = _pair_depot_transfers(sec_indexed)
        sec_indexed.sort(
            key=lambda item: (
                eff_sort_dt.get(item[0], item[1]["trade_date"]),
                _event_sort_rank(
                    str(item[1].get("event_type") or ""),
                    str((item[1].get("raw_payload") or {}).get("Action") or ""),
                ),
                str(item[1]["account_id"]),
                str(item[1].get("id") or ""),
            )
        )

        lots_by_acct: dict[str, deque[FifoLot]] = {}
        running_by_acct: dict[str, Decimal] = {}
        last_ccy_by_acct: dict[str, str] = {}
        acct_info_by_id: dict[str, tuple[str, str]] = {}
        in_transit_lots: dict[int, list[FifoLot]] = {}
        sec_name = pick_best_security_name(
            sec_key, [str(e.get("name") or "") for _, e in sec_indexed]
        )

        for ev_idx, ev in sec_indexed:
            acct_id = str(ev["account_id"])
            acct_alias = str(ev.get("account_alias") or acct_id)
            provider = str(ev.get("provider") or "")
            acct_info_by_id[acct_id] = (acct_alias, provider)
            lots = lots_by_acct.setdefault(acct_id, deque())
            running_qty = running_by_acct.get(acct_id, Decimal("0"))

            ev_id = str(ev.get("id") or "")
            ev_type = str(ev.get("event_type") or "")
            trade_dt: date = ev["trade_date"]
            ccy = str(ev.get("settlement_currency") or ev.get("trade_currency") or "EUR").upper()
            last_ccy_by_acct[acct_id] = ccy
            raw_p = ev.get("raw_payload")
            raw_payload: dict[str, Any] = raw_p if isinstance(raw_p, dict) else {}
            raw_action = str(raw_payload.get("Action") or "")
            qty = _to_dec(ev.get("quantity"))
            unit_px = _to_dec(ev.get("unit_price"))
            gross_amt = _to_dec(ev.get("gross_amount"))
            net_amt = _to_dec(ev.get("net_amount"))
            fees_amt = abs(_to_dec(ev.get("fees")) or Decimal("0"))
            doc_key = str(ev.get("source_doc_key")) if ev.get("source_doc_key") else None

            if qty is None or qty <= 0:
                warnings.append(
                    f"{acct_alias} / {sec_key} ({trade_dt.isoformat()} {ev_type}): "
                    "skipped in FIFO share ledger because quantity is missing"
                )
                continue

            fx_rate, fx_date = fx_lookup(ccy, trade_dt)

            # 0a. Tax-neutral Depotübertrag OUT (moves FIFO lots without realizing gain/loss)
            is_depot_out = ev_type == "transfer_out" and (
                ev_idx in paired_out_to_in
                or raw_payload.get("transfer_kind") == "depot_transfer"
                or ((gross_amt is None or gross_amt == 0) and (unit_px is None or unit_px == 0))
            )
            if is_depot_out:
                rem = qty
                carried: list[FifoLot] = []
                carried_cost_eur = Decimal("0")
                while rem > Decimal("0") and lots:
                    lot = lots[0]
                    take = min(lot.remaining_qty, rem)
                    carried.append(
                        FifoLot(
                            event_id=lot.event_id,
                            acquired_date=lot.acquired_date,
                            original_qty=take,
                            remaining_qty=take,
                            unit_cost_native=lot.unit_cost_native,
                            currency=lot.currency,
                            acq_fx_rate=lot.acq_fx_rate,
                            acq_fx_date=lot.acq_fx_date,
                            award_id=lot.award_id,
                        )
                    )
                    carried_cost_eur += (take * lot.unit_cost_native) / lot.acq_fx_rate
                    lot.remaining_qty -= take
                    rem -= take
                    if lot.remaining_qty <= Decimal("0.000000005"):
                        lots.popleft()

                running_qty = sum((lot.remaining_qty for lot in lots), Decimal("0"))
                running_by_acct[acct_id] = running_qty
                paired_target = paired_out_to_in.get(ev_idx)
                if paired_target is not None:
                    in_idx, dst_alias = paired_target
                    in_transit_lots[in_idx] = carried
                    note = (
                        f"Tax-neutral Depotübertrag → {dst_alias} "
                        f"({len(carried)} FIFO lot(s) carried over)"
                        if carried
                        else f"Tax-neutral Depotübertrag → {dst_alias} "
                        "(prior buy lots predate ledger history)"
                    )
                else:
                    note = (
                        f"Tax-neutral Depotübertrag out ({len(carried)} FIFO lot(s) transferred)"
                        if carried
                        else "Tax-neutral Depotübertrag out (destination untracked)"
                    )
                missing_out_qty = max(Decimal("0"), rem)
                all_entries.append(
                    LedgerEntry(
                        event_id=ev_id,
                        account_id=acct_id,
                        account_alias=acct_alias,
                        provider=provider,
                        security_key=sec_key,
                        security_name=sec_name,
                        trade_date=trade_dt,
                        tax_year=trade_dt.year,
                        kind="transfer_out",
                        event_type=ev_type,
                        currency=ccy,
                        quantity=_r8(qty),
                        unit_price_native=None,
                        gross_native=None,
                        fees_native=Decimal("0"),
                        net_native=Decimal("0.00"),
                        fx_rate=fx_rate,
                        fx_date=fx_date,
                        gross_eur=None,
                        fees_eur=Decimal("0.00"),
                        cost_basis_eur=_r2(carried_cost_eur) if carried else None,
                        gain_loss_eur=None,
                        gain_loss_method_b_eur=None,
                        fx_effect_eur=None,
                        running_qty=_r8(running_qty),
                        unmatched_qty=_r8(missing_out_qty),
                        source_doc_key=doc_key,
                        note=note,
                    )
                )
                continue

            # 0b. Tax-neutral Depotübertrag IN (receives original FIFO lots from sending account)
            is_depot_in = ev_type == "transfer_in" and (
                ev_idx in paired_in_to_out or raw_payload.get("transfer_kind") == "depot_transfer"
            )
            if is_depot_in:
                carried = in_transit_lots.pop(ev_idx, [])
                carried_qty = sum((lot.remaining_qty for lot in carried), Decimal("0"))
                carried_cost_eur = sum(
                    (
                        (lot.remaining_qty * lot.unit_cost_native) / lot.acq_fx_rate
                        for lot in carried
                    ),
                    Decimal("0"),
                )
                if carried:
                    merged_lots = sorted(
                        [*lots, *carried], key=lambda lt: (lt.acquired_date, lt.event_id)
                    )
                    lots.clear()
                    lots.extend(merged_lots)
                running_qty = sum((lot.remaining_qty for lot in lots), Decimal("0"))
                running_by_acct[acct_id] = running_qty

                missing_basis_qty = qty - carried_qty
                paired_src = paired_in_to_out.get(ev_idx)
                if paired_src is not None:
                    _, src_alias = paired_src
                    if missing_basis_qty <= Decimal("0.000000005"):
                        note = (
                            f"Tax-neutral Depotübertrag ← {src_alias} "
                            f"({len(carried)} FIFO lot(s) received)"
                        )
                    else:
                        note = (
                            f"Tax-neutral Depotübertrag ← {src_alias} "
                            "(pre-transfer buy PDF missing; cost basis not fabricated)"
                        )
                        warnings.append(
                            f"{acct_alias} / {sec_key} ({trade_dt.isoformat()} transfer_in): "
                            f"Depotübertrag from {src_alias} ({_r4(missing_basis_qty)} share(s)) "
                            "lacks pre-transfer acquisition PDF; cost basis not fabricated"
                        )
                else:
                    note = (
                        "Tax-neutral Depotübertrag in from external broker "
                        "(pre-transfer buy PDF missing; cost basis not fabricated)"
                    )
                    warnings.append(
                        f"{acct_alias} / {sec_key} ({trade_dt.isoformat()} transfer_in): "
                        f"Depotübertrag from external broker ({_r4(qty)} share(s)) "
                        "lacks pre-transfer acquisition PDF; cost basis not fabricated"
                    )
                all_entries.append(
                    LedgerEntry(
                        event_id=ev_id,
                        account_id=acct_id,
                        account_alias=acct_alias,
                        provider=provider,
                        security_key=sec_key,
                        security_name=sec_name,
                        trade_date=trade_dt,
                        tax_year=trade_dt.year,
                        kind="transfer_in",
                        event_type=ev_type,
                        currency=ccy,
                        quantity=_r8(qty),
                        unit_price_native=None,
                        gross_native=None,
                        fees_native=Decimal("0"),
                        net_native=Decimal("0.00"),
                        fx_rate=fx_rate,
                        fx_date=fx_date,
                        gross_eur=None,
                        fees_eur=Decimal("0.00"),
                        cost_basis_eur=_r2(carried_cost_eur) if carried else None,
                        gain_loss_eur=None,
                        gain_loss_method_b_eur=None,
                        fx_effect_eur=None,
                        running_qty=_r8(running_qty),
                        unmatched_qty=_r8(max(Decimal("0"), missing_basis_qty)),
                        source_doc_key=doc_key,
                        note=note,
                    )
                )
                continue

            # 1. Self-contained Option Exercise and Sell (does not touch RSU FIFO lots)
            if raw_action.lower() == "exercise and sell":
                ex_cost = _to_dec(raw_payload.get("exercise_cost"))
                sale_gross = (
                    abs(gross_amt)
                    if gross_amt is not None
                    else (
                        qty * unit_px
                        if unit_px is not None
                        else (abs(net_amt) + fees_amt if net_amt is not None else Decimal("0"))
                    )
                )
                sale_unit_px = unit_px if unit_px is not None else (sale_gross / qty)
                cost_native = abs(ex_cost) if ex_cost is not None else Decimal("0")
                proceeds_eur = _r2(sale_gross / fx_rate)
                fees_eur = _r2(fees_amt / fx_rate)
                cost_eur = _r2(cost_native / fx_rate) if ex_cost is not None else None
                gain_eur = _r2(proceeds_eur - fees_eur - cost_eur) if cost_eur is not None else None
                entry = LedgerEntry(
                    event_id=ev_id,
                    account_id=acct_id,
                    account_alias=acct_alias,
                    provider=provider,
                    security_key=sec_key,
                    security_name=sec_name,
                    trade_date=trade_dt,
                    tax_year=trade_dt.year,
                    kind="exercise_and_sell",
                    event_type=ev_type,
                    currency=ccy,
                    quantity=_r8(qty),
                    unit_price_native=_r6(sale_unit_px),
                    gross_native=_r4(sale_gross),
                    fees_native=_r4(fees_amt),
                    net_native=_r4(net_amt) if net_amt is not None else None,
                    fx_rate=fx_rate,
                    fx_date=fx_date,
                    gross_eur=proceeds_eur,
                    fees_eur=fees_eur,
                    cost_basis_eur=cost_eur,
                    gain_loss_eur=gain_eur,
                    gain_loss_method_b_eur=gain_eur,
                    fx_effect_eur=Decimal("0.00") if gain_eur is not None else None,
                    running_qty=_r8(running_qty),
                    source_doc_key=doc_key,
                    note="Same-day option exercise & sell (spread typically § 19 payroll-taxed)",
                )
                all_entries.append(entry)
                continue

            # 2. Acquisition (BUY or RSU TRANSFER_IN)
            if ev_type in {"buy", "transfer_in"}:
                if gross_amt is not None and abs(gross_amt) > 0:
                    total_cost_native = abs(gross_amt) + fees_amt
                    eff_unit_px = unit_px if unit_px is not None else (abs(gross_amt) / qty)
                elif unit_px is not None and unit_px > 0:
                    total_cost_native = (qty * unit_px) + fees_amt
                    eff_unit_px = unit_px
                elif net_amt is not None and abs(net_amt) > 0:
                    total_cost_native = abs(net_amt)
                    eff_unit_px = (abs(net_amt) - fees_amt) / qty
                else:
                    total_cost_native = Decimal("0")
                    eff_unit_px = Decimal("0")
                    warnings.append(
                        f"{acct_alias} / {sec_key} ({trade_dt.isoformat()} {ev_type}): "
                        "missing unit price/FMV; cost basis recorded as 0"
                    )

                unit_cost_native = total_cost_native / qty
                raw_award = str(raw_payload.get("award_id") or "").strip()[:48] or None
                lots.append(
                    FifoLot(
                        event_id=ev_id,
                        acquired_date=trade_dt,
                        original_qty=qty,
                        remaining_qty=qty,
                        unit_cost_native=unit_cost_native,
                        currency=ccy,
                        acq_fx_rate=fx_rate,
                        acq_fx_date=fx_date,
                        award_id=raw_award,
                    )
                )
                running_qty += qty
                running_by_acct[acct_id] = running_qty
                cost_eur = _r2(total_cost_native / fx_rate)
                fees_eur = _r2(fees_amt / fx_rate)
                all_entries.append(
                    LedgerEntry(
                        event_id=ev_id,
                        account_id=acct_id,
                        account_alias=acct_alias,
                        provider=provider,
                        security_key=sec_key,
                        security_name=sec_name,
                        trade_date=trade_dt,
                        tax_year=trade_dt.year,
                        kind="acquire",
                        event_type=ev_type,
                        currency=ccy,
                        quantity=_r8(qty),
                        unit_price_native=_r6(eff_unit_px),
                        gross_native=_r4(total_cost_native - fees_amt),
                        fees_native=_r4(fees_amt),
                        net_native=_r4(net_amt) if net_amt is not None else None,
                        fx_rate=fx_rate,
                        fx_date=fx_date,
                        gross_eur=_r2((total_cost_native - fees_amt) / fx_rate),
                        fees_eur=fees_eur,
                        cost_basis_eur=cost_eur,
                        gain_loss_eur=None,
                        gain_loss_method_b_eur=None,
                        fx_effect_eur=None,
                        running_qty=_r8(running_qty),
                        source_doc_key=doc_key,
                    )
                )
                continue

            # 3. Stock Split (adjusts all open lots proportionally without altering cost basis)
            if ev_type == "split":
                ratio = _to_dec(raw_payload.get("split_ratio")) or unit_px
                if ratio is not None and ratio > 0 and running_qty > 0:
                    for lot in lots:
                        lot.original_qty = lot.original_qty * ratio
                        lot.remaining_qty = lot.remaining_qty * ratio
                        lot.unit_cost_native = lot.unit_cost_native / ratio
                    running_qty = sum((lot.remaining_qty for lot in lots), Decimal("0"))
                    running_by_acct[acct_id] = running_qty
                all_entries.append(
                    LedgerEntry(
                        event_id=ev_id,
                        account_id=acct_id,
                        account_alias=acct_alias,
                        provider=provider,
                        security_key=sec_key,
                        security_name=sec_name,
                        trade_date=trade_dt,
                        tax_year=trade_dt.year,
                        kind="split",
                        event_type=ev_type,
                        currency=ccy,
                        quantity=_r8(qty),
                        unit_price_native=ratio,
                        gross_native=None,
                        fees_native=Decimal("0"),
                        net_native=None,
                        fx_rate=fx_rate,
                        fx_date=fx_date,
                        gross_eur=None,
                        fees_eur=Decimal("0.00"),
                        cost_basis_eur=None,
                        gain_loss_eur=None,
                        gain_loss_method_b_eur=None,
                        fx_effect_eur=None,
                        running_qty=_r8(running_qty),
                        source_doc_key=doc_key,
                        note="Stock split adjustment applied to open FIFO lots",
                    )
                )
                continue

            # 4. Disposition (SELL or TRANSFER_OUT) — strict FIFO lot consumption
            if gross_amt is not None and abs(gross_amt) > 0:
                sale_gross = abs(gross_amt)
            elif unit_px is not None and unit_px > 0:
                sale_gross = qty * unit_px
            elif net_amt is not None:
                sale_gross = abs(net_amt) + fees_amt
            else:
                sale_gross = Decimal("0")
            sale_unit_px = unit_px if unit_px is not None else (sale_gross / qty)

            remaining_to_sell = qty
            consumed: list[ConsumedLotSlice] = []
            matched_qty = Decimal("0")
            total_cost_eur = Decimal("0")
            total_proceeds_eur_matched = Decimal("0")
            total_fees_eur_matched = Decimal("0")
            total_gain_a_eur = Decimal("0")
            total_gain_b_eur = Decimal("0")

            while remaining_to_sell > Decimal("0") and lots:
                lot = lots[0]
                take = min(lot.remaining_qty, remaining_to_sell)
                share_frac = take / qty

                slice_cost_native = take * lot.unit_cost_native
                slice_cost_eur = slice_cost_native / lot.acq_fx_rate
                slice_proceeds_native = sale_gross * share_frac
                slice_fees_native = fees_amt * share_frac
                slice_proceeds_eur = slice_proceeds_native / fx_rate
                slice_fees_eur = slice_fees_native / fx_rate

                # Method (a): German § 20 Abs. 4 EStG (separate-date FX conversion)
                slice_gain_a = slice_proceeds_eur - slice_fees_eur - slice_cost_eur
                # Method (b): Native gain converted at sale-date FX (shown only for FX comparison)
                slice_gain_b = (
                    slice_proceeds_native - slice_fees_native - slice_cost_native
                ) / fx_rate
                slice_fx_effect = slice_gain_a - slice_gain_b

                consumed.append(
                    ConsumedLotSlice(
                        lot_date=lot.acquired_date,
                        qty=_r8(take),
                        unit_cost_native=_r6(lot.unit_cost_native),
                        cost_native=_r4(slice_cost_native),
                        acq_fx_rate=lot.acq_fx_rate,
                        acq_fx_date=lot.acq_fx_date,
                        cost_eur=_r2(slice_cost_eur),
                        proceeds_native=_r4(slice_proceeds_native),
                        fees_native=_r4(slice_fees_native),
                        proceeds_eur=_r2(slice_proceeds_eur),
                        fees_eur=_r2(slice_fees_eur),
                        gain_loss_eur=_r2(slice_gain_a),
                        gain_loss_method_b_eur=_r2(slice_gain_b),
                        fx_effect_eur=_r2(slice_fx_effect),
                        award_id=lot.award_id,
                    )
                )
                matched_qty += take
                total_cost_eur += slice_cost_eur
                total_proceeds_eur_matched += slice_proceeds_eur
                total_fees_eur_matched += slice_fees_eur
                total_gain_a_eur += slice_gain_a
                total_gain_b_eur += slice_gain_b

                lot.remaining_qty -= take
                remaining_to_sell -= take
                if lot.remaining_qty <= Decimal("0.000000005"):
                    lots.popleft()

            unmatched = (
                remaining_to_sell if remaining_to_sell > Decimal("0.000000005") else Decimal("0")
            )
            running_qty -= qty
            running_by_acct[acct_id] = running_qty
            if unmatched > 0:
                warnings.append(
                    f"{acct_alias} / {sec_key} ({trade_dt.isoformat()} sell): "
                    f"{_r4(unmatched)} share(s) sold without matching acquisition lot "
                    "(pre-history buy or depot transfer missing)"
                )

            full_proceeds_eur = _r2(sale_gross / fx_rate)
            full_fees_eur = _r2(fees_amt / fx_rate)
            has_full_basis = unmatched == 0 and matched_qty > 0
            cost_eur_out = _r2(total_cost_eur) if matched_qty > 0 else None
            gain_a_out = _r2(total_gain_a_eur) if has_full_basis else None
            gain_b_out = _r2(total_gain_b_eur) if has_full_basis else None
            fx_eff_out = _r2(total_gain_a_eur - total_gain_b_eur) if has_full_basis else None

            all_entries.append(
                LedgerEntry(
                    event_id=ev_id,
                    account_id=acct_id,
                    account_alias=acct_alias,
                    provider=provider,
                    security_key=sec_key,
                    security_name=sec_name,
                    trade_date=trade_dt,
                    tax_year=trade_dt.year,
                    kind="sell",
                    event_type=ev_type,
                    currency=ccy,
                    quantity=_r8(qty),
                    unit_price_native=_r6(sale_unit_px),
                    gross_native=_r4(sale_gross),
                    fees_native=_r4(fees_amt),
                    net_native=_r4(net_amt) if net_amt is not None else None,
                    fx_rate=fx_rate,
                    fx_date=fx_date,
                    gross_eur=full_proceeds_eur,
                    fees_eur=full_fees_eur,
                    cost_basis_eur=cost_eur_out,
                    gain_loss_eur=gain_a_out,
                    gain_loss_method_b_eur=gain_b_out,
                    fx_effect_eur=fx_eff_out,
                    running_qty=_r8(running_qty),
                    unmatched_qty=_r8(unmatched),
                    consumed_lots=consumed,
                    source_doc_key=doc_key,
                    note="Missing acquisition lot(s)" if unmatched > 0 else "",
                )
            )

            if ev_type == "sell":
                bkey = (trade_dt.year, acct_id, sec_key)
                b = annual_buckets.setdefault(
                    bkey,
                    {
                        "tax_year": trade_dt.year,
                        "account_id": acct_id,
                        "account_alias": acct_alias,
                        "provider": provider,
                        "security_key": sec_key,
                        "security_name": sec_name,
                        "currency": ccy,
                        "sale_count": 0,
                        "qty_sold": Decimal("0"),
                        "proceeds_eur": Decimal("0"),
                        "fees_eur": Decimal("0"),
                        "cost_basis_eur": Decimal("0"),
                        "gain_loss_eur": Decimal("0"),
                        "gain_loss_method_b_eur": Decimal("0"),
                        "fx_effect_eur": Decimal("0"),
                        "unmatched_qty": Decimal("0"),
                    },
                )
                b["sale_count"] += 1
                b["qty_sold"] += qty
                b["proceeds_eur"] += total_proceeds_eur_matched if matched_qty > 0 else Decimal("0")
                b["fees_eur"] += total_fees_eur_matched if matched_qty > 0 else Decimal("0")
                b["cost_basis_eur"] += total_cost_eur
                b["gain_loss_eur"] += total_gain_a_eur
                b["gain_loss_method_b_eur"] += total_gain_b_eur
                b["fx_effect_eur"] += total_gain_a_eur - total_gain_b_eur
                b["unmatched_qty"] += unmatched

        # Record open position summary for every account that still holds lots of this security
        for acct_id_open, acct_lots in sorted(lots_by_acct.items()):
            open_qty = sum((lot.remaining_qty for lot in acct_lots), Decimal("0"))
            if open_qty > Decimal("0.000000005"):
                cb_native = sum(
                    (lot.remaining_qty * lot.unit_cost_native for lot in acct_lots), Decimal("0")
                )
                cb_eur = sum(
                    (lot.remaining_qty * lot.unit_cost_eur for lot in acct_lots), Decimal("0")
                )
                o_alias, o_prov = acct_info_by_id.get(acct_id_open, (acct_id_open, ""))
                open_positions.append(
                    OpenPositionSummary(
                        account_id=acct_id_open,
                        account_alias=o_alias,
                        provider=o_prov,
                        security_key=sec_key,
                        security_name=sec_name,
                        currency=last_ccy_by_acct.get(acct_id_open, "EUR"),
                        open_qty=_r8(open_qty),
                        open_lot_count=len(acct_lots),
                        oldest_lot_date=acct_lots[0].acquired_date,
                        newest_lot_date=acct_lots[-1].acquired_date,
                        cost_basis_native=_r2(cb_native),
                        cost_basis_eur=_r2(cb_eur),
                        avg_cost_native=_r4(cb_native / open_qty),
                        avg_cost_eur=_r4(cb_eur / open_qty),
                    )
                )

    # Cross-check FIFO open share counts against latest broker-reported position snapshots
    if latest_positions:
        snap_by_key: dict[tuple[str, str], dict[str, Any]] = {}
        matched_snap_ids: set[int] = set()
        for idx, pos in enumerate(latest_positions):
            aid = str(pos.get("account_id") or "")
            pos_tagged = {**pos, "_idx": idx}
            for cand in (pos.get("isin"), pos.get("ticker"), pos.get("security_key")):
                if cand and str(cand).strip():
                    snap_by_key[(aid, canonical_security_key(str(cand)))] = pos_tagged

        for op in open_positions:
            snap = snap_by_key.get((op.account_id, op.security_key))
            if snap is None:
                continue
            matched_snap_ids.add(int(snap["_idx"]))
            op.security_name = pick_best_security_name(
                op.security_key, [op.security_name, str(snap.get("name") or "")]
            )
            bqty = _to_dec(snap.get("quantity"))
            if bqty is not None:
                op.broker_qty = _r8(bqty)
                diff = _r8(op.open_qty - bqty)
                op.qty_diff = diff
                op.reconciled = abs(diff) <= _Q4
                if not op.reconciled:
                    warnings.append(
                        f"{op.account_alias} / {op.security_key}: FIFO open qty "
                        f"({_r4(op.open_qty)}) differs from broker snapshot ({_r4(bqty)}) "
                        f"by {_r4(diff):+}"
                    )
            bmv = _to_dec(snap.get("market_value"))
            if bmv is not None:
                op.broker_market_value = _r2(bmv)
            if snap.get("captured_at"):
                op.broker_captured_at = str(snap["captured_at"])[:10]

        for idx, pos in enumerate(latest_positions):
            if idx in matched_snap_ids:
                continue
            bqty = _to_dec(pos.get("quantity"))
            if bqty is None or bqty <= 0:
                continue
            sec_k = (
                str(pos.get("isin") or pos.get("ticker") or pos.get("security_key") or "UNKNOWN")
                .strip()
                .upper()
            )
            alias = str(pos.get("account_alias") or pos.get("account_id") or "")
            bmv = _to_dec(pos.get("market_value"))
            open_positions.append(
                OpenPositionSummary(
                    account_id=str(pos.get("account_id") or ""),
                    account_alias=alias,
                    provider=str(pos.get("provider") or ""),
                    security_key=sec_k,
                    security_name=str(pos.get("name") or sec_k),
                    currency=str(pos.get("currency") or "EUR").upper(),
                    open_qty=_r8(Decimal("0")),
                    open_lot_count=0,
                    oldest_lot_date=None,
                    newest_lot_date=None,
                    cost_basis_native=Decimal("0.00"),
                    cost_basis_eur=Decimal("0.00"),
                    avg_cost_native=None,
                    avg_cost_eur=None,
                    broker_qty=_r8(bqty),
                    qty_diff=_r8(-bqty),
                    reconciled=False,
                    broker_market_value=_r2(bmv) if bmv is not None else None,
                    broker_captured_at=(
                        str(pos["captured_at"])[:10] if pos.get("captured_at") else None
                    ),
                )
            )
            warnings.append(
                f"{alias} / {sec_k}: broker reports {_r4(bqty)} share(s) "
                "but FIFO ledger has 0 open lots"
            )

    annual_summary = [
        AnnualFifoSummary(
            tax_year=b["tax_year"],
            account_id=b["account_id"],
            account_alias=b["account_alias"],
            provider=b["provider"],
            security_key=b["security_key"],
            security_name=b["security_name"],
            currency=b["currency"],
            sale_count=b["sale_count"],
            qty_sold=_r8(b["qty_sold"]),
            proceeds_eur=_r2(b["proceeds_eur"]),
            fees_eur=_r2(b["fees_eur"]),
            cost_basis_eur=_r2(b["cost_basis_eur"]),
            gain_loss_eur=_r2(b["gain_loss_eur"]),
            gain_loss_method_b_eur=_r2(b["gain_loss_method_b_eur"]),
            fx_effect_eur=_r2(b["fx_effect_eur"]),
            unmatched_qty=_r8(b["unmatched_qty"]),
        )
        for _, b in sorted(
            annual_buckets.items(), key=lambda kv: (-kv[0][0], kv[1]["account_alias"], kv[0][2])
        )
    ]

    # Year-level totals across all accounts/securities
    by_year: dict[int, dict[str, Any]] = {}
    for row in annual_summary:
        yb = by_year.setdefault(
            row.tax_year,
            {
                "tax_year": row.tax_year,
                "sale_count": 0,
                "proceeds_eur": Decimal("0"),
                "fees_eur": Decimal("0"),
                "cost_basis_eur": Decimal("0"),
                "gain_loss_eur": Decimal("0"),
                "gain_loss_method_b_eur": Decimal("0"),
                "fx_effect_eur": Decimal("0"),
                "unmatched_qty": Decimal("0"),
            },
        )
        yb["sale_count"] += row.sale_count
        yb["proceeds_eur"] += row.proceeds_eur
        yb["fees_eur"] += row.fees_eur
        yb["cost_basis_eur"] += row.cost_basis_eur
        yb["gain_loss_eur"] += row.gain_loss_eur
        yb["gain_loss_method_b_eur"] += row.gain_loss_method_b_eur
        yb["fx_effect_eur"] += row.fx_effect_eur
        yb["unmatched_qty"] += row.unmatched_qty
    annual_totals_eur = [by_year[y] for y in sorted(by_year, reverse=True)]

    # Process dividends, distributions, interest, Vorabpauschale & withholding taxes (Bundesbank FX)
    income_entries: list[IncomeTaxEntry] = []
    kap_buckets: dict[tuple[int, str], dict[str, Any]] = {}

    def _kap_bucket(year: int, aid: str, alias: str, prov: str, ctry: str) -> dict[str, Any]:
        return kap_buckets.setdefault(
            (year, aid),
            {
                "tax_year": year,
                "account_id": aid,
                "account_alias": alias,
                "provider": prov,
                "institution_country": ctry,
                "sale_count": 0,
                "stock_gains_eur": Decimal("0"),
                "stock_losses_eur": Decimal("0"),
                "dividends_eur": Decimal("0"),
                "interest_eur": Decimal("0"),
                "vorabpauschale_eur": Decimal("0"),
                "foreign_withholding_tax_eur": Decimal("0"),
                "german_tax_withheld_eur": Decimal("0"),
                "fx_effect_eur": Decimal("0"),
                "unmatched_qty": Decimal("0"),
            },
        )

    for e in all_entries:
        if e.kind != "sell":
            continue
        alias, prov, ctry = acct_meta.get(e.account_id, (e.account_alias, e.provider, "DE"))
        kb = _kap_bucket(e.tax_year, e.account_id, alias, prov, ctry)
        kb["sale_count"] += 1
        kb["unmatched_qty"] += e.unmatched_qty
        if e.gain_loss_eur is not None:
            if e.gain_loss_eur >= 0:
                kb["stock_gains_eur"] += e.gain_loss_eur
            else:
                kb["stock_losses_eur"] += abs(e.gain_loss_eur)
        if e.fx_effect_eur is not None:
            kb["fx_effect_eur"] += e.fx_effect_eur

    for inc in income_events or ():
        ev_type = str(inc.get("event_type") or "")
        if ev_type not in {
            "dividend",
            "distribution",
            "interest",
            "vorabpauschale",
            "tax_adjustment",
        }:
            continue
        aid = str(inc["account_id"])
        alias = str(inc.get("account_alias") or aid)
        prov = str(inc.get("provider") or "")
        ctry = str(inc.get("institution_country") or "").strip().upper()
        if not ctry:
            ctry = "US" if prov == "schwab" else "DE"
        acct_meta.setdefault(aid, (alias, prov, ctry))

        inc_dt: date = inc["trade_date"]
        ccy = str(inc.get("settlement_currency") or inc.get("trade_currency") or "EUR").upper()
        fx_rate, fx_date = fx_lookup(ccy, inc_dt)

        raw_inc_p = inc.get("raw_payload")
        inc_payload: dict[str, Any] = raw_inc_p if isinstance(raw_inc_p, dict) else {}
        storno_sign = Decimal("-1") if inc_payload.get("is_storno") else Decimal("1")

        gross_raw = _to_dec(inc.get("gross_amount"))
        net_raw = _to_dec(inc.get("net_amount"))
        if ev_type == "tax_adjustment":
            gross_native = Decimal("0")
        elif gross_raw is not None:
            gross_native = storno_sign * abs(gross_raw)
        elif net_raw is not None:
            gross_native = storno_sign * abs(net_raw)
        else:
            gross_native = Decimal("0")

        foreign_wht_native = Decimal("0")
        foreign_wht_eur = Decimal("0")
        german_tax_eur = Decimal("0")
        raw_tls_obj = inc.get("tax_lines")
        raw_tls: list[Any] = raw_tls_obj if isinstance(raw_tls_obj, list) else []
        for tl in raw_tls:
            if not isinstance(tl, dict):
                continue
            ttype = str(tl.get("tax_type") or "")
            jur = str(tl.get("jurisdiction") or "").upper()
            tl_amt = abs(_to_dec(tl.get("amount")) or Decimal("0"))
            if tl_amt == 0:
                continue
            tl_ccy = str(tl.get("currency") or ccy).upper()
            tl_fx, _ = fx_lookup(tl_ccy, inc_dt)
            tl_eur = tl_amt / tl_fx
            if ttype == "withholding_tax" and jur != "DE":
                foreign_wht_native += storno_sign * tl_amt
                foreign_wht_eur += storno_sign * tl_eur
            elif ttype == "tax_refund":
                german_tax_eur -= storno_sign * tl_eur
            elif jur == "DE" or ttype in {
                "capital_gains_tax",
                "solidarity_surcharge",
                "church_tax",
                "vorabpauschale_tax",
            }:
                german_tax_eur += storno_sign * tl_eur

        # Fallback if a foreign tax_adjustment row has no separate brokerage_tax_lines
        if (
            ev_type == "tax_adjustment"
            and foreign_wht_native == 0
            and german_tax_eur == 0
            and net_raw is not None
            and net_raw < 0
            and ctry != "DE"
        ):
            foreign_wht_native = abs(net_raw)
            foreign_wht_eur = abs(net_raw) / fx_rate

        gross_eur = _r2(gross_native / fx_rate)
        fwht_eur_r = _r2(foreign_wht_eur)
        gtax_eur_r = _r2(german_tax_eur)

        sec_key = (
            str(inc.get("isin") or inc.get("ticker") or inc.get("name") or ev_type.upper())
            .strip()
            .upper()
        )
        sec_name = str(inc.get("name") or sec_key).strip()
        income_entries.append(
            IncomeTaxEntry(
                event_id=str(inc.get("id") or ""),
                account_id=aid,
                account_alias=alias,
                provider=prov,
                institution_country=ctry,
                trade_date=inc_dt,
                tax_year=inc_dt.year,
                event_type=ev_type,
                security_key=sec_key,
                security_name=sec_name,
                currency=ccy,
                gross_native=_r4(gross_native),
                fx_rate=fx_rate,
                fx_date=fx_date,
                gross_eur=gross_eur,
                foreign_wht_native=_r4(foreign_wht_native),
                foreign_wht_eur=fwht_eur_r,
                german_tax_eur=gtax_eur_r,
                source_doc_key=str(inc["source_doc_key"]) if inc.get("source_doc_key") else None,
            )
        )

        kb = _kap_bucket(inc_dt.year, aid, alias, prov, ctry)
        if ev_type in {"dividend", "distribution"}:
            kb["dividends_eur"] += gross_eur
        elif ev_type == "interest":
            kb["interest_eur"] += gross_eur
        elif ev_type == "vorabpauschale":
            kb["vorabpauschale_eur"] += gross_eur
        kb["foreign_withholding_tax_eur"] += fwht_eur_r
        kb["german_tax_withheld_eur"] += gtax_eur_r

    kap_summary = [
        AnnualKapSummary(
            tax_year=b["tax_year"],
            account_id=b["account_id"],
            account_alias=b["account_alias"],
            provider=b["provider"],
            institution_country=b["institution_country"],
            is_foreign=(b["institution_country"] != "DE"),
            sale_count=b["sale_count"],
            stock_gains_eur=_r2(b["stock_gains_eur"]),
            stock_losses_eur=_r2(b["stock_losses_eur"]),
            net_stock_gain_eur=_r2(b["stock_gains_eur"] - b["stock_losses_eur"]),
            dividends_eur=_r2(b["dividends_eur"]),
            interest_eur=_r2(b["interest_eur"]),
            vorabpauschale_eur=_r2(b["vorabpauschale_eur"]),
            total_capital_income_eur=_r2(
                (b["stock_gains_eur"] - b["stock_losses_eur"])
                + b["dividends_eur"]
                + b["interest_eur"]
                + b["vorabpauschale_eur"]
            ),
            foreign_withholding_tax_eur=_r2(b["foreign_withholding_tax_eur"]),
            german_tax_withheld_eur=_r2(b["german_tax_withheld_eur"]),
            fx_effect_eur=_r2(b["fx_effect_eur"]),
            unmatched_qty=_r8(b["unmatched_qty"]),
        )
        for _, b in sorted(
            kap_buckets.items(),
            key=lambda kv: (
                -kv[0][0],
                0 if kv[1]["institution_country"] != "DE" else 1,
                kv[1]["account_alias"],
            ),
        )
    ]

    all_entries.sort(key=lambda e: (e.trade_date, e.account_alias, e.security_key, e.event_id))
    income_entries.sort(key=lambda e: (e.trade_date, e.account_alias, e.event_type, e.event_id))
    candidates = detect_depot_transfer_candidates(all_entries, open_positions)
    return FifoLedgerReport(
        entries=all_entries,
        open_positions=open_positions,
        annual_summary=annual_summary,
        annual_totals_eur=annual_totals_eur,
        warnings=warnings,
        income_entries=income_entries,
        kap_summary=kap_summary,
        depot_transfer_candidates=candidates,
    )


def detect_depot_transfer_candidates(
    entries: list[LedgerEntry],
    open_positions: list[OpenPositionSummary],
) -> list[DepotTransferCandidate]:
    """Detect likely unrecorded blanket Depotüberträge between depots.

    Flags a candidate ``source -> target`` transfer when:
    1. ``source`` has open FIFO lots with no live broker snapshot confirming it still holds them.
    2. ``target`` has exact-quantity shortfalls for the same canonical security (from unmatched
       sells/transfer-outs, unpaired external ``transfer_in`` PDFs, or broker-reported open shares
       with missing FIFO lots—excluding shortfalls already explained by a paired ``transfer_in``).
    """
    tol = Decimal("0.0001")

    # 1. Identify potential donor positions (open FIFO lots NOT confirmed still held by broker)
    donor_by_sec: dict[str, list[OpenPositionSummary]] = {}
    donor_open_counts: dict[str, int] = {}
    donor_latest_lot: dict[str, date] = {}
    for op in open_positions:
        if op.open_qty <= tol:
            continue
        if op.broker_qty is not None and op.broker_qty > tol:
            continue
        donor_by_sec.setdefault(op.security_key, []).append(op)
        donor_open_counts[op.account_id] = donor_open_counts.get(op.account_id, 0) + 1
        if op.newest_lot_date is not None:
            prev = donor_latest_lot.get(op.account_id)
            if prev is None or op.newest_lot_date > prev:
                donor_latest_lot[op.account_id] = op.newest_lot_date

    if not donor_by_sec:
        return []

    # 2. Aggregate per-(account, security) shortfall signals on potential receiving depots
    acct_info: dict[str, tuple[str, str]] = {}
    unpaired_in_qty: dict[tuple[str, str], Decimal] = {}
    unpaired_in_dates: dict[tuple[str, str], list[date]] = {}
    paired_in_qty: dict[tuple[str, str], Decimal] = {}
    unmatched_out_qty: dict[tuple[str, str], Decimal] = {}
    unmatched_out_dates: dict[tuple[str, str], list[date]] = {}

    for e in entries:
        acct_info[e.account_id] = (e.account_alias, e.provider)
        key = (e.account_id, e.security_key)
        if e.kind == "transfer_in":
            if e.note.startswith("Tax-neutral Depotübertrag ← "):
                # Already paired with an upstream depot; don't attribute its shortfall directly
                paired_in_qty[key] = paired_in_qty.get(key, Decimal("0")) + e.quantity
            elif e.unmatched_qty > tol:
                unpaired_in_qty[key] = unpaired_in_qty.get(key, Decimal("0")) + e.unmatched_qty
                unpaired_in_dates.setdefault(key, []).append(e.trade_date)
        elif e.kind in {"sell", "transfer_out"} and e.unmatched_qty > tol:
            unmatched_out_qty[key] = unmatched_out_qty.get(key, Decimal("0")) + e.unmatched_qty
            unmatched_out_dates.setdefault(key, []).append(e.trade_date)

    snapshot_surplus: dict[tuple[str, str], Decimal] = {}
    for op in open_positions:
        acct_info[op.account_id] = (op.account_alias, op.provider)
        if op.broker_qty is not None and (op.broker_qty - op.open_qty) > tol:
            snapshot_surplus[(op.account_id, op.security_key)] = op.broker_qty - op.open_qty

    all_need_keys = set(unpaired_in_qty) | set(unmatched_out_qty) | set(snapshot_surplus)

    # 3. Match exact-quantity shortfalls to donor positions, grouping by (source, target)
    pair_buckets: dict[tuple[str, str], dict[str, Any]] = {}
    for tgt_id, sec_key in sorted(all_need_keys):
        donors = [d for d in donor_by_sec.get(sec_key, []) if d.account_id != tgt_id]
        if not donors:
            continue
        raw_out = unmatched_out_qty.get((tgt_id, sec_key), Decimal("0"))
        already_paired_in = paired_in_qty.get((tgt_id, sec_key), Decimal("0"))
        net_out = max(Decimal("0"), raw_out - already_paired_in)
        snap = snapshot_surplus.get((tgt_id, sec_key), Decimal("0"))
        unp_in = unpaired_in_qty.get((tgt_id, sec_key), Decimal("0"))
        needed = max(unp_in, net_out + snap)
        if needed <= tol:
            continue

        # Require an unambiguous exact-quantity donor match
        exact_donors = [d for d in donors if abs(d.open_qty - needed) <= tol]
        if len(exact_donors) != 1:
            continue
        donor = exact_donors[0]
        tgt_alias, tgt_prov = acct_info.get(tgt_id, (tgt_id, ""))
        b = pair_buckets.setdefault(
            (donor.account_id, tgt_id),
            {
                "source_account_id": donor.account_id,
                "source_alias": donor.account_alias,
                "source_provider": donor.provider,
                "target_account_id": tgt_id,
                "target_alias": tgt_alias,
                "target_provider": tgt_prov,
                "securities": [],
                "cost_eur": Decimal("0"),
                "in_dates": [],
                "out_dates": [],
            },
        )
        b["securities"].append(sec_key)
        b["cost_eur"] += donor.cost_basis_eur
        b["in_dates"].extend(unpaired_in_dates.get((tgt_id, sec_key), []))
        b["out_dates"].extend(unmatched_out_dates.get((tgt_id, sec_key), []))

    candidates: list[DepotTransferCandidate] = []
    for (src_id, _tgt_id), b in pair_buckets.items():
        latest_buy = donor_latest_lot.get(src_id)
        in_dates: list[date] = sorted(b["in_dates"])
        out_dates: list[date] = sorted(b["out_dates"])
        if in_dates:
            # Prefer exact broker transfer_in PDF date so auto-pairing matches with 0-day delta
            suggested = in_dates[0]
        elif out_dates:
            suggested = out_dates[0]
        elif latest_buy is not None:
            suggested = latest_buy
        else:
            suggested = date.today()
        if out_dates and suggested > out_dates[0]:
            suggested = out_dates[0]
        if latest_buy is not None and suggested < latest_buy:
            suggested = latest_buy

        candidates.append(
            DepotTransferCandidate(
                source_account_id=b["source_account_id"],
                source_alias=b["source_alias"],
                source_provider=b["source_provider"],
                target_account_id=b["target_account_id"],
                target_alias=b["target_alias"],
                target_provider=b["target_provider"],
                suggested_date=suggested,
                matched_securities=sorted(b["securities"]),
                total_source_open_count=donor_open_counts.get(src_id, len(b["securities"])),
                total_cost_basis_eur=_r2(b["cost_eur"]),
            )
        )

    candidates.sort(key=lambda c: (-len(c.matched_securities), -c.total_cost_basis_eur))
    return candidates
