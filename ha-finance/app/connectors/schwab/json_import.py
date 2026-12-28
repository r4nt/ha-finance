"""Deterministic, idempotent parser for Charles Schwab web JSON exports.

Supports:
- Transaction History JSON exports (`BrokerageTransactions` / `Transactions` / list of rows),
  including `"MM/DD/YYYY as of MM/DD/YYYY"` dates, `$`/parentheses amounts, trades, dividends,
  interest, splits/mergers, stock plan activity, fees, and US/NRA withholding tax lines.
- Positions JSON exports (`Positions` / `Accounts[].Positions` / `securitiesAccount.positions`),
  extracting both `PositionSnapshot` holdings and `Cash & Cash Investments` `BalanceSnapshot`.
"""

from __future__ import annotations

import io
import json
import re
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any

from app.domain.models import (
    AccountType,
    BalanceSnapshot,
    BrokerageEventType,
    BrokerageTaxType,
    CanonicalAccount,
    CanonicalBrokerageEvent,
    CanonicalTaxLine,
    CanonicalTransaction,
    PositionSnapshot,
    TransactionStatus,
    compute_tx_dedup_key,
    quantize_money,
)

MAX_SCHWAB_JSON_BYTES = 10 * 1024 * 1024
_MAX_XLSX_XML_BYTES = 25 * 1024 * 1024
_CELL_COL_RE = re.compile(r"^([A-Z]+)")
_US_DATE_RE = re.compile(r"\b(\d{1,2})/(\d{1,2})/(\d{4})\b")
_ISO_DATE_RE = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
_SLUG_RE = re.compile(r"[^a-z0-9]+")
_ACCT_LAST4_RE = re.compile(r"(?:xxx|x{2,}|\*{2,})([0-9]{3,4})(?=[_\-\s.]|$)", re.IGNORECASE)
_CASH_LABELS = frozenset(
    {
        "cash & cash investments",
        "cash & money market",
        "cash and cash investments",
        "cash",
        "account total",
        "positions total",
    }
)
_CASH_ONLY_ACTIONS = frozenset(
    {
        "moneylink transfer",
        "moneylink deposit",
        "moneylink withdrawal",
        "wire sent",
        "wire received",
        "wire funds",
        "funds received",
        "electronic fund",
        "cash receipt",
        "cash disbursement",
        "ach",
        "check",
        "internal transfer",
        "transfer",
    }
)
_QTY_EVENTS = frozenset(
    {
        BrokerageEventType.BUY,
        BrokerageEventType.SELL,
        BrokerageEventType.TRANSFER_IN,
        BrokerageEventType.TRANSFER_OUT,
        BrokerageEventType.SPLIT,
        BrokerageEventType.SPINOFF,
        BrokerageEventType.MERGER,
    }
)


@dataclass
class SchwabJsonImportBundle:
    account: CanonicalAccount
    balances: list[BalanceSnapshot] = field(default_factory=list)
    positions: list[PositionSnapshot] = field(default_factory=list)
    transactions: list[CanonicalTransaction] = field(default_factory=list)
    brokerage_events: list[CanonicalBrokerageEvent] = field(default_factory=list)
    raw_row_count: int = 0
    skipped_actions: dict[str, int] = field(default_factory=dict)
    multi_lot_rows: int = 0
    multi_lot_price_diffs: int = 0
    multi_lot_qty_mismatches: int = 0
    multi_lot_tax_rows: int = 0


def _round_money(value: Decimal) -> Decimal:
    return quantize_money(value.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP))


def _parse_money(raw: object) -> Decimal | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float, Decimal)):
        try:
            d = Decimal(str(raw))
        except InvalidOperation:
            return None
        return d if d.is_finite() else None
    text = str(raw).strip()
    if not text or text in {"--", "N/A", "n/a", "-"}:
        return None
    neg = False
    if text.startswith("(") and text.endswith(")"):
        neg = True
        text = text[1:-1].strip()
    text = text.replace("$", "").replace(",", "").replace(" ", "").replace("USD", "").strip()
    if not text:
        return None
    try:
        d = Decimal(text)
    except InvalidOperation:
        return None
    if not d.is_finite():
        return None
    return -abs(d) if neg else d


def _parse_schwab_dates(raw: object) -> tuple[date | None, date | None]:
    """Return (booked_date, trade_date), handling `'MM/DD/YYYY as of MM/DD/YYYY'`."""
    text = str(raw or "").strip()
    if not text:
        return None, None
    us_matches = _US_DATE_RE.findall(text)
    if us_matches:
        parsed: list[date] = []
        for m, d, y in us_matches[:2]:
            try:
                parsed.append(date(int(y), int(m), int(d)))
            except ValueError:
                continue
        if len(parsed) >= 2:
            return parsed[0], parsed[1]
        if len(parsed) == 1:
            return parsed[0], parsed[0]
    iso_matches = _ISO_DATE_RE.findall(text)
    if iso_matches:
        y, m, d = iso_matches[0]
        try:
            dt = date(int(y), int(m), int(d))
            return dt, dt
        except ValueError:
            return None, None
    return None, None


def _get_ci(row: dict[str, Any], *names: str) -> Any:
    lowered = {k.strip().lower(): v for k, v in row.items()}
    for n in names:
        if (val := lowered.get(n.lower())) not in (None, ""):
            return val
    return None


def _derive_account(
    payload: Any, *, filename: str = "", account_label: str = ""
) -> CanonicalAccount:
    label = account_label.strip()
    last4 = ""
    if isinstance(payload, dict):
        sec = payload.get("securitiesAccount")
        if isinstance(sec, dict) and sec.get("accountNumber"):
            raw_num = str(sec["accountNumber"]).strip()
            last4 = raw_num[-4:] if len(raw_num) >= 4 else raw_num
        for key in ("Account", "AccountName", "AccountNumber", "account"):
            if payload.get(key) and not label:
                raw_acct = str(payload[key]).strip()
                if m := _ACCT_LAST4_RE.search(raw_acct):
                    last4 = m.group(1)
                # Strip raw digits >4 so full account numbers never enter alias/external_id
                cleaned = re.sub(r"\b\d{5,}\b", "", raw_acct).strip(" -_")
                if cleaned:
                    label = cleaned[:80]
    if not last4 and filename and (m := _ACCT_LAST4_RE.search(filename)):
        last4 = m.group(1)

    if not label:
        label = f"Schwab Brokerage ({last4})" if last4 else "Schwab Brokerage (JSON)"
    slug = _SLUG_RE.sub("_", (last4 or label).lower()).strip("_")[:48] or "default"
    return CanonicalAccount(
        provider="schwab",
        institution_name="Charles Schwab",
        institution_country="US",
        external_id=f"schwab:json:{slug}",
        alias=label,
        account_type=AccountType.BROKERAGE,
        currency="USD",
        metadata={"import_source": "schwab_json", **({"account_last4": last4} if last4 else {})},
    )


def _map_action_to_event_type(
    action_low: str, desc_low: str, amount: Decimal | None, qty: Decimal | None
) -> tuple[BrokerageEventType | None, bool]:
    """Return (event_type, is_us_withholding_tax)."""
    if any(
        k in action_low or k in desc_low
        for k in (
            "foreign tax paid",
            "nra tax",
            "non-resident alien",
            "tax withholding",
            "irs withhold",
            "backup withholding",
        )
    ):
        return BrokerageEventType.TAX_ADJUSTMENT, True
    if "reinvest shares" in action_low or action_low in {
        "buy",
        "buy to open",
        "buy to close",
    }:
        return BrokerageEventType.BUY, False
    if action_low in {"sell", "sale", "sell short", "sell to close", "sell to open"} or (
        "sale" in action_low and "wash" not in action_low
    ):
        return BrokerageEventType.SELL, False
    if any(k in action_low for k in ("dividend", "cap gain", "capital gain", "qual div")):
        return BrokerageEventType.DIVIDEND, False
    if "interest" in action_low:
        return BrokerageEventType.INTEREST, False
    if "split" in action_low:
        return BrokerageEventType.SPLIT, False
    if "spin-off" in action_low or "spinoff" in action_low:
        return BrokerageEventType.SPINOFF, False
    if "merger" in action_low:
        return BrokerageEventType.MERGER, False
    if any(k in action_low for k in ("fee", "adr mgmt")):
        return BrokerageEventType.FEE, False
    if any(
        k in action_low
        for k in (
            "stock plan",
            "journaled shares",
            "security transfer",
            "receive shares",
            "deliver shares",
            "lapse",
            "vest",
            "deposit",
            "release",
            "award",
            "rsu",
            "espp",
        )
    ):
        is_out = (qty is not None and qty < 0) or "deliver" in action_low
        return (
            BrokerageEventType.TRANSFER_OUT if is_out else BrokerageEventType.TRANSFER_IN,
            False,
        )
    if action_low in _CASH_ONLY_ACTIONS or (action_low == "journal" and not qty):
        return None, False
    if amount is not None and qty is not None and qty != 0:
        return (BrokerageEventType.BUY if amount < 0 else BrokerageEventType.SELL), False
    return None, False


def _extract_tx_rows(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, dict):
        for key in ("BrokerageTransactions", "Transactions", "transactions"):
            rows = payload.get(key)
            if isinstance(rows, list):
                return [r for r in rows if isinstance(r, dict)]
    elif (
        isinstance(payload, list)
        and payload
        and isinstance(payload[0], dict)
        and _get_ci(payload[0], "Action", "Date") is not None
    ):
        return [r for r in payload if isinstance(r, dict)]
    return []


def _extract_position_rows(payload: Any) -> tuple[list[dict[str, Any]], Decimal | None]:
    rows: list[dict[str, Any]] = []
    cash_bal: Decimal | None = None
    if isinstance(payload, dict):
        sec = payload.get("securitiesAccount")
        if isinstance(sec, dict):
            bal = sec.get("currentBalances") or sec.get("initialBalances") or {}
            if isinstance(bal, dict):
                cash_bal = _parse_money(bal.get("cashBalance") or bal.get("availableFunds"))
            if isinstance(sec.get("positions"), list):
                rows.extend(r for r in sec["positions"] if isinstance(r, dict))
        for key in ("Positions", "positions", "Holdings", "holdings"):
            if isinstance(payload.get(key), list):
                rows.extend(r for r in payload[key] if isinstance(r, dict))
        if isinstance(payload.get("Accounts"), list):
            for acct in payload["Accounts"]:
                if isinstance(acct, dict):
                    if cash_bal is None:
                        cash_bal = _parse_money(
                            _get_ci(acct, "Cash & Cash Investments", "CashBalance", "Cash")
                        )
                    for key in ("Positions", "positions"):
                        if isinstance(acct.get(key), list):
                            rows.extend(r for r in acct[key] if isinstance(r, dict))
    elif (
        isinstance(payload, list)
        and payload
        and isinstance(payload[0], dict)
        and _get_ci(payload[0], "Symbol", "Market Value", "MarketValue", "Cost Basis", "CostBasis")
        is not None
        and _get_ci(payload[0], "Action") is None
    ):
        rows.extend(r for r in payload if isinstance(r, dict))
    return rows, cash_bal


def _col_index(cell_ref: str) -> int:
    m = _CELL_COL_RE.match(cell_ref.upper())
    if not m:
        return 0
    idx = 0
    for ch in m.group(1):
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return max(idx - 1, 0)


def _safe_xml_root(xml_bytes: bytes) -> ET.Element:
    head = xml_bytes[:4096].upper()
    if b"<!DOCTYPE" in head or b"<!ENTITY" in head:
        raise ValueError("Rejected .xlsx XML containing DTD/ENTITY declaration")
    return ET.fromstring(xml_bytes)  # noqa: S314


def _read_xlsx_sheets(raw_bytes: bytes) -> list[list[list[str]]]:
    """Read text cell grids from an .xlsx workbook using stdlib zipfile + ElementTree only."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
    except zipfile.BadZipFile as exc:
        raise ValueError("Invalid .xlsx file — export directly from Schwab") from exc

    sheets: list[list[list[str]]] = []
    with zf:
        total_xml = 0
        shared: list[str] = []
        if "xl/sharedStrings.xml" in zf.namelist():
            ss_bytes = zf.read("xl/sharedStrings.xml")
            total_xml += len(ss_bytes)
            if total_xml > _MAX_XLSX_XML_BYTES:
                raise ValueError("Schwab .xlsx file exceeds safe XML size limit")
            root = _safe_xml_root(ss_bytes)
            for si in root.iter():
                if si.tag.endswith("}si") or si.tag == "si":
                    parts = [
                        (t.text or "") for t in si.iter() if t.tag.endswith("}t") or t.tag == "t"
                    ]
                    shared.append("".join(parts))

        sheet_names = sorted(
            n for n in zf.namelist() if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")
        )
        for sname in sheet_names[:10]:
            s_bytes = zf.read(sname)
            total_xml += len(s_bytes)
            if total_xml > _MAX_XLSX_XML_BYTES:
                raise ValueError("Schwab .xlsx file exceeds safe XML size limit")
            root = _safe_xml_root(s_bytes)
            grid: list[list[str]] = []
            for row_el in root.iter():
                if not (row_el.tag.endswith("}row") or row_el.tag == "row"):
                    continue
                cells: dict[int, str] = {}
                max_col = -1
                for c_el in row_el:
                    if not (c_el.tag.endswith("}c") or c_el.tag == "c"):
                        continue
                    col = (
                        _col_index(c_el.attrib.get("r", ""))
                        if c_el.attrib.get("r")
                        else max_col + 1
                    )
                    ctype = c_el.attrib.get("t", "")
                    val = ""
                    if ctype == "inlineStr":
                        val = "".join(
                            (t.text or "")
                            for t in c_el.iter()
                            if t.tag.endswith("}t") or t.tag == "t"
                        )
                    else:
                        v_el = next(
                            (ch for ch in c_el if ch.tag.endswith("}v") or ch.tag == "v"), None
                        )
                        raw_v = (v_el.text or "").strip() if v_el is not None else ""
                        if ctype == "s" and raw_v.isdigit():
                            s_idx = int(raw_v)
                            val = shared[s_idx] if 0 <= s_idx < len(shared) else ""
                        else:
                            val = raw_v
                    cells[col] = val.strip()
                    max_col = max(max_col, col)
                if max_col >= 0:
                    row_vals = [cells.get(i, "") for i in range(max_col + 1)]
                    if any(row_vals):
                        grid.append(row_vals)
            if grid:
                sheets.append(grid)
    return sheets


def _parse_schwab_xlsx_export(
    raw_bytes: bytes,
    *,
    filename: str = "",
    account_label: str = "",
    account_override: CanonicalAccount | None = None,
) -> SchwabJsonImportBundle:
    """Parse a Schwab Equity Award Center .xlsx export into vested/held PositionSnapshots."""
    sheets = _read_xlsx_sheets(raw_bytes)
    if account_override is not None:
        account = account_override
    else:
        account = _derive_account({}, filename=filename, account_label=account_label)
        if not account_label and account.alias == "Schwab Brokerage (JSON)":
            account = account.model_copy(update={"alias": "Schwab Equity Awards"})
    bundle = SchwabJsonImportBundle(account=account)
    now = datetime.now(UTC)

    agg: dict[str, dict[str, Any]] = {}
    cash_bal: Decimal | None = None
    seen_headers: list[str] = []

    # Locate candidate sheets; prefer a Deposited Shares sheet with "Available to Sell"
    # over a Grants/Vesting Schedule sheet (which lists lifetime Vested + Unvested grants).
    matched_sheets: list[tuple[bool, list[str], list[list[str]]]] = []
    for grid in sheets:
        for idx, row in enumerate(grid[:25]):
            low_cells = [c.strip().lower() for c in row if c.strip()]
            if not low_cells:
                continue
            has_sym = any(c in {"symbol", "ticker", "stock symbol"} for c in low_cells)
            has_qty = any(
                k in c
                for c in low_cells
                for k in (
                    "available to sell",
                    "available shares",
                    "quantity",
                    "shares",
                    "vested",
                    "market value",
                    "current value",
                    "value",
                )
            )
            if has_sym and has_qty:
                has_avail = any(c in {"available to sell", "available shares"} for c in low_cells)
                is_grants_schedule = "unvested market value" in low_cells or (
                    "granted" in low_cells and "unvested" in low_cells
                )
                if not is_grants_schedule:
                    matched_sheets.append((has_avail, [c.strip() for c in row], grid[idx + 1 :]))
                break
            if len(low_cells) >= 3 and not seen_headers:
                seen_headers = [c.strip() for c in row if c.strip()][:10]

    avail_sheets = [s for s in matched_sheets if s[0]]
    target_sheets = avail_sheets if avail_sheets else matched_sheets

    for has_avail_col, headers, data_rows in target_sheets:
        for row in data_rows:
            padded = row + [""] * max(0, len(headers) - len(row))
            rec = {headers[i]: padded[i] for i in range(len(headers)) if headers[i]}
            sym = str(_get_ci(rec, "Symbol", "Ticker", "Stock Symbol") or "").strip().upper()
            desc = str(
                _get_ci(
                    rec, "Description", "Share Type", "Award Type", "Plan", "Grant Name", "Name"
                )
                or ""
            ).strip()
            if not sym or sym.lower() in _CASH_LABELS or "total" in sym.lower():
                if sym.lower() in _CASH_LABELS and "total" not in sym.lower():
                    mv_c = _parse_money(_get_ci(rec, "Market Value", "Value", "Current Value"))
                    if mv_c is not None:
                        cash_bal = mv_c
                continue

            status = str(_get_ci(rec, "Status", "Vesting Status", "Award Status") or "").lower()
            if any(skip in status for skip in ("unvested", "cancel", "forfeit", "expired")):
                continue

            if has_avail_col:
                qty = _parse_money(_get_ci(rec, "Available to Sell", "Available Shares"))
            else:
                qty = _parse_money(
                    _get_ci(
                        rec,
                        "Quantity",
                        "Available to Sell",
                        "Available Shares",
                        "Vested Shares",
                        "Shares Vested",
                        "Held Shares",
                        "Shares",
                        "Qty",
                    )
                )
            if qty is None or qty <= 0:
                continue
            mv = _parse_money(
                _get_ci(rec, "Market Value", "Current Value", "Vested Value", "Mkt Val", "Value")
            )
            cost = _parse_money(_get_ci(rec, "Cost Basis", "Vest Value", "Basis"))
            if cost is None:
                acq_px = _parse_money(_get_ci(rec, "Acquisition Price", "Vest FMV"))
                if acq_px is not None and acq_px > 0:
                    cost = qty * acq_px
            px = _parse_money(_get_ci(rec, "Price", "Current Price", "Market Price", "FMV"))

            entry = agg.setdefault(
                sym,
                {
                    "name": desc or sym,
                    "qty": Decimal("0"),
                    "mv": Decimal("0"),
                    "has_mv": False,
                    "cost": Decimal("0"),
                    "has_cost": False,
                    "px": px,
                },
            )
            entry["qty"] += qty
            if mv is not None:
                entry["mv"] += mv
                entry["has_mv"] = True
            if cost is not None:
                entry["cost"] += cost
                entry["has_cost"] = True
            if entry["px"] is None and px is not None:
                entry["px"] = px

    for sym, entry in sorted(agg.items()):
        qty = entry["qty"]
        mv_val = entry["mv"] if entry["has_mv"] else None
        cost_val = entry["cost"] if entry["has_cost"] else None
        px_val = entry["px"]
        if px_val is None and mv_val is not None and qty > 0:
            px_val = mv_val / qty
        bundle.positions.append(
            PositionSnapshot(
                captured_at=now,
                account_external_id=account.external_id,
                security_key=sym,
                ticker=sym,
                name=str(entry["name"])[:200],
                quantity=qty.quantize(Decimal("0.00000001"), rounding=ROUND_HALF_UP),
                unit_price=(
                    px_val.quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)
                    if px_val is not None
                    else None
                ),
                market_value=_round_money(mv_val) if mv_val is not None else None,
                cost_basis=_round_money(cost_val) if cost_val is not None else None,
                currency="USD",
                source="schwab_xlsx",
            )
        )

    if cash_bal is not None:
        bundle.balances.append(
            BalanceSnapshot(
                captured_at=now,
                account_external_id=account.external_id,
                balance=_round_money(cash_bal),
                available_balance=_round_money(cash_bal),
                currency="USD",
                source="schwab_xlsx",
            )
        )

    if not bundle.positions and not bundle.balances:
        hdr_hint = f" (saw columns: {', '.join(seen_headers)})" if seen_headers else ""
        raise ValueError(f"No vested Schwab positions found in .xlsx export{hdr_hint}")
    return bundle


def parse_schwab_json_export(
    raw_bytes: bytes,
    *,
    filename: str = "",
    account_label: str = "",
    account_override: CanonicalAccount | None = None,
) -> SchwabJsonImportBundle:
    """Parse a Charles Schwab JSON or EAC .xlsx export deterministically."""
    if not raw_bytes or len(raw_bytes) > MAX_SCHWAB_JSON_BYTES:
        raise ValueError("Schwab export file is empty or exceeds 10 MiB limit")
    if raw_bytes.startswith(b"PK\x03\x04") or filename.lower().endswith(".xlsx"):
        return _parse_schwab_xlsx_export(
            raw_bytes,
            filename=filename,
            account_label=account_label,
            account_override=account_override,
        )
    try:
        payload = json.loads(raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(
            "Invalid file — upload a Schwab History JSON or Equity Award Center .xlsx export"
        ) from exc

    account = account_override or _derive_account(
        payload, filename=filename, account_label=account_label
    )
    bundle = SchwabJsonImportBundle(account=account)
    now = datetime.now(UTC)

    # 1. Positions & optional cash balance
    pos_rows, cash_bal = _extract_position_rows(payload)
    for pos in pos_rows:
        instr = pos.get("instrument") if isinstance(pos.get("instrument"), dict) else {}
        sym_raw = _get_ci(pos, "Symbol", "Ticker") or (instr.get("symbol") if instr else None)
        desc_raw = _get_ci(pos, "Description", "Name") or (
            instr.get("description") if instr else None
        )
        sym = str(sym_raw or "").strip()
        desc = str(desc_raw or "").strip()
        if sym.lower() in _CASH_LABELS or desc.lower() in _CASH_LABELS:
            if "total" not in sym.lower() and "total" not in desc.lower():
                mv_cash = _parse_money(
                    _get_ci(pos, "Market Value", "Mkt Val", "MarketValue", "Amount", "Value")
                )
                if mv_cash is not None:
                    cash_bal = mv_cash
            continue

        cusip = str(_get_ci(pos, "CUSIP") or (instr.get("cusip") if instr else "") or "").strip()
        isin = (
            str(_get_ci(pos, "ISIN") or (instr.get("isin") if instr else "") or "").strip() or None
        )
        sec_key = cusip or sym.upper()
        if not sec_key:
            continue
        qty = _parse_money(_get_ci(pos, "Quantity", "Qty", "Shares", "longQuantity"))
        if qty is None:
            continue
        mv = _parse_money(_get_ci(pos, "Market Value", "Mkt Val", "MarketValue"))
        cost = _parse_money(_get_ci(pos, "Cost Basis", "CostBasis"))
        px = _parse_money(_get_ci(pos, "Price", "UnitPrice", "averagePrice"))
        if px is None and mv is not None and qty != 0:
            px = mv / qty
        bundle.positions.append(
            PositionSnapshot(
                captured_at=now,
                account_external_id=account.external_id,
                security_key=sec_key,
                isin=isin,
                ticker=sym.upper() or None,
                name=(desc or sym.upper() or sec_key)[:200],
                quantity=qty.quantize(Decimal("0.00000001"), rounding=ROUND_HALF_UP),
                unit_price=(
                    px.quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)
                    if px is not None
                    else None
                ),
                market_value=_round_money(mv) if mv is not None else None,
                cost_basis=_round_money(cost) if cost is not None else None,
                currency="USD",
                source="schwab_json",
            )
        )

    if cash_bal is not None:
        bundle.balances.append(
            BalanceSnapshot(
                captured_at=now,
                account_external_id=account.external_id,
                balance=_round_money(cash_bal),
                available_balance=_round_money(cash_bal),
                currency="USD",
                source="schwab_json",
            )
        )

    # 2. Brokerage transactions & tax events
    tx_rows = _extract_tx_rows(payload)
    bundle.raw_row_count = len(tx_rows) + len(pos_rows)
    seen_tx_sigs: Counter[str] = Counter()
    seen_ev_sigs: Counter[str] = Counter()
    skipped_actions: Counter[str] = Counter()

    for row in tx_rows:
        # Inspect ALL entries in Equity Award Center TransactionDetails (multi-lot vests/sales)
        details_list: list[dict[str, Any]] = []
        raw_details = _get_ci(row, "TransactionDetails")
        if isinstance(raw_details, list):
            for entry in raw_details:
                if isinstance(entry, dict):
                    inner = entry.get("Details")
                    details_list.append(inner if isinstance(inner, dict) else entry)
        detail: dict[str, Any] = details_list[0] if details_list else {}

        booked_d, trade_d = _parse_schwab_dates(
            _get_ci(row, "Date", "TradeDate", "TransactionDate")
            or _get_ci(detail, "VestDate", "AwardDate", "Date")
        )
        if booked_d is None or trade_d is None:
            skipped_actions["<missing date>"] += 1
            continue
        action = str(_get_ci(row, "Action", "Type") or "").strip()
        action_low = action.lower()
        # For RSU Deposit/Vest rows, use VestDate as canonical trade_date (matching RSU vest PDFs
        # and German payroll § 19 date) while preserving the depot Deposit Date as settlement_date.
        if action_low in {"deposit", "vest", "lapse", "release", "stock plan activity"}:
            _, vest_d = _parse_schwab_dates(_get_ci(detail, "VestDate"))
            if vest_d is not None:
                trade_d = vest_d
        award_id = str(_get_ci(detail, "AwardId", "GrantId") or "").strip()[:48] or None
        symbol = (
            str(_get_ci(row, "Symbol", "Ticker") or _get_ci(detail, "Symbol", "Ticker") or "")
            .strip()
            .upper()
            or None
        )
        desc = str(
            _get_ci(row, "Description") or _get_ci(detail, "Type") or action or "Schwab transaction"
        ).strip()
        top_qty = _parse_money(_get_ci(row, "Quantity", "Qty", "Shares", "NetSharesDeposited"))
        top_price = _parse_money(_get_ci(row, "Price", "FairMarketValuePrice", "SalePrice"))
        top_fees = _parse_money(
            _get_ci(row, "Fees & Comm", "FeesAndCommissions", "Fees", "Commission")
        )
        top_amount = _parse_money(
            _get_ci(row, "Amount", "NetAmount", "TotalAmount", "GrossProceeds")
        )

        lot_prices: list[Decimal] = []
        lot_qtys: list[Decimal] = []
        lot_weighted_num = Decimal("0")
        lot_weighted_den = Decimal("0")
        lot_tax_sum = Decimal("0")
        lot_fee_sum = Decimal("0")
        lot_amt_sum = Decimal("0")
        lot_rgl_sum = Decimal("0")
        lot_cost_basis_sum = Decimal("0")
        holding_periods: Counter[str] = Counter()
        has_lot_tax = False
        has_lot_fee = False
        has_lot_amt = False
        has_lot_rgl = False
        has_lot_cost_basis = False
        for d_item in details_list:
            lq = _parse_money(
                _get_ci(d_item, "NetSharesDeposited", "Shares", "SharesExercised", "Quantity")
            )
            # Check SalePrice BEFORE VestFairMarketValue so Sales use execution price, not vest FMV
            lp = _parse_money(
                _get_ci(
                    d_item,
                    "SalePrice",
                    "FairMarketValuePrice",
                    "VestFairMarketValue",
                    "SubscriptionFairMarketValue",
                    "Price",
                )
            )
            lt = _parse_money(_get_ci(d_item, "Taxes", "TaxWithholding", "TotalTaxes"))
            lf = _parse_money(_get_ci(d_item, "FeesAndCommissions", "Commission", "Fees"))
            la = _parse_money(_get_ci(d_item, "NetProceeds", "GrossProceeds", "Amount"))
            lrgl = _parse_money(_get_ci(d_item, "RealizedGainLoss"))
            lcb = _parse_money(_get_ci(d_item, "TotalCostBasis", "CostBasis"))
            hp = str(_get_ci(d_item, "HoldingPeriod") or "").strip()
            if hp:
                holding_periods[hp] += 1
            if lq is not None and lq != 0:
                lot_qtys.append(abs(lq))
            if lp is not None and lp != 0:
                lot_prices.append(abs(lp))
                w = abs(lq) if (lq is not None and lq != 0) else Decimal("1")
                lot_weighted_num += abs(lp) * w
                lot_weighted_den += w
            if lt is not None and lt != 0:
                lot_tax_sum += abs(lt)
                has_lot_tax = True
            if lf is not None and lf != 0:
                lot_fee_sum += abs(lf)
                has_lot_fee = True
            if la is not None and la != 0:
                lot_amt_sum += la
                has_lot_amt = True
            if lrgl is not None:
                lot_rgl_sum += lrgl
                has_lot_rgl = True
            if lcb is not None and lcb != 0:
                lot_cost_basis_sum += abs(lcb)
                has_lot_cost_basis = True

        # Extract OptionExerciseSummary.Details (Taxes, ExerciseCost, GrossProceeds)
        oes_raw = _get_ci(row, "OptionExerciseSummary")
        oes_det: dict[str, Any] = {}
        if isinstance(oes_raw, dict):
            inner_oes = oes_raw.get("Details")
            if isinstance(inner_oes, dict):
                oes_det = inner_oes
            elif isinstance(inner_oes, list) and inner_oes and isinstance(inner_oes[0], dict):
                oes_det = inner_oes[0]
        oes_taxes = _parse_money(_get_ci(oes_det, "Taxes", "TotalTaxes"))
        oes_exercise_cost = _parse_money(_get_ci(oes_det, "ExerciseCost"))
        oes_gross_proceeds = _parse_money(_get_ci(oes_det, "GrossProceeds"))
        if oes_taxes is not None and oes_taxes != 0 and not has_lot_tax:
            lot_tax_sum += abs(oes_taxes)
            has_lot_tax = True

        if len(details_list) > 1:
            bundle.multi_lot_rows += 1
            if len(set(lot_prices)) > 1:
                bundle.multi_lot_price_diffs += 1
            if (
                top_qty is not None
                and lot_qtys
                and abs(sum(lot_qtys) - abs(top_qty)) > Decimal("0.0001")
            ):
                bundle.multi_lot_qty_mismatches += 1
            if has_lot_tax:
                bundle.multi_lot_tax_rows += 1

        qty = (
            top_qty if top_qty is not None else (sum(lot_qtys, Decimal("0")) if lot_qtys else None)
        )
        price = (
            top_price
            if top_price is not None
            else ((lot_weighted_num / lot_weighted_den) if lot_weighted_den > 0 else None)
        )
        fees = top_fees if top_fees is not None else (lot_fee_sum if has_lot_fee else None)
        amount = top_amount if top_amount is not None else (lot_amt_sum if has_lot_amt else None)
        detail_tax = lot_tax_sum if has_lot_tax else None
        realized_gl: Decimal | None = _round_money(lot_rgl_sum) if has_lot_rgl else None
        if realized_gl is None and oes_gross_proceeds is not None and oes_exercise_cost is not None:
            realized_gl = _round_money(
                abs(oes_gross_proceeds)
                - abs(oes_exercise_cost)
                - (abs(fees) if fees is not None else Decimal("0"))
            )

        safe_payload: dict[str, Any] = {
            k: v
            for k, v in (
                ("Date", str(_get_ci(row, "Date") or "")),
                ("Action", action),
                ("Symbol", symbol),
                ("Description", desc[:200]),
                ("Quantity", str(qty) if qty is not None else None),
                ("Price", str(price) if price is not None else None),
                ("Fees & Comm", str(fees) if fees is not None else None),
                ("Amount", str(amount) if amount is not None else None),
                ("lot_count", len(details_list) if len(details_list) > 1 else None),
                (
                    "total_cost_basis",
                    str(_round_money(lot_cost_basis_sum)) if has_lot_cost_basis else None,
                ),
                (
                    "exercise_cost",
                    str(_round_money(abs(oes_exercise_cost)))
                    if oes_exercise_cost is not None
                    else None,
                ),
                ("holding_periods", dict(holding_periods) if holding_periods else None),
                ("award_id", award_id),
                ("source", "schwab_json"),
            )
            if v is not None
        }

        if amount is not None and amount != 0:
            q_amt = _round_money(amount)
            base_sig = f"{booked_d.isoformat()}|{action_low}|{symbol or ''}|{q_amt}|{desc[:120]}"
            seen_tx_sigs[base_sig] += 1
            occ = seen_tx_sigs[base_sig]
            dedup_tx = compute_tx_dedup_key(
                provider="schwab",
                account_external_id=account.external_id,
                provider_tx_id=None,
                booked_date=booked_d.isoformat(),
                amount=q_amt,
                currency="USD",
                description=f"{action} {symbol or ''} {desc}".strip()
                + (f" #{occ}" if occ > 1 else ""),
                counterparty=symbol,
            )
            bundle.transactions.append(
                CanonicalTransaction(
                    provider="schwab",
                    account_external_id=account.external_id,
                    booked_at=datetime.combine(booked_d, datetime.min.time(), tzinfo=UTC),
                    value_date=trade_d,
                    amount=q_amt,
                    currency="USD",
                    status=TransactionStatus.BOOKED,
                    counterparty_name=symbol or action or None,
                    description=f"{action}: {desc}" if action and action not in desc else desc,
                    merchant_raw=symbol or action or None,
                    dedup_key=dedup_tx,
                    raw_external_id=dedup_tx,
                    raw_payload=safe_payload,
                )
            )

        ev_type, is_tax = _map_action_to_event_type(action_low, desc.lower(), amount, qty)
        if ev_type is None:
            if amount is None or amount == 0:
                skipped_actions[action or "<empty>"] += 1
            continue

        tax_lines: list[CanonicalTaxLine] = []
        if is_tax and amount is not None and amount != 0:
            tax_lines.append(
                CanonicalTaxLine(
                    tax_type=BrokerageTaxType.WITHHOLDING_TAX,
                    jurisdiction="US",
                    amount=_round_money(abs(amount)),
                    currency="USD",
                )
            )
        elif detail_tax is not None and detail_tax != 0:
            tax_lines.append(
                CanonicalTaxLine(
                    tax_type=BrokerageTaxType.WITHHOLDING_TAX,
                    jurisdiction="US",
                    amount=_round_money(abs(detail_tax)),
                    currency="USD",
                )
            )
        ev_qty = (
            abs(qty).quantize(Decimal("0.00000001"), rounding=ROUND_HALF_UP)
            if (ev_type in _QTY_EVENTS and qty is not None and qty != 0)
            else None
        )
        ev_px = (
            abs(price).quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)
            if (price is not None and price != 0)
            else None
        )
        ev_fees = _round_money(abs(fees)) if (fees is not None and fees != 0) else None
        ev_net = _round_money(amount) if amount is not None else None
        ev_gross: Decimal | None = None
        if oes_gross_proceeds is not None:
            ev_gross = _round_money(abs(oes_gross_proceeds))
        elif ev_qty is not None and ev_px is not None:
            ev_gross = _round_money(ev_qty * ev_px)
        elif ev_net is not None:
            ev_gross = _round_money(abs(ev_net) + (ev_fees or Decimal("0")))

        ev_sig = (
            f"{trade_d.isoformat()}|{ev_type.value}|{symbol or ''}|{ev_qty}|{ev_net}|{desc[:80]}"
        )
        seen_ev_sigs[ev_sig] += 1
        ev_occ = seen_ev_sigs[ev_sig]
        dedup_ev = compute_tx_dedup_key(
            provider="schwab:json_ev",
            account_external_id=account.external_id,
            provider_tx_id=None,
            booked_date=trade_d.isoformat(),
            amount=ev_net or Decimal("0.0000"),
            currency="USD",
            description=f"{action}|{symbol or ''}|{ev_qty}|{desc}"
            + (f" #{ev_occ}" if ev_occ > 1 else ""),
            counterparty=symbol,
        )
        bundle.brokerage_events.append(
            CanonicalBrokerageEvent(
                provider="schwab",
                account_external_id=account.external_id,
                event_type=ev_type,
                ticker=symbol,
                name=(desc or symbol or action)[:200],
                quantity=ev_qty,
                unit_price=ev_px,
                gross_amount=ev_gross,
                net_amount=ev_net,
                fees=ev_fees,
                trade_currency="USD",
                settlement_currency="USD",
                trade_date=trade_d,
                settlement_date=booked_d if booked_d != trade_d else None,
                tax_year=trade_d.year,
                realized_gain_loss=realized_gl,
                dedup_key=dedup_ev,
                raw_external_id=dedup_ev,
                tax_lines=tax_lines,
                raw_payload=safe_payload,
            )
        )

    bundle.skipped_actions = dict(skipped_actions)
    if (
        not bundle.positions
        and not bundle.balances
        and not bundle.transactions
        and not bundle.brokerage_events
    ):
        raise ValueError(
            "No Schwab transactions or positions found in JSON file "
            "(expected BrokerageTransactions or Positions)"
        )
    return bundle
