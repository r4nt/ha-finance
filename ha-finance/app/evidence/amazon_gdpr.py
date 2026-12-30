"""Amazon GDPR 'Request Your Data' Order History CSV / ZIP parser & transaction matcher.

Supports Retail.OrderHistory.*.csv and Digital Orders.csv (both raw CSV and Amazon ZIP exports).
Stores structured line items in EvidenceKVStore (source_type='amazon_order_csv') so both the
deterministic static matcher and AI agents over MCP/REST can cross-check and split orders.
"""

from __future__ import annotations

import contextlib
import csv
import io
import re
import zipfile
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from decimal import Decimal, InvalidOperation
from typing import Any
from uuid import UUID

_MAX_ZIP_FILES = 50
_MAX_UNCOMPRESSED_BYTES = 150 * 1024 * 1024
_AMAZON_ORDER_ID_RE = re.compile(r"\b((?:\d{3}|D\d{2})-\d{7}-\d{7})\b", re.IGNORECASE)
_AMAZON_TX_RE = re.compile(r"(?:\bamazon\b|\bamzn\b)", re.IGNORECASE)
_CARD_DATE_VOM_RE = re.compile(r"\bvom\s+(\d{2})\.(\d{2})\.(\d{4})\b", re.IGNORECASE)


@dataclass
class AmazonOrderItem:
    product_name: str
    quantity: int
    unit_price: Decimal | None
    total_owed: Decimal
    asin: str = ""
    ship_date: date | None = None
    currency: str = "EUR"

    def to_dict(self) -> dict[str, Any]:
        return {
            "product_name": self.product_name,
            "quantity": self.quantity,
            "unit_price": f"{self.unit_price:.2f}" if self.unit_price is not None else None,
            "total_owed": f"{self.total_owed:.2f}",
            "asin": self.asin,
            "ship_date": self.ship_date.isoformat() if self.ship_date else None,
            "currency": self.currency,
        }


@dataclass
class AmazonOrderRecord:
    order_id: str
    order_date: date
    currency: str = "EUR"
    website: str = ""
    source_file: str = ""
    items: list[AmazonOrderItem] = field(default_factory=list)
    total_owed: Decimal = Decimal("0.00")
    ship_dates: list[date] = field(default_factory=list)
    shipment_totals: list[tuple[date, Decimal]] = field(default_factory=list)

    def finalize(self) -> None:
        self.total_owed = sum((it.total_owed for it in self.items), Decimal("0.00")).quantize(
            Decimal("0.01")
        )
        by_ship: dict[date, Decimal] = {}
        for it in self.items:
            if it.ship_date is not None:
                by_ship[it.ship_date] = (
                    by_ship.get(it.ship_date, Decimal("0.00")) + it.total_owed
                ).quantize(Decimal("0.01"))
        self.ship_dates = sorted(by_ship.keys())
        self.shipment_totals = sorted(by_ship.items(), key=lambda x: x[0])

    def to_kv_payload(self, *, account_alias: str = "amazon_gdpr") -> dict[str, Any]:
        """Build a clean KV payload compatible with both UI inspection and MCP get_evidence."""
        evidence_key = f"amazon_csv:{self.order_id}"
        n = len(self.items)
        if n == 1:
            it0 = self.items[0]
            qty_prefix = f"{it0.quantity} " if it0.quantity > 1 else ""
            subj = f"Amazon Order CSV: {qty_prefix}„{it0.product_name[:90]}“"
        elif n > 1:
            subj = (
                f"Amazon Order CSV: „{self.items[0].product_name[:75]}“ und {n - 1} weitere Artikel"
            )
        else:
            subj = f"Amazon Order CSV: {self.order_id}"

        lines = [
            f"Amazon Order ID : {self.order_id}",
            f"Order Date      : {self.order_date.isoformat()}",
        ]
        if self.ship_dates:
            lines.append(f"Ship Date(s)    : {', '.join(d.isoformat() for d in self.ship_dates)}")
        lines.append(f"Order Total     : {self.total_owed:.2f} {self.currency}")
        if self.website:
            lines.append(f"Marketplace     : {self.website}")
        lines.append("")
        lines.append("Line Items:")
        for idx, it in enumerate(self.items, start=1):
            ship_str = f" [shipped {it.ship_date.isoformat()}]" if it.ship_date else ""
            asin_str = f" ({it.asin})" if it.asin else ""
            lines.append(
                f"  {idx}. {it.quantity}x {it.product_name}{asin_str} — "
                f"{it.total_owed:.2f} {it.currency}{ship_str}"
            )
        if len(self.shipment_totals) > 1:
            lines.append("")
            lines.append("Shipment Subtotals:")
            for sd, stot in self.shipment_totals:
                lines.append(f"  - {sd.isoformat()}: {stot:.2f} {self.currency}")

        body = "\n".join(lines)
        snippet = "; ".join(
            f"{it.quantity}x {it.product_name[:50]} ({it.total_owed:.2f} {it.currency})"
            for it in self.items[:3]
        )
        return {
            "evidence_key": evidence_key,
            "source_type": "amazon_order_csv",
            "source_file": self.source_file,
            "account_alias": account_alias,
            "order_id": self.order_id,
            "date": self.order_date.isoformat(),
            "from": self.website or "Amazon GDPR Order History CSV",
            "subject": subj,
            "snippet": snippet[:240],
            "text_body": body,
            "currency": self.currency,
            "total_owed": f"{self.total_owed:.2f}",
            "ship_dates": [d.isoformat() for d in self.ship_dates],
            "items": [it.to_dict() for it in self.items],
            "fetched_at": datetime.now(UTC).isoformat(),
        }

    @classmethod
    def from_kv_payload(cls, payload: dict[str, Any]) -> AmazonOrderRecord | None:
        """Reconstruct an AmazonOrderRecord from a stored EvidenceKVStore payload."""
        order_id = str(payload.get("order_id") or "").strip().upper()
        raw_date = str(payload.get("date") or "").strip()
        if not order_id or not raw_date:
            return None
        try:
            order_dt = date.fromisoformat(raw_date[:10])
        except ValueError:
            return None
        ccy = str(payload.get("currency") or "EUR").strip().upper()[:3] or "EUR"
        items: list[AmazonOrderItem] = []
        raw_items = payload.get("items")
        if isinstance(raw_items, list):
            for it in raw_items:
                if not isinstance(it, dict):
                    continue
                ship_dt: date | None = None
                if it.get("ship_date"):
                    try:
                        ship_dt = date.fromisoformat(str(it["ship_date"])[:10])
                    except ValueError:
                        ship_dt = None
                try:
                    owed = Decimal(str(it.get("total_owed") or "0")).quantize(Decimal("0.01"))
                except InvalidOperation:
                    owed = Decimal("0.00")
                upx: Decimal | None = None
                if it.get("unit_price") is not None:
                    try:
                        upx = Decimal(str(it["unit_price"])).quantize(Decimal("0.01"))
                    except InvalidOperation:
                        upx = None
                items.append(
                    AmazonOrderItem(
                        product_name=str(it.get("product_name") or "").strip(),
                        quantity=max(1, int(it.get("quantity") or 1)),
                        unit_price=upx,
                        total_owed=owed,
                        asin=str(it.get("asin") or "").strip(),
                        ship_date=ship_dt,
                        currency=str(it.get("currency") or ccy).strip().upper()[:3] or ccy,
                    )
                )
        rec = cls(
            order_id=order_id,
            order_date=order_dt,
            currency=ccy,
            website=str(payload.get("from") or ""),
            source_file=str(payload.get("source_file") or ""),
            items=items,
        )
        rec.finalize()
        if not items and payload.get("total_owed") is not None:
            with contextlib.suppress(InvalidOperation):
                rec.total_owed = Decimal(str(payload["total_owed"])).quantize(Decimal("0.01"))
        return rec


def _parse_money(raw: str | None) -> Decimal | None:
    if not raw:
        return None
    cleaned = raw.strip().strip("'\"")
    if not cleaned or cleaned.lower() in {"not available", "n/a", "-"}:
        return None
    cleaned = re.sub(r"[^0-9,.\-]", "", cleaned)
    if not cleaned:
        return None
    # Handle European decimal comma when no dot or comma is last separator
    if "," in cleaned and "." in cleaned:
        if cleaned.rfind(",") > cleaned.rfind("."):
            cleaned = cleaned.replace(".", "").replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    elif "," in cleaned:
        cleaned = cleaned.replace(",", ".")
    try:
        return Decimal(cleaned).quantize(Decimal("0.01"))
    except InvalidOperation:
        return None


def _parse_date(raw: str | None) -> date | None:
    if not raw:
        return None
    s = raw.strip().strip("'\"")
    if not s or s.lower() in {"not available", "not applicable", "n/a"}:
        return None
    # ISO formats: '2025-11-24T12:34:56Z', '2025-11-24 12:34:56 UTC', '2025-11-24'
    m_iso = re.match(r"^(\d{4})-(\d{2})-(\d{2})", s)
    if m_iso:
        try:
            return date(int(m_iso.group(1)), int(m_iso.group(2)), int(m_iso.group(3)))
        except ValueError:
            return None
    m_de = re.match(r"^(\d{1,2})\.(\d{1,2})\.(\d{4})", s)
    if m_de:
        try:
            return date(int(m_de.group(3)), int(m_de.group(2)), int(m_de.group(1)))
        except ValueError:
            return None
    m_us = re.match(r"^(\d{1,2})/(\d{1,2})/(\d{2,4})", s)
    if m_us:
        yr = int(m_us.group(3))
        if yr < 100:
            yr += 2000
        try:
            return date(yr, int(m_us.group(1)), int(m_us.group(2)))
        except ValueError:
            return None
    return None


def _pick_col(row: dict[str, str], *names: str) -> str:
    for n in names:
        val = row.get(n)
        if val is not None and val.strip():
            return val.strip()
    return ""


def parse_amazon_order_csv_text(
    text: str, *, source_file: str = "order_history.csv"
) -> list[AmazonOrderRecord]:
    """Parse one Amazon Retail or Digital Order History CSV string into grouped order records."""
    # Strip UTF-8 BOM if present
    cleaned = text.lstrip("\ufeff")
    reader = csv.DictReader(io.StringIO(cleaned))
    if not reader.fieldnames:
        return []

    orders_by_id: dict[str, AmazonOrderRecord] = {}
    for raw_row in reader:
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in raw_row.items() if k}
        oid = _pick_col(row, "order id", "order_id", "orderid", "bestellnummer")
        if not oid or not _AMAZON_ORDER_ID_RE.fullmatch(oid):
            continue
        status = _pick_col(row, "order status", "status").lower()
        if "cancel" in status or "storn" in status:
            continue

        order_date = _parse_date(
            _pick_col(row, "order date", "order_date", "orderdate", "bestelldatum")
        )
        if order_date is None:
            continue
        ship_date = _parse_date(
            _pick_col(row, "ship date", "ship_date", "shipdate", "versanddatum")
        )
        product = _pick_col(
            row,
            "product name",
            "productname",
            "title",
            "item name",
            "produktname",
            "artikelname",
        )
        if not product:
            product = f"Amazon item ({_pick_col(row, 'asin') or oid})"
        currency = (
            _pick_col(
                row,
                "currency",
                "our price currency",
                "ourpricecurrency",
                "basecurrencycode",
                "währung",
                "waehrung",
            )
            or "EUR"
        ).upper()[:3]
        website = _pick_col(row, "website", "marketplace")
        asin = _pick_col(row, "asin")

        qty_raw = _pick_col(
            row, "quantity", "original quantity", "originalquantity", "quantityordered", "menge"
        )
        try:
            qty = max(1, int(Decimal(qty_raw))) if qty_raw else 1
        except (InvalidOperation, ValueError):
            qty = 1

        unit_price = _parse_money(
            _pick_col(
                row,
                "unit price",
                "purchase price per unit",
                "our price",
                "ourprice",
                "ourpriceamount",
                "item subtotal",
                "price",
            )
        )
        total_owed = _parse_money(
            _pick_col(
                row,
                "total owed",
                "item total",
                "total price",
                "order total",
                "transactionamount",
                "componentprice",
                "our price",
                "ourprice",
                "ourpriceamount",
                "price",
            )
        )
        if total_owed is None:
            sub = _parse_money(_pick_col(row, "shipment item subtotal")) or Decimal("0.00")
            tax = _parse_money(_pick_col(row, "shipment item subtotal tax")) or Decimal("0.00")
            if sub > 0:
                total_owed = (sub + tax).quantize(Decimal("0.01"))
            elif unit_price is not None:
                total_owed = (unit_price * Decimal(qty)).quantize(Decimal("0.01"))
            else:
                total_owed = Decimal("0.00")

        rec = orders_by_id.get(oid)
        if rec is None:
            rec = AmazonOrderRecord(
                order_id=oid,
                order_date=order_date,
                currency=currency,
                website=website,
                source_file=source_file,
            )
            orders_by_id[oid] = rec
        new_item = AmazonOrderItem(
            product_name=product[:200],
            quantity=qty,
            unit_price=unit_price,
            total_owed=abs(total_owed),
            asin=asin,
            ship_date=ship_date,
            currency=currency,
        )
        # Amazon Digital Content Orders often emit duplicate 0.00 entitlement rows per order+ASIN
        if (
            oid.upper().startswith("D")
            and new_item.total_owed == Decimal("0.00")
            and any(
                it.product_name == new_item.product_name
                and it.asin == new_item.asin
                and it.total_owed == Decimal("0.00")
                for it in rec.items
            )
        ):
            continue
        rec.items.append(new_item)

    result = list(orders_by_id.values())
    for r in result:
        r.finalize()
    result.sort(key=lambda r: (r.order_date, r.order_id), reverse=True)
    return result


def parse_amazon_gdpr_upload(
    raw_bytes: bytes, *, filename: str = "upload.csv"
) -> list[AmazonOrderRecord]:
    """Parse an uploaded Amazon GDPR CSV or ZIP archive safely with zip-bomb limits."""
    lower = filename.lower()
    if lower.endswith(".zip") or raw_bytes[:4] == b"PK\x03\x04":
        orders_by_id: dict[str, AmazonOrderRecord] = {}
        total_uncompressed = 0
        csv_count = 0
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                name = info.filename
                if not name.lower().endswith(".csv"):
                    continue
                base = name.rsplit("/", 1)[-1].lower()
                base_norm = re.sub(r"[\s._-]+", "", base)
                full_norm = re.sub(r"[\s._-]+", "", name.lower())
                if "return" in base_norm or "invoic" in base_norm:
                    continue
                if not (
                    "orderhistory" in base_norm
                    or ("digital" in base_norm and ("order" in base_norm or "item" in base_norm))
                    or ("digitalordering" in full_norm and "item" in base_norm)
                    or ("retail" in base_norm and "order" in base_norm)
                ):
                    continue
                csv_count += 1
                if csv_count > _MAX_ZIP_FILES:
                    raise ValueError("ZIP archive contains too many order CSV files")
                total_uncompressed += info.file_size
                if total_uncompressed > _MAX_UNCOMPRESSED_BYTES:
                    raise ValueError("ZIP archive exceeds maximum uncompressed size (150 MiB)")
                data = zf.read(info)
                text = data.decode("utf-8-sig", errors="replace")
                for rec in parse_amazon_order_csv_text(text, source_file=base):
                    if rec.order_id not in orders_by_id:
                        orders_by_id[rec.order_id] = rec
        out = list(orders_by_id.values())
        out.sort(key=lambda r: (r.order_date, r.order_id), reverse=True)
        return out

    text = raw_bytes.decode("utf-8-sig", errors="replace")
    return parse_amazon_order_csv_text(text, source_file=filename)


def _effective_tx_date(tx: dict[str, Any]) -> date:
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


def match_amazon_orders_to_transactions(
    orders: list[AmazonOrderRecord],
    transactions: list[dict[str, Any]],
) -> list[tuple[UUID, str, str]]:
    """Deterministically match Amazon GDPR order records to Amazon bank/card transactions.

    Returns ``[(tx_id, evidence_key, match_kind)]`` where ``match_kind`` is one of:
    - ``"order_id"``: exact ``304-...`` / ``D01-...`` match in bank text
    - ``"amount_date"``: exact EUR/CCY total/shipment/item match within date window (for Visa/DKB)
    """
    by_oid = {o.order_id.upper(): o for o in orders}

    # Index candidate (currency, amount) -> list of (ref_date, order_id, priority)
    amt_index: dict[tuple[str, Decimal], list[tuple[date, str, int]]] = {}
    for o in orders:
        ccy = o.currency.upper()
        if o.total_owed > 0:
            ref_d = o.ship_dates[0] if o.ship_dates else o.order_date
            amt_index.setdefault((ccy, o.total_owed), []).append((ref_d, o.order_id, 0))
            if o.ship_dates and o.ship_dates[0] != o.order_date:
                amt_index.setdefault((ccy, o.total_owed), []).append((o.order_date, o.order_id, 0))
        for sd, stot in o.shipment_totals:
            if stot > 0 and stot != o.total_owed:
                amt_index.setdefault((ccy, stot), []).append((sd, o.order_id, 1))
        for it in o.items:
            if it.total_owed > 0 and it.total_owed != o.total_owed:
                ref_d = it.ship_date or o.order_date
                amt_index.setdefault((ccy, it.total_owed), []).append((ref_d, o.order_id, 2))

    links: list[tuple[UUID, str, str]] = []
    seen: set[tuple[UUID, str]] = set()

    for tx in transactions:
        txt = (
            f"{tx.get('counterparty_name') or ''} "
            f"{tx.get('merchant_raw') or ''} "
            f"{tx.get('description') or ''}"
        )
        if not _AMAZON_TX_RE.search(txt):
            continue
        tx_id = UUID(str(tx["id"]))

        # Pass 1: Exact Order ID in bank text (handles both 304-... and D01-...)
        oid_matches = [m.upper() for m in _AMAZON_ORDER_ID_RE.findall(txt)]
        matched_by_oid = False
        for oid in oid_matches:
            rec = by_oid.get(oid)
            if rec is not None:
                ev_key = f"amazon_csv:{rec.order_id}"
                if (tx_id, ev_key) not in seen:
                    seen.add((tx_id, ev_key))
                    links.append((tx_id, ev_key, "order_id"))
                matched_by_oid = True
        if matched_by_oid:
            continue

        # Pass 2: Date + Exact Amount match for Visa / DKB card charges without Order ID
        amt = Decimal(str(tx["amount"]))
        if amt >= 0:
            continue
        abs_amt = abs(amt).quantize(Decimal("0.01"))
        ccy = str(tx.get("currency") or "EUR").strip().upper()
        tx_d = _effective_tx_date(tx)

        candidates: list[tuple[int, int, str]] = []
        seen_oids: set[str] = set()
        for ref_d, oid, prio in amt_index.get((ccy, abs_amt), []):
            diff = (tx_d - ref_d).days
            if -2 <= diff <= 10 and oid not in seen_oids:
                seen_oids.add(oid)
                candidates.append((prio, abs(diff), oid))
        if not candidates:
            continue
        candidates.sort(key=lambda c: (c[0], c[1], c[2]))
        # Link up to 3 candidates if tied so LLM can cross-check (prioritizing order total)
        best_prio = candidates[0][0]
        top_cands = [c for c in candidates if c[0] == best_prio][:3]
        for _, _, oid in top_cands:
            ev_key = f"amazon_csv:{oid}"
            if (tx_id, ev_key) not in seen:
                seen.add((tx_id, ev_key))
                links.append((tx_id, ev_key, "amount_date"))

    return links
