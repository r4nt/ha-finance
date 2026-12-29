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

logger = logging.getLogger(__name__)

_GMAIL_RESERVED_OPERATORS = frozenset({"or", "and", "not", "around"})
_AMAZON_ORDER_ID_RE = re.compile(r"\b((?:\d{3}|D\d{2})-\d{7}-\d{7})\b", re.IGNORECASE)
_STRICT_AMAZON_ORDER_ID_RE = re.compile(r"^(?:\d{3}|D\d{2})-\d{7}-\d{7}$", re.IGNORECASE)
_CARD_DATE_VOM_RE = re.compile(r"\bvom\s+(\d{2})\.(\d{2})\.(\d{4})\b", re.IGNORECASE)
_MERCHANT_NOISE_TOKENS = frozenset(
    {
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
    }
)


class EvidenceRateLimitError(RuntimeError):
    """Raised when on-demand agent Gmail searches exceed sliding-window rate limits."""


def format_amount_variants(amount: Decimal) -> list[str]:
    """Generate German and US amount strings (e.g. '19,99', '19.99', '1.234,56', '1,234.56')."""
    abs_amt = abs(amount).quantize(Decimal("0.01"))
    us_plain = f"{abs_amt:.2f}"
    de_plain = us_plain.replace(".", ",")
    variants = [de_plain, us_plain]

    if abs_amt >= Decimal("1000.00"):
        us_grouped = f"{abs_amt:,.2f}"
        de_grouped = us_grouped.replace(",", "_").replace(".", ",").replace("_", ".")
        variants.extend([de_grouped, us_grouped])

    seen: list[str] = []
    for v in variants:
        if v not in seen:
            seen.append(v)
    return seen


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

    amount_terms = [f'"{v}"' for v in format_amount_variants(amount)]
    platform_anchor = _extract_opaque_platform_anchor(merchant_text, description)
    order_match = _AMAZON_ORDER_ID_RE.search(f"{merchant_text} {description}")
    if order_match:
        order_term = f'"{order_match.group(1)}"'
        if order_term not in amount_terms:
            amount_terms.append(order_term)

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
            days_before=d_before,
            days_after=d_after,
            max_per_account=max(1, min(max_per_account, 10)),
        )

        narrow_q = build_deterministic_gmail_query(
            booked_date=b_date,
            amount=amount,
            merchant_text=merchant_text,
            description=description,
            days_before=validated.days_before,
            days_after=validated.days_after,
            extra_keywords=validated.keywords or None,
            narrow_by_merchant=not validated.keywords,
        )
        broad_q = build_deterministic_gmail_query(
            booked_date=b_date,
            amount=amount,
            merchant_text=merchant_text,
            description=description,
            days_before=validated.days_before,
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
