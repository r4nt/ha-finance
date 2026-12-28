"""Official Deutsche Bundesbank / ECB daily reference FX rates (BBEX3) with local cache.

Fetches `https://api.statistiken.bundesbank.de/rest/data/BBEX3/D.<CCY>.EUR.BB.AC.000?format=sdmx_csv`
(1 EUR = X <CCY>, official daily ECB fixing published by Deutsche Bundesbank since 1999-01-04).
Strictly read-only HTTPS GET, atomic 0600 cache files, and fail-closed business-day lookback.
"""

from __future__ import annotations

import contextlib
import csv
import io
import json
import os
import tempfile
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal, InvalidOperation
from pathlib import Path

import httpx

from app.connectors.base import readonly_http_client

BUNDESBANK_HOST = "api.statistiken.bundesbank.de"
BUNDESBANK_BASE_URL = f"https://{BUNDESBANK_HOST}"
SUPPORTED_FX_CURRENCIES: frozenset[str] = frozenset(
    {"USD", "CHF", "GBP", "JPY", "CAD", "AUD", "SEK", "NOK", "DKK"}
)
_MAX_CSV_BYTES = 20 * 1024 * 1024
_MAX_LOOKBACK_DAYS = 10
_MIN_RECHECK_INTERVAL = timedelta(hours=1)


class FxRateError(RuntimeError):
    """Raised when official Bundesbank FX rates cannot be fetched or resolved."""


def parse_bundesbank_sdmx_csv(csv_text: str) -> dict[str, str]:
    """Parse Bundesbank BBEX3 SDMX-CSV into `{YYYY-MM-DD: decimal_rate_str}` (1 EUR = X CCY)."""
    text = csv_text.lstrip("\ufeff")
    reader = csv.DictReader(io.StringIO(text), delimiter=";")
    if not reader.fieldnames or "TIME_PERIOD" not in reader.fieldnames:
        raise FxRateError("Unexpected Bundesbank CSV format (missing TIME_PERIOD column)")
    if "OBS_VALUE" not in reader.fieldnames:
        raise FxRateError("Unexpected Bundesbank CSV format (missing OBS_VALUE column)")

    rates: dict[str, str] = {}
    for row in reader:
        raw_dt = (row.get("TIME_PERIOD") or "").strip()
        raw_val = (row.get("OBS_VALUE") or "").strip()
        if not raw_dt or not raw_val or raw_val == ".":
            continue
        try:
            parsed_dt = date.fromisoformat(raw_dt)
            dec = Decimal(raw_val.replace(",", "."))
        except (ValueError, InvalidOperation):
            continue
        if not dec.is_finite() or dec <= 0:
            continue
        rates[parsed_dt.isoformat()] = str(dec)
    if not rates:
        raise FxRateError("Bundesbank CSV contained no valid FX rates")
    return rates


class BundesbankFxStore:
    """Cached store of official Bundesbank / ECB daily reference rates (1 EUR = X CCY)."""

    def __init__(
        self,
        cache_dir: Path,
        *,
        http_client_factory: Callable[[], httpx.AsyncClient] | None = None,
    ) -> None:
        self._dir = cache_dir
        self._dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self._dir, 0o700)
        self._http_client_factory = http_client_factory or (
            lambda: readonly_http_client(
                base_url=BUNDESBANK_BASE_URL,
                allowed_hosts={BUNDESBANK_HOST},
                timeout=30.0,
            )
        )
        self._memory: dict[str, dict[str, str]] = {}

    def _cache_path(self, currency: str) -> Path:
        ccy = currency.strip().upper()
        if ccy not in SUPPORTED_FX_CURRENCIES:
            raise FxRateError(f"Unsupported FX currency for Bundesbank BBEX3: {currency!r}")
        return self._dir / f"BBEX3_D_{ccy}_EUR.json"

    def _load_cache_payload(self, currency: str) -> dict[str, object] | None:
        path = self._cache_path(currency)
        if not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict) or not isinstance(data.get("rates"), dict):
            return None
        return data

    def _save_cache_payload(self, currency: str, rates: dict[str, str]) -> dict[str, object]:
        path = self._cache_path(currency)
        sorted_dates = sorted(rates)
        payload: dict[str, object] = {
            "series": f"BBEX3.D.{currency.upper()}.EUR.BB.AC.000",
            "source": "Deutsche Bundesbank / ECB",
            "currency": currency.upper(),
            "fetched_at": datetime.now(UTC).isoformat(),
            "min_date": sorted_dates[0],
            "max_date": sorted_dates[-1],
            "count": len(rates),
            "rates": rates,
        }
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(dir=self._dir, prefix=".fx_", suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_name, path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise
        self._memory[currency.upper()] = rates
        return payload

    def get_cache_info(self, currency: str) -> dict[str, object] | None:
        payload = self._load_cache_payload(currency)
        if payload is None:
            return None
        rates = payload.get("rates")
        max_date = str(payload.get("max_date") or "")
        latest_rate = rates.get(max_date) if isinstance(rates, dict) and max_date else None
        return {
            "series": payload.get("series"),
            "currency": payload.get("currency"),
            "fetched_at": payload.get("fetched_at"),
            "min_date": payload.get("min_date"),
            "max_date": max_date,
            "latest_rate": latest_rate,
            "count": payload.get("count"),
        }

    async def refresh_currency(self, currency: str) -> dict[str, object]:
        """Download full daily Bundesbank BBEX3 history for `currency` and save to local cache."""
        ccy = currency.strip().upper()
        if ccy not in SUPPORTED_FX_CURRENCIES:
            raise FxRateError(f"Unsupported FX currency for Bundesbank BBEX3: {currency!r}")
        url_path = f"/rest/data/BBEX3/D.{ccy}.EUR.BB.AC.000?format=sdmx_csv"
        try:
            async with (
                self._http_client_factory() as client,
                client.stream("GET", url_path, headers={"Accept": "text/csv"}) as resp,
            ):
                if resp.status_code != 200:
                    raise FxRateError(
                        f"Bundesbank FX download failed for {ccy} (HTTP {resp.status_code})"
                    )
                buf = bytearray()
                async for chunk in resp.aiter_bytes():
                    if len(buf) + len(chunk) > _MAX_CSV_BYTES:
                        raise FxRateError("Bundesbank FX CSV exceeded 20 MiB limit")
                    buf.extend(chunk)
        except httpx.HTTPError as exc:
            raise FxRateError(f"Bundesbank FX network error ({type(exc).__name__})") from exc

        rates = parse_bundesbank_sdmx_csv(buf.decode("utf-8", errors="replace"))
        return self._save_cache_payload(ccy, rates)

    async def ensure_loaded(
        self, currency: str, *, max_needed_date: date | None = None, force: bool = False
    ) -> dict[str, str]:
        ccy = currency.strip().upper()
        if ccy == "EUR":
            return {}
        if not force:
            payload = self._load_cache_payload(ccy)
            if payload is not None:
                rates_obj = payload.get("rates")
                fetched_raw = str(payload.get("fetched_at") or "")
                max_dt_raw = str(payload.get("max_date") or "")
                age = timedelta(days=999)
                with contextlib.suppress(ValueError):
                    age = datetime.now(UTC) - datetime.fromisoformat(fetched_raw)
                covers_exact = True
                if max_needed_date is not None and max_dt_raw:
                    try:
                        covers_exact = date.fromisoformat(max_dt_raw) >= max_needed_date
                    except ValueError:
                        covers_exact = False
                # Reuse cache if it already covers the needed date, or if we just refreshed (<1h)
                # (avoids re-fetching on weekends/holidays before the next ECB business-day fixing).
                if isinstance(rates_obj, dict) and (covers_exact or age < _MIN_RECHECK_INTERVAL):
                    typed = {str(k): str(v) for k, v in rates_obj.items()}
                    self._memory[ccy] = typed
                    return typed

        saved = await self.refresh_currency(ccy)
        rates_raw = saved.get("rates")
        if not isinstance(rates_raw, dict):
            raise FxRateError(f"Failed to load Bundesbank rates for {ccy}")
        return {str(k): str(v) for k, v in rates_raw.items()}

    def lookup_rate(self, currency: str, target_date: date) -> tuple[Decimal, date]:
        """Resolve official ECB/Bundesbank rate (1 EUR = X CCY) on or before `target_date`.

        For weekends and bank holidays, falls back to the most recent prior official fixing
        (up to 10 calendar days), returning `(rate, effective_rate_date)`.
        """
        ccy = currency.strip().upper()
        if ccy == "EUR":
            return Decimal("1"), target_date
        rates = self._memory.get(ccy)
        if rates is None:
            payload = self._load_cache_payload(ccy)
            raw_rates = payload.get("rates") if payload is not None else None
            if not isinstance(raw_rates, dict):
                raise FxRateError(f"Bundesbank FX cache not loaded for {ccy}")
            rates = {str(k): str(v) for k, v in raw_rates.items()}
            self._memory[ccy] = rates

        for delta in range(_MAX_LOOKBACK_DAYS + 1):
            probe = target_date - timedelta(days=delta)
            raw_val = rates.get(probe.isoformat())
            if raw_val is not None:
                return Decimal(raw_val), probe
        raise FxRateError(
            f"No official Bundesbank FX rate found for {ccy} within "
            f"{_MAX_LOOKBACK_DAYS} days on/before {target_date.isoformat()}"
        )
