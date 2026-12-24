"""Publish HA sensors and proactive re-auth notifications via the Supervisor Core API."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

import httpx

from app.config import Settings
from app.domain.models import AuthState, AuthStatus

logger = logging.getLogger(__name__)
SUPERVISOR_CORE_API = "http://supervisor/core/api"


class HASupervisorClient:
    """Thin client for HA Supervisor Core API; becomes a clean no-op outside HA OS."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._token = settings.supervisor_token
        self._enabled = bool(self._token)
        self._transport = transport

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
        }

    async def publish_sensor(
        self, entity_id: str, state: Any, attributes: dict[str, Any] | None = None
    ) -> None:
        if not self._enabled:
            return
        try:
            async with httpx.AsyncClient(timeout=10.0, transport=self._transport) as client:
                resp = await client.post(
                    f"{SUPERVISOR_CORE_API}/states/{entity_id}",
                    headers=self._headers(),
                    json={"state": str(state), "attributes": attributes or {}},
                )
                resp.raise_for_status()
        except Exception:
            logger.warning("Failed to publish HA sensor %s", entity_id, exc_info=True)

    async def notify_persistent(self, notification_id: str, title: str, message: str) -> None:
        if not self._enabled:
            return
        try:
            async with httpx.AsyncClient(timeout=10.0, transport=self._transport) as client:
                resp = await client.post(
                    f"{SUPERVISOR_CORE_API}/services/persistent_notification/create",
                    headers=self._headers(),
                    json={
                        "notification_id": notification_id,
                        "title": title,
                        "message": message,
                    },
                )
                resp.raise_for_status()
        except Exception:
            logger.warning("Failed to send HA persistent notification", exc_info=True)

    async def dismiss_persistent(self, notification_id: str) -> None:
        if not self._enabled:
            return
        try:
            async with httpx.AsyncClient(timeout=10.0, transport=self._transport) as client:
                resp = await client.post(
                    f"{SUPERVISOR_CORE_API}/services/persistent_notification/dismiss",
                    headers=self._headers(),
                    json={"notification_id": notification_id},
                )
                resp.raise_for_status()
        except Exception:
            logger.warning("Failed to dismiss HA persistent notification", exc_info=True)

    async def sync_health_to_ha(
        self,
        *,
        unclassified_count: int,
        auth_statuses: list[AuthStatus],
        sync_succeeded: bool = False,
    ) -> None:
        await self.publish_sensor(
            "sensor.ha_finance_unclassified_count",
            unclassified_count,
            {
                "friendly_name": "ha-finance Unclassified Transactions",
                "icon": "mdi:tag-outline",
                "state_class": "measurement",
            },
        )
        if sync_succeeded:
            await self.publish_sensor(
                "sensor.ha_finance_last_sync",
                datetime.now(UTC).isoformat(),
                {
                    "friendly_name": "ha-finance Last Sync",
                    "device_class": "timestamp",
                    "icon": "mdi:bank-transfer",
                },
            )

        overall = "ok"
        alerts: list[str] = []
        details: dict[str, Any] = {}
        for st in auth_statuses:
            key = f"{st.provider}:{st.account_label}"
            details[key] = {
                "state": st.state.value,
                "days_remaining": st.days_remaining,
                "message": st.message,
            }
            if st.state == AuthState.AUTH_REQUIRED:
                overall = "auth_required"
                alerts.append(f"{key}: {st.message}")
            elif st.state == AuthState.EXPIRING_SOON and overall != "auth_required":
                overall = "expiring_soon"
                alerts.append(f"{key}: {st.message}")

        await self.publish_sensor(
            "sensor.ha_finance_auth_status",
            overall,
            {
                "friendly_name": "ha-finance Auth Status",
                "icon": "mdi:shield-key-outline",
                "connectors": details,
            },
        )

        if alerts:
            await self.notify_persistent(
                "ha_finance_reauth",
                "ha-finance: Re-authentication needed",
                "\n".join(f"- {a}" for a in alerts),
            )
        else:
            await self.dismiss_persistent("ha_finance_reauth")
