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

    def __init__(self, settings: Settings) -> None:
        self._token = settings.supervisor_token
        self._enabled = bool(self._token)

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
        }

    async def _post(
        self,
        path: str,
        payload: dict[str, Any],
        *,
        action_desc: str,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if not self._enabled:
            return
        try:
            if client is not None:
                resp = await client.post(
                    f"{SUPERVISOR_CORE_API}{path}", headers=self._headers(), json=payload
                )
                resp.raise_for_status()
            else:
                async with httpx.AsyncClient(timeout=10.0, trust_env=False) as local_client:
                    resp = await local_client.post(
                        f"{SUPERVISOR_CORE_API}{path}", headers=self._headers(), json=payload
                    )
                    resp.raise_for_status()
        except Exception:
            logger.warning("Failed to %s", action_desc, exc_info=True)

    async def publish_sensor(
        self,
        entity_id: str,
        state: Any,
        attributes: dict[str, Any] | None = None,
        *,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        await self._post(
            f"/states/{entity_id}",
            {"state": str(state), "attributes": attributes or {}},
            action_desc=f"publish HA sensor {entity_id}",
            client=client,
        )

    async def notify_persistent(
        self,
        notification_id: str,
        title: str,
        message: str,
        *,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        await self._post(
            "/services/persistent_notification/create",
            {"notification_id": notification_id, "title": title, "message": message},
            action_desc="send HA persistent notification",
            client=client,
        )

    async def dismiss_persistent(
        self, notification_id: str, *, client: httpx.AsyncClient | None = None
    ) -> None:
        await self._post(
            "/services/persistent_notification/dismiss",
            {"notification_id": notification_id},
            action_desc="dismiss HA persistent notification",
            client=client,
        )

    async def sync_health_to_ha(
        self,
        *,
        unclassified_count: int,
        auth_statuses: list[AuthStatus],
        sync_succeeded: bool = False,
    ) -> None:
        if not self._enabled:
            return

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

        async with httpx.AsyncClient(timeout=10.0, trust_env=False) as client:
            await self.publish_sensor(
                "sensor.ha_finance_unclassified_count",
                unclassified_count,
                {
                    "friendly_name": "ha-finance Unclassified Transactions",
                    "icon": "mdi:tag-outline",
                    "state_class": "measurement",
                },
                client=client,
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
                    client=client,
                )
            await self.publish_sensor(
                "sensor.ha_finance_auth_status",
                overall,
                {
                    "friendly_name": "ha-finance Auth Status",
                    "icon": "mdi:shield-key-outline",
                    "connectors": details,
                },
                client=client,
            )
            if alerts:
                await self.notify_persistent(
                    "ha_finance_reauth",
                    "ha-finance: Re-authentication needed",
                    "\n".join(f"- {a}" for a in alerts),
                    client=client,
                )
            else:
                await self.dismiss_persistent("ha_finance_reauth", client=client)
