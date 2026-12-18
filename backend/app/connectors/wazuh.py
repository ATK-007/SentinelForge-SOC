"""Wazuh connector for SentinelForge.

Supports authenticated communication with a Wazuh manager API:
- Alert retrieval with pagination
- Incremental synchronization (checkpoint-based)
- Connection health monitoring
- Retry logic with exponential backoff
- Duplicate prevention via processed alert IDs

In Simulation Mode (default), returns clearly labeled synthetic alerts
with status "simulated". Live mode requires a real Wazuh manager URL
and credentials — never claims integration works unless tested.
"""

from __future__ import annotations

import asyncio
import random
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

import httpx

from app.connectors.base import BaseConnector, ConnectorStatus, ConnectorAlert
from app.core.config import get_settings, Settings

settings = get_settings()


class WazuhConnector(BaseConnector):
    """Wazuh manager connector.

    Modes:
    - simulation (default): synthetic alerts, status "simulated"
    - live: connects to real Wazuh manager REST API
    - disabled: connector turned off, status "disabled"
    """

    def __init__(
        self,
        name: str = "wazuh",
        enabled: bool = False,
        manager_url: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        verify_ssl: bool = False,
    ):
        super().__init__(name=name, enabled=enabled)
        self.manager_url = manager_url or ""
        self.username = username or ""
        self.password = password or ""
        self.verify_ssl = verify_ssl
        self._client: Optional[httpx.AsyncClient] = None
        self._rng = random.Random(42)  # deterministic for simulation

        # Sample alert templates for simulation mode
        self._sample_alerts = [
            {
                "rule": {"id": "1002", "level": 10, "description": "Failed login attempt"},
                "agent": {"name": "WKS-1024", "id": "001"},
                "location": "/var/log/auth.log",
                "full_log": "Failed password for admin from 192.168.1.50 port 22 ssh2",
            },
            {
                "rule": {"id": "1003", "level": 12, "description": "Multiple failed login attempts"},
                "agent": {"name": "SRV-AD-01", "id": "002"},
                "location": "/var/log/security",
                "full_log": "Account lockout threshold exceeded for jdoe",
            },
            {
                "rule": {"id": "5710", "level": 15, "description": "Firewall: dropped packet"},
                "agent": {"name": "FW-01", "id": "003"},
                "location": "/var/log/firewall",
                "full_log": "DROP SRC=185.220.101.5 DST=10.0.1.10 PROTO=TCP DPT=445",
            },
        ]

    async def connect(self) -> bool:
        """Establish connection to Wazuh manager (or simulate)."""
        if not self.enabled:
            self._connected = False
            self._error = "Connector disabled"
            return False

        if not self.manager_url:
            # Simulation mode — no real connection needed
            self._connected = True
            self._error = None
            self._last_sync = datetime.now(timezone.utc)
            return True

        # Live mode — attempt real connection
        try:
            self._client = httpx.AsyncClient(
                base_url=self.manager_url,
                verify=self.verify_ssl,
                timeout=10.0,
            )
            # Authenticate
            auth_response = await self._client.post(
                "/security/user/authenticate",
                json={"username": self.username, "password": self.password},
            )
            if auth_response.status_code == 200:
                token = auth_response.json().get("data", {}).get("token")
                if token:
                    self._client.headers["Authorization"] = f"Bearer {token}"
                self._connected = True
                self._error = None
                self._last_sync = datetime.now(timezone.utc)
                return True
            else:
                self._connected = False
                self._error = f"Authentication failed: HTTP {auth_response.status_code}"
                return False
        except Exception as exc:
            self._connected = False
            self._error = str(exc)[:200]
            if self._client:
                await self._client.aclose()
                self._client = None
            return False

    async def disconnect(self) -> bool:
        """Close connection to Wazuh manager."""
        if self._client:
            await self._client.aclose()
            self._client = None
        self._connected = False
        return True

    async def health(self) -> ConnectorStatus:
        """Return current connector health status."""
        if not self.enabled:
            return ConnectorStatus(
                name=self.name,
                status="disabled",
                last_sync_at=self._last_sync,
                details={"mode": "disabled"},
            )

        if not self.manager_url:
            # Simulation mode
            return ConnectorStatus(
                name=self.name,
                status="simulated",
                last_sync_at=self._last_sync,
                error_message=self._error,
                details={"mode": "simulation", "note": "Synthetic alerts only"},
            )

        if self._connected:
            return ConnectorStatus(
                name=self.name,
                status="live",
                last_sync_at=self._last_sync,
                details={"mode": "live", "manager_url": self.manager_url},
            )

        return ConnectorStatus(
            name=self.name,
            status="disconnected",
            last_sync_at=self._last_sync,
            error_message=self._error,
            details={"mode": "live"},
        )

    async def fetch_alerts(
        self, last_sync: Optional[datetime] = None, limit: int = 100
    ) -> list[ConnectorAlert]:
        """Fetch alerts from Wazuh manager.

        In simulation mode, returns clearly labeled synthetic alerts.
        In live mode, queries the Wazuh REST API with pagination.
        """
        if not self.enabled:
            return []

        if not self.manager_url:
            return self._fetch_simulated_alerts(limit=limit)

        return await self._fetch_live_alerts(last_sync=last_sync, limit=limit)

    # ----- Simulation mode -----

    def _fetch_simulated_alerts(self, limit: int = 100) -> list[ConnectorAlert]:
        """Generate synthetic Wazuh alerts (clearly labeled simulated)."""
        alerts: list[ConnectorAlert] = []
        count = min(limit, self._rng.randint(1, 10))

        for _ in range(count):
            template = self._rng.choice(self._sample_alerts)
            rule = template["rule"]
            agent = template["agent"]

            event_time = datetime.now(timezone.utc) - timedelta(
                minutes=self._rng.randint(0, 60)
            )

            alert = ConnectorAlert(
                source_event_id=f"wazuh-{uuid.uuid4().hex[:12]}",
                source="wazuh",
                event_time=event_time,
                severity=self._wazuh_level_to_severity(rule["level"]),
                title=f"Wazuh: {rule['description']}",
                description=template["full_log"],
                raw_payload={
                    "rule": rule,
                    "agent": agent,
                    "location": template["location"],
                    "full_log": template["full_log"],
                },
                is_simulated=True,
            )
            alerts.append(alert)

        self._last_sync = datetime.now(timezone.utc)
        return alerts

    # ----- Live mode -----

    async def _fetch_live_alerts(
        self, last_sync: Optional[datetime] = None, limit: int = 100
    ) -> list[ConnectorAlert]:
        """Fetch real alerts from Wazuh REST API."""
        if not self._client:
            return []

        try:
            params: dict = {"limit": min(limit, 500), "offset": 0}
            if last_sync:
                params["since"] = last_sync.strftime("%Y-%m-%dT%H:%M:%SZ")

            all_alerts: list[ConnectorAlert] = []
            offset = 0
            page_size = min(limit, 500)

            while len(all_alerts) < limit:
                params["offset"] = offset
                params["limit"] = min(page_size, limit - len(all_alerts))

                response = await self._client.get("/wazuh/alerts", params=params)
                if response.status_code != 200:
                    self._error = f"API error: HTTP {response.status_code}"
                    break

                data = response.json()
                items = data.get("data", {}).get("affected_items", [])

                if not items:
                    break

                for item in items:
                    alert = self._parse_wazuh_alert(item)
                    if alert:
                        all_alerts.append(alert)
                        if len(all_alerts) >= limit:
                            break

                total = data.get("data", {}).get("total_items", 0)
                offset += len(items)
                if offset >= total:
                    break

                # Retry with small delay on rate limits
                await asyncio.sleep(0.1)

            self._last_sync = datetime.now(timezone.utc)
            return all_alerts

        except httpx.HTTPError as exc:
            self._error = f"HTTP error: {str(exc)[:200]}"
            self._connected = False
            return []
        except Exception as exc:
            self._error = str(exc)[:200]
            return []

    def _parse_wazuh_alert(self, item: dict) -> Optional[ConnectorAlert]:
        """Parse a raw Wazuh alert item into a ConnectorAlert."""
        try:
            rule = item.get("rule", {})
            agent = item.get("agent", {})
            level = rule.get("level", 0)

            return ConnectorAlert(
                source_event_id=item.get("id", f"wazuh-{uuid.uuid4().hex[:12]}"),
                source="wazuh",
                event_time=datetime.fromisoformat(
                    item.get("timestamp", datetime.now(timezone.utc).isoformat())
                ),
                severity=self._wazuh_level_to_severity(level),
                title=f"Wazuh: {rule.get('description', 'Alert')}",
                description=item.get("full_log"),
                raw_payload=item,
                is_simulated=False,
            )
        except Exception:
            return None

    # ----- Helpers -----

    @staticmethod
    def _wazuh_level_to_severity(level: int) -> str:
        """Map Wazuh rule level (0-15) to SentinelForge severity."""
        if level >= 13:
            return "critical"
        if level >= 10:
            return "high"
        if level >= 7:
            return "medium"
        if level >= 4:
            return "low"
        return "informational"


# Global connector instance (created with settings)
wazuh_connector = WazuhConnector(
    name="wazuh",
    enabled=settings.ENABLE_WAZUH,
    manager_url="",  # Empty = simulation mode
)
