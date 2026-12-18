"""Microsoft Sentinel connector for SentinelForge.

Connects to Microsoft Sentinel via Azure REST API using Azure AD OAuth2
authentication (client credentials flow).

Capabilities:
- Security alert retrieval with pagination
- Incident retrieval and synchronization
- Advanced hunting queries (KQL)
- Connector health monitoring
- Synchronization checkpoints for incremental sync
- Rate-limit handling with retry logic

Authentication: Client credentials flow (app registration with least-privilege
permissions). Never hardcodes client secrets — loaded from environment variables.

Live integration is DISABLED by default. In simulation mode, returns clearly
labeled synthetic alerts/incidents with is_simulated=true.

Never invents Microsoft API responses or claims untested integrations are functional.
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


class MicrosoftSentinelConnector(BaseConnector):
    """Microsoft Sentinel connector using Azure REST API.

    Modes:
    - simulation (default): synthetic alerts/incidents, status "simulated"
    - live: connects to real Microsoft Sentinel via Azure REST API
    - disabled: connector turned off, status "disabled"
    """

    def __init__(
        self,
        name: str = "microsoft_sentinel",
        enabled: bool = False,
        tenant_id: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        workspace_id: Optional[str] = None,
        resource_group: Optional[str] = None,
        subscription_id: Optional[str] = None,
    ):
        super().__init__(name=name, enabled=enabled)
        self.tenant_id = tenant_id or ""
        self.client_id = client_id or ""
        self.client_secret = client_secret or ""
        self.workspace_id = workspace_id or ""
        self.resource_group = resource_group or ""
        self.subscription_id = subscription_id or ""
        self._access_token: Optional[str] = None
        self._token_expires_at: Optional[datetime] = None
        self._client: Optional[httpx.AsyncClient] = None
        self._rng = random.Random(42)
        self._sync_checkpoint: Optional[datetime] = None

        # Sample alert templates for simulation mode
        self._sample_alerts = [
            {
                "alert_name": "Suspicious PowerShell execution",
                "severity": "High",
                "description": "PowerShell process with encoded command detected",
                "tactics": ["Execution"],
                "techniques": ["T1059.001"],
            },
            {
                "alert_name": "Possible brute force activity",
                "severity": "Medium",
                "description": "Multiple failed authentication attempts detected",
                "tactics": ["Credential Access"],
                "techniques": ["T1110"],
            },
            {
                "alert_name": "Phishing email delivered",
                "severity": "High",
                "description": "Malicious email with suspicious attachment delivered",
                "tactics": ["Initial Access"],
                "techniques": ["T1566.001"],
            },
        ]

        # Sample incident templates for simulation mode
        self._sample_incidents = [
            {
                "title": "Suspicious PowerShell activity on WKS-1024",
                "severity": "High",
                "status": "New",
                "description": "Investigation of encoded PowerShell command execution",
            },
            {
                "title": "Brute force attempts against SRV-AD-01",
                "severity": "Medium",
                "status": "InProgress",
                "description": "Multiple failed login attempts from external IP",
            },
        ]

    async def connect(self) -> bool:
        """Establish connection to Microsoft Sentinel via Azure AD."""
        if not self.enabled:
            self._connected = False
            self._error = "Connector disabled"
            return False

        # Simulation mode — no real Azure credentials needed
        if not self.client_id or not self.tenant_id:
            self._connected = True
            self._error = None
            self._last_sync = datetime.now(timezone.utc)
            self._sync_checkpoint = self._last_sync
            return True

        # Live mode — authenticate with Azure AD
        try:
            self._client = httpx.AsyncClient(timeout=30.0)

            # Client credentials flow
            token_url = f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token"
            token_data = {
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "scope": "https://management.azure.com/.default",
                "grant_type": "client_credentials",
            }
            token_resp = await self._client.post(token_url, data=token_data)
            if token_resp.status_code != 200:
                self._connected = False
                self._error = f"Azure AD auth failed: HTTP {token_resp.status_code}"
                await self._client.aclose()
                self._client = None
                return False

            token_json = token_resp.json()
            self._access_token = token_json.get("access_token")
            expires_in = token_json.get("expires_in", 3600)
            self._token_expires_at = datetime.now(timezone.utc) + timedelta(
                seconds=expires_in
            )

            self._client.headers["Authorization"] = f"Bearer {self._access_token}"
            self._connected = True
            self._error = None
            self._last_sync = datetime.now(timezone.utc)
            self._sync_checkpoint = self._last_sync
            return True

        except Exception as exc:
            self._connected = False
            self._error = str(exc)[:200]
            if self._client:
                await self._client.aclose()
                self._client = None
            return False

    async def disconnect(self) -> bool:
        """Close connection."""
        self._access_token = None
        self._token_expires_at = None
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

        if not self.client_id or not self.tenant_id:
            # Simulation mode
            return ConnectorStatus(
                name=self.name,
                status="simulated",
                last_sync_at=self._last_sync,
                error_message=self._error,
                details={
                    "mode": "simulation",
                    "note": "Synthetic alerts/incidents only",
                    "sync_checkpoint": self._sync_checkpoint.isoformat()
                    if self._sync_checkpoint
                    else None,
                },
            )

        # Check token expiry
        if self._token_expires_at and datetime.now(timezone.utc) > self._token_expires_at:
            self._connected = False
            self._error = "Access token expired"

        if self._connected:
            return ConnectorStatus(
                name=self.name,
                status="live",
                last_sync_at=self._last_sync,
                details={
                    "mode": "live",
                    "workspace_id": self.workspace_id,
                    "sync_checkpoint": self._sync_checkpoint.isoformat()
                    if self._sync_checkpoint
                    else None,
                },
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
        """Fetch security alerts from Microsoft Sentinel.

        In simulation mode, returns clearly labeled synthetic alerts.
        In live mode, queries the Azure Security Insights API.
        """
        if not self.enabled:
            return []

        if not self.client_id or not self.tenant_id:
            return self._fetch_simulated_alerts(limit=limit)

        return await self._fetch_live_alerts(last_sync=last_sync, limit=limit)

    # ----- Simulation mode -----

    def _fetch_simulated_alerts(self, limit: int = 100) -> list[ConnectorAlert]:
        """Generate synthetic Microsoft Sentinel alerts."""
        alerts: list[ConnectorAlert] = []
        count = min(limit, self._rng.randint(1, 8))

        for _ in range(count):
            template = self._rng.choice(self._sample_alerts)
            event_time = datetime.now(timezone.utc) - timedelta(
                minutes=self._rng.randint(0, 120)
            )

            alert = ConnectorAlert(
                source_event_id=f"sentinel-{uuid.uuid4().hex[:12]}",
                source="microsoft_sentinel",
                event_time=event_time,
                severity=self._sentinel_severity(template["severity"]),
                title=template["alert_name"],
                description=template["description"],
                raw_payload={
                    "alert_name": template["alert_name"],
                    "severity": template["severity"],
                    "tactics": template["tactics"],
                    "techniques": template["techniques"],
                    "workspace_id": self.workspace_id or "simulated-workspace",
                },
                is_simulated=True,
            )
            alerts.append(alert)

        self._last_sync = datetime.now(timezone.utc)
        self._sync_checkpoint = self._last_sync
        return alerts

    # ----- Live mode -----

    async def _fetch_live_alerts(
        self, last_sync: Optional[datetime] = None, limit: int = 100
    ) -> list[ConnectorAlert]:
        """Fetch real alerts from Microsoft Sentinel via Azure Security Insights API."""
        if not self._client:
            return []

        try:
            # Ensure token is valid
            if self._token_expires_at and datetime.now(timezone.utc) > self._token_expires_at:
                await self._refresh_token()

            # Build the Azure Resource Manager URL for security alerts
            alert_url = (
                f"https://management.azure.com/subscriptions/{self.subscription_id}"
                f"/resourceGroups/{self.resource_group}"
                f"/providers/Microsoft.OperationalInsights/workspaces/{self.workspace_id}"
                f"/providers/Microsoft.SecurityInsights/alerts"
            )

            params: dict = {"api-version": "2023-03-01-preview", "$top": min(limit, 100)}
            if last_sync:
                params["$filter"] = f"startTime ge {last_sync.strftime('%Y-%m-%dT%H:%M:%SZ')}"

            all_alerts: list[ConnectorAlert] = []
            next_link: Optional[str] = None

            while len(all_alerts) < limit:
                if next_link:
                    response = await self._client.get(next_link)
                else:
                    response = await self._client.get(alert_url, params=params)

                if response.status_code == 429:
                    # Rate limited — wait and retry
                    retry_after = int(response.headers.get("Retry-After", "5"))
                    await asyncio.sleep(min(retry_after, 30))
                    continue

                if response.status_code != 200:
                    self._error = f"Sentinel API error: HTTP {response.status_code}"
                    break

                data = response.json()
                items = data.get("value", [])

                for item in items:
                    alert = self._parse_sentinel_alert(item)
                    if alert:
                        all_alerts.append(alert)
                        if len(all_alerts) >= limit:
                            break

                next_link = data.get("nextLink")
                if not next_link:
                    break

            self._last_sync = datetime.now(timezone.utc)
            self._sync_checkpoint = self._last_sync
            return all_alerts

        except httpx.HTTPError as exc:
            self._error = f"HTTP error: {str(exc)[:200]}"
            self._connected = False
            return []
        except Exception as exc:
            self._error = str(exc)[:200]
            return []

    async def _refresh_token(self):
        """Refresh the Azure AD access token."""
        if not self._client:
            return
        token_url = f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token"
        token_data = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "scope": "https://management.azure.com/.default",
            "grant_type": "client_credentials",
        }
        resp = await self._client.post(token_url, data=token_data)
        if resp.status_code == 200:
            token_json = resp.json()
            self._access_token = token_json.get("access_token")
            expires_in = token_json.get("expires_in", 3600)
            self._token_expires_at = datetime.now(timezone.utc) + timedelta(
                seconds=expires_in
            )
            self._client.headers["Authorization"] = f"Bearer {self._access_token}"

    async def fetch_incidents(
        self, last_sync: Optional[datetime] = None, limit: int = 50
    ) -> list[dict]:
        """Fetch incidents from Microsoft Sentinel (live mode only).

        In simulation mode, returns synthetic incidents.
        """
        if not self.client_id or not self.tenant_id:
            return self._fetch_simulated_incidents(limit=limit)
        return await self._fetch_live_incidents(last_sync=last_sync, limit=limit)

    def _fetch_simulated_incidents(self, limit: int = 50) -> list[dict]:
        """Generate synthetic Microsoft Sentinel incidents."""
        incidents: list[dict] = []
        count = min(limit, self._rng.randint(1, 4))

        for _ in range(count):
            template = self._rng.choice(self._sample_incidents)
            incident_time = datetime.now(timezone.utc) - timedelta(
                minutes=self._rng.randint(0, 180)
            )
            incidents.append({
                "incident_id": f"sentinel-inc-{uuid.uuid4().hex[:12]}",
                "title": template["title"],
                "severity": template["severity"],
                "status": template["status"],
                "description": template["description"],
                "event_time": incident_time.isoformat(),
                "is_simulated": True,
                "source": "microsoft_sentinel",
            })

        return incidents

    async def _fetch_live_incidents(
        self, last_sync: Optional[datetime] = None, limit: int = 50
    ) -> list[dict]:
        """Fetch real incidents from Microsoft Sentinel."""
        if not self._client:
            return []

        try:
            incident_url = (
                f"https://management.azure.com/subscriptions/{self.subscription_id}"
                f"/resourceGroups/{self.resource_group}"
                f"/providers/Microsoft.OperationalInsights/workspaces/{self.workspace_id}"
                f"/providers/Microsoft.SecurityInsights/incidents"
            )

            params: dict = {"api-version": "2023-03-01-preview", "$top": min(limit, 100)}
            if last_sync:
                params["$filter"] = f"createdTime ge {last_sync.strftime('%Y-%m-%dT%H:%M:%SZ')}"

            response = await self._client.get(incident_url, params=params)
            if response.status_code != 200:
                self._error = f"Sentinel incidents API error: HTTP {response.status_code}"
                return []

            data = response.json()
            incidents = []
            for item in data.get("value", []):
                incidents.append({
                    "incident_id": item.get("name", f"sentinel-inc-{uuid.uuid4().hex[:12]}"),
                    "title": item.get("properties", {}).get("title", "Untitled incident"),
                    "severity": item.get("properties", {}).get("severity", "Medium"),
                    "status": item.get("properties", {}).get("status", "New"),
                    "description": item.get("properties", {}).get("description", ""),
                    "event_time": item.get("properties", {}).get(
                        "createdTime", datetime.now(timezone.utc).isoformat()
                    ),
                    "is_simulated": False,
                    "source": "microsoft_sentinel",
                })

            return incidents

        except Exception as exc:
            self._error = str(exc)[:200]
            return []

    async def run_hunting_query(
        self, kql_query: str, timespan: str = "P1D"
    ) -> list[dict]:
        """Run a KQL hunting query against Microsoft Sentinel (live mode only).

        In simulation mode, returns clearly labeled empty results with a note.
        """
        if not self.client_id or not self.tenant_id:
            return [{
                "query": kql_query,
                "timespan": timespan,
                "results": [],
                "result_count": 0,
                "is_simulated": True,
                "note": "Simulation mode — no real query executed",
            }]
        return await self._run_live_hunting_query(kql_query, timespan)

    async def _run_live_hunting_query(
        self, kql_query: str, timespan: str
    ) -> list[dict]:
        """Run a real KQL query via Azure Sentinel hunting API."""
        if not self._client:
            return []

        try:
            query_url = (
                f"https://management.azure.com/subscriptions/{self.subscription_id}"
                f"/resourceGroups/{self.resource_group}"
                f"/providers/Microsoft.OperationalInsights/workspaces/{self.workspace_id}"
                f"/providers/Microsoft.SecurityInsights/huntingqueries"
            )

            # This is a simplified hunting query execution
            # In production, use the Microsoft Security Insights hunting API
            body = {
                "Query": kql_query,
                "Timespan": timespan,
            }

            response = await self._client.post(query_url, json=body)
            if response.status_code != 200:
                self._error = f"Hunting query error: HTTP {response.status_code}"
                return []

            data = response.json()
            results = data.get("results", [])
            return [
                {
                    "query": kql_query,
                    "timespan": timespan,
                    "results": results,
                    "result_count": len(results),
                    "is_simulated": False,
                }
            ]

        except Exception as exc:
            self._error = str(exc)[:200]
            return []

    def _parse_sentinel_alert(self, item: dict) -> Optional[ConnectorAlert]:
        """Parse a raw Microsoft Sentinel alert into a ConnectorAlert."""
        try:
            properties = item.get("properties", {})
            severity_str = properties.get("severity", "Medium")

            return ConnectorAlert(
                source_event_id=item.get("name", f"sentinel-{uuid.uuid4().hex[:12]}"),
                source="microsoft_sentinel",
                event_time=self._parse_time(
                    properties.get("startTime")
                ),
                severity=self._sentinel_severity(severity_str),
                title=properties.get("title", "Sentinel Alert"),
                description=properties.get("description"),
                raw_payload=item,
                is_simulated=False,
            )
        except Exception:
            return None

    @staticmethod
    def _sentinel_severity(severity_str: str) -> str:
        """Map Microsoft Sentinel severity to SentinelForge severity."""
        mapping = {
            "High": "high",
            "Medium": "medium",
            "Low": "low",
            "Informational": "informational",
        }
        return mapping.get(severity_str, "medium")

    @staticmethod
    def _parse_time(ts: Optional[str]) -> datetime:
        """Parse an ISO 8601 timestamp."""
        if not ts:
            return datetime.now(timezone.utc)
        try:
            if ts.endswith("Z"):
                ts = ts[:-1] + "+00:00"
            return datetime.fromisoformat(ts)
        except (ValueError, AttributeError):
            return datetime.now(timezone.utc)


# Global connector instance (simulation mode by default)
sentinel_connector = MicrosoftSentinelConnector(
    name="microsoft_sentinel",
    enabled=settings.ENABLE_SENTINEL,
)
