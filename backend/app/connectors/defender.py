"""Microsoft Defender XDR connector for SentinelForge.

Connects to Microsoft Defender XDR via Microsoft Defender API using Azure AD
OAuth2 authentication.

Capabilities:
- Security alert retrieval with pagination
- Incident retrieval and synchronization
- Advanced hunting queries (KQL)
- Endpoint inventory where available
- Security event retrieval
- Connector health monitoring
- Synchronization checkpoints
- Rate-limit handling with retry logic

Authentication: Azure AD OAuth2 client credentials flow.
Never hardcodes client secrets — loaded from environment variables.

Live integration is DISABLED by default. In simulation mode, returns clearly
labeled synthetic data with is_simulated=true.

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


class MicrosoftDefenderXDRConnector(BaseConnector):
    """Microsoft Defender XDR connector.

    Modes:
    - simulation (default): synthetic alerts/incidents/endpoints, status "simulated"
    - live: connects to real Microsoft Defender XDR API
    - disabled: connector turned off, status "disabled"
    """

    def __init__(
        self,
        name: str = "microsoft_defender_xdr",
        enabled: bool = False,
        tenant_id: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
    ):
        super().__init__(name=name, enabled=enabled)
        self.tenant_id = tenant_id or ""
        self.client_id = client_id or ""
        self.client_secret = client_secret or ""
        self._access_token: Optional[str] = None
        self._token_expires_at: Optional[datetime] = None
        self._client: Optional[httpx.AsyncClient] = None
        self._rng = random.Random(42)
        self._sync_checkpoint: Optional[datetime] = None

        # Sample alert templates for simulation mode
        self._sample_alerts = [
            {
                "title": "Malware detected on endpoint",
                "severity": "High",
                "description": "Trojan:Win32/Cridev.B!ml detected on WKS-1024",
                "category": "Malware",
                "mitre_techniques": ["T1486", "T1204"],
            },
            {
                "title": "Suspicious process execution",
                "severity": "Medium",
                "description": "Unusual child process of winword.exe detected",
                "category": "Execution",
                "mitre_techniques": ["T1204.002"],
            },
            {
                "title": "Potential lateral movement",
                "severity": "High",
                "description": "SMB session initiated from compromised endpoint",
                "category": "LateralMovement",
                "mitre_techniques": ["T1021"],
            },
        ]

        # Sample endpoint templates for simulation mode
        self._sample_endpoints = [
            {
                "device_name": "WKS-1024",
                "device_id": "ep-001",
                "os": "Windows 11",
                "os_version": "22H2",
                "risk_score": 45,
                "is_healthy": True,
                "last_seen": "2026-12-18T10:00:00Z",
            },
            {
                "device_name": "SRV-AD-01",
                "device_id": "ep-002",
                "os": "Windows Server 2022",
                "os_version": "21H2",
                "risk_score": 72,
                "is_healthy": False,
                "last_seen": "2026-12-18T09:45:00Z",
            },
            {
                "device_name": "LPT-FINANCE-14",
                "device_id": "ep-003",
                "os": "Windows 10",
                "os_version": "22H2",
                "risk_score": 30,
                "is_healthy": True,
                "last_seen": "2026-12-18T10:15:00Z",
            },
        ]

    async def connect(self) -> bool:
        """Establish connection to Microsoft Defender XDR via Azure AD."""
        if not self.enabled:
            self._connected = False
            self._error = "Connector disabled"
            return False

        # Simulation mode
        if not self.client_id or not self.tenant_id:
            self._connected = True
            self._error = None
            self._last_sync = datetime.now(timezone.utc)
            self._sync_checkpoint = self._last_sync
            return True

        # Live mode — authenticate with Azure AD
        try:
            self._client = httpx.AsyncClient(timeout=30.0)

            token_url = f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token"
            token_data = {
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "scope": "https://api.securitycenter.microsoft.com/.default",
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
            self._client.headers["Content-Type"] = "application/json"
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
            return ConnectorStatus(
                name=self.name,
                status="simulated",
                last_sync_at=self._last_sync,
                error_message=self._error,
                details={
                    "mode": "simulation",
                    "note": "Synthetic alerts/endpoints only",
                    "sync_checkpoint": self._sync_checkpoint.isoformat()
                    if self._sync_checkpoint
                    else None,
                },
            )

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
        """Fetch security alerts from Microsoft Defender XDR.

        In simulation mode, returns clearly labeled synthetic alerts.
        In live mode, queries the Microsoft Defender API.
        """
        if not self.enabled:
            return []

        if not self.client_id or not self.tenant_id:
            return self._fetch_simulated_alerts(limit=limit)

        return await self._fetch_live_alerts(last_sync=last_sync, limit=limit)

    # ----- Simulation mode -----

    def _fetch_simulated_alerts(self, limit: int = 100) -> list[ConnectorAlert]:
        """Generate synthetic Microsoft Defender XDR alerts."""
        alerts: list[ConnectorAlert] = []
        count = min(limit, self._rng.randint(1, 6))

        for _ in range(count):
            template = self._rng.choice(self._sample_alerts)
            event_time = datetime.now(timezone.utc) - timedelta(
                minutes=self._rng.randint(0, 180)
            )

            alert = ConnectorAlert(
                source_event_id=f"defender-{uuid.uuid4().hex[:12]}",
                source="microsoft_defender_xdr",
                event_time=event_time,
                severity=self._defender_severity(template["severity"]),
                title=template["title"],
                description=template["description"],
                raw_payload={
                    "alert_title": template["title"],
                    "severity": template["severity"],
                    "category": template["category"],
                    "mitre_techniques": template["mitre_techniques"],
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
        """Fetch real alerts from Microsoft Defender XDR API."""
        if not self._client:
            return []

        try:
            if self._token_expires_at and datetime.now(timezone.utc) > self._token_expires_at:
                await self._refresh_token()

            # Microsoft Defender API endpoint for alerts
            alert_url = "https://api.securitycenter.microsoft.com/api/alerts"
            params: dict = {"$top": min(limit, 100)}
            if last_sync:
                params["$filter"] = f"alertCreationTime ge {last_sync.strftime('%Y-%m-%dT%H:%M:%SZ')}"

            all_alerts: list[ConnectorAlert] = []
            next_link: Optional[str] = None

            while len(all_alerts) < limit:
                if next_link:
                    response = await self._client.get(next_link)
                else:
                    response = await self._client.get(alert_url, params=params)

                if response.status_code == 429:
                    retry_after = int(response.headers.get("Retry-After", "5"))
                    await asyncio.sleep(min(retry_after, 30))
                    continue

                if response.status_code != 200:
                    self._error = f"Defender API error: HTTP {response.status_code}"
                    break

                data = response.json()
                items = data.get("value", [])

                for item in items:
                    alert = self._parse_defender_alert(item)
                    if alert:
                        all_alerts.append(alert)
                        if len(all_alerts) >= limit:
                            break

                next_link = data.get("@odata.nextLink")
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
            "scope": "https://api.securitycenter.microsoft.com/.default",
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
        """Fetch incidents from Microsoft Defender XDR (live mode only).

        In simulation mode, returns synthetic incidents.
        """
        if not self.client_id or not self.tenant_id:
            return self._fetch_simulated_incidents(limit=limit)
        return await self._fetch_live_incidents(last_sync=last_sync, limit=limit)

    def _fetch_simulated_incidents(self, limit: int = 50) -> list[dict]:
        """Generate synthetic Microsoft Defender XDR incidents."""
        incidents: list[dict] = []
        count = min(limit, self._rng.randint(1, 3))

        for _ in range(count):
            template = self._rng.choice(self._sample_alerts)
            incident_time = datetime.now(timezone.utc) - timedelta(
                hours=self._rng.randint(1, 48)
            )
            incidents.append({
                "incident_id": f"defender-inc-{uuid.uuid4().hex[:12]}",
                "title": template["title"],
                "severity": template["severity"],
                "status": self._rng.choice(["New", "InProgress", "Resolved"]),
                "description": template["description"],
                "event_time": incident_time.isoformat(),
                "is_simulated": True,
                "source": "microsoft_defender_xdr",
            })

        return incidents

    async def _fetch_live_incidents(
        self, last_sync: Optional[datetime] = None, limit: int = 50
    ) -> list[dict]:
        """Fetch real incidents from Microsoft Defender XDR."""
        if not self._client:
            return []

        try:
            incident_url = "https://api.securitycenter.microsoft.com/api/incidents"
            params: dict = {"$top": min(limit, 100)}
            if last_sync:
                params["$filter"] = f"createdTime ge {last_sync.strftime('%Y-%m-%dT%H:%M:%SZ')}"

            response = await self._client.get(incident_url, params=params)
            if response.status_code != 200:
                self._error = f"Defender incidents API error: HTTP {response.status_code}"
                return []

            data = response.json()
            incidents = []
            for item in data.get("value", []):
                incidents.append({
                    "incident_id": item.get("id", f"defender-inc-{uuid.uuid4().hex[:12]}"),
                    "title": item.get("title", "Untitled incident"),
                    "severity": item.get("severity", "Medium"),
                    "status": item.get("status", "New"),
                    "description": item.get("description", ""),
                    "event_time": item.get("createdTime", datetime.now(timezone.utc).isoformat()),
                    "is_simulated": False,
                    "source": "microsoft_defender_xdr",
                })

            return incidents

        except Exception as exc:
            self._error = str(exc)[:200]
            return []

    async def get_endpoint_inventory(
        self, limit: int = 100
    ) -> list[dict]:
        """Get endpoint inventory from Microsoft Defender XDR (live mode only).

        In simulation mode, returns synthetic endpoints.
        """
        if not self.client_id or not self.tenant_id:
            return self._fetch_simulated_endpoints(limit=limit)
        return await self._fetch_live_endpoints(limit=limit)

    def _fetch_simulated_endpoints(self, limit: int = 100) -> list[dict]:
        """Generate synthetic endpoint inventory."""
        endpoints: list[dict] = []
        count = min(limit, len(self._sample_endpoints))
        for i in range(count):
            ep = self._sample_endpoints[i].copy()
            ep["is_simulated"] = True
            endpoints.append(ep)
        return endpoints

    async def _fetch_live_endpoints(self, limit: int = 100) -> list[dict]:
        """Fetch real endpoint inventory from Microsoft Defender XDR."""
        if not self._client:
            return []

        try:
            endpoint_url = "https://api.securitycenter.microsoft.com/api/machines"
            params: dict = {"$top": min(limit, 100)}

            response = await self._client.get(endpoint_url, params=params)
            if response.status_code != 200:
                self._error = f"Defender endpoints API error: HTTP {response.status_code}"
                return []

            data = response.json()
            endpoints = []
            for item in data.get("value", []):
                endpoints.append({
                    "device_name": item.get("computerName", "Unknown"),
                    "device_id": item.get("id", ""),
                    "os": item.get("osPlatform", ""),
                    "os_version": item.get("osVersion", ""),
                    "risk_score": item.get("riskScore", 0),
                    "is_healthy": item.get("healthStatus", "") == "Healthy",
                    "last_seen": item.get("lastSeen", datetime.now(timezone.utc).isoformat()),
                    "is_simulated": False,
                    "source": "microsoft_defender_xdr",
                })

            return endpoints

        except Exception as exc:
            self._error = str(exc)[:200]
            return []

    async def run_hunting_query(
        self, kql_query: str, timespan: str = "P1D"
    ) -> dict:
        """Run a KQL hunting query via Microsoft Defender advanced hunting (live mode).

        In simulation mode, returns clearly labeled empty results.
        """
        if not self.client_id or not self.tenant_id:
            return {
                "query": kql_query,
                "timespan": timespan,
                "results": [],
                "result_count": 0,
                "is_simulated": True,
                "note": "Simulation mode — no real query executed",
            }
        return await self._run_live_hunting_query(kql_query, timespan)

    async def _run_live_hunting_query(
        self, kql_query: str, timespan: str
    ) -> dict:
        """Run a real KQL query via Microsoft Defender advanced hunting API."""
        if not self._client:
            return {"query": kql_query, "results": [], "result_count": 0, "is_simulated": False, "error": "No client"}

        try:
            query_url = "https://api.securitycenter.microsoft.com/api/advancedqueries/run"
            body = {
                "Query": kql_query,
                "Timespan": timespan,
            }

            response = await self._client.post(query_url, json=body)
            if response.status_code != 200:
                self._error = f"Hunting query error: HTTP {response.status_code}"
                return {
                    "query": kql_query,
                    "results": [],
                    "result_count": 0,
                    "is_simulated": False,
                    "error": f"HTTP {response.status_code}",
                }

            data = response.json()
            results = data.get("Results", [])
            return {
                "query": kql_query,
                "timespan": timespan,
                "results": results,
                "result_count": len(results),
                "is_simulated": False,
            }

        except Exception as exc:
            self._error = str(exc)[:200]
            return {
                "query": kql_query,
                "results": [],
                "result_count": 0,
                "is_simulated": False,
                "error": str(exc)[:200],
            }

    def _parse_defender_alert(self, item: dict) -> Optional[ConnectorAlert]:
        """Parse a raw Microsoft Defender alert into a ConnectorAlert."""
        try:
            return ConnectorAlert(
                source_event_id=str(item.get("id", f"defender-{uuid.uuid4().hex[:12]}")),
                source="microsoft_defender_xdr",
                event_time=self._parse_time(item.get("alertCreationTime")),
                severity=self._defender_severity(item.get("severity", "Medium")),
                title=item.get("title", "Defender Alert"),
                description=item.get("description"),
                raw_payload=item,
                is_simulated=False,
            )
        except Exception:
            return None

    @staticmethod
    def _defender_severity(severity_str: str) -> str:
        """Map Microsoft Defender severity to SentinelForge severity."""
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
defender_connector = MicrosoftDefenderXDRConnector(
    name="microsoft_defender_xdr",
    enabled=settings.ENABLE_DEFENDER,
)
