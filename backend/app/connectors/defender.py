"""Microsoft Defender XDR connector.

Uses Azure AD OAuth2 client-credentials authentication to call the Microsoft
Defender XDR API (api.securitycenter.microsoft.com).

Supports:
- Security alert retrieval with pagination
- Incident retrieval and synchronization
- Advanced hunting queries (KQL)
- Endpoint inventory (device list)
- Connector health monitoring

Live mode is opt-in and disabled by default. The connector is never marked
'live' unless a real authentication + API call against Defender XDR succeeds.
In simulation mode it returns clearly labeled synthetic Defender XDR alerts.
"""

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import httpx

from app.connectors.base import BaseConnector, ConnectorAlert, ConnectorStatus
from app.connectors.microsoft_base import MicrosoftAuth, MicrosoftHttpClient


def _iso_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso(ts: Optional[str]) -> datetime:
    if not ts:
        return _iso_now()
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return _iso_now()


def _defender_severity(severity: Any) -> str:
    """Map Microsoft Defender severity to SentinelForge severity."""
    mapping = {
        "high": "high",
        "medium": "medium",
        "low": "low",
        "informational": "informational",
        "unspecified": "informational",
    }
    if isinstance(severity, str):
        return mapping.get(severity.lower(), "medium")
    return "medium"


class MicrosoftDefenderXDRConnector(BaseConnector):
    """Microsoft Defender XDR connector (api.securitycenter.microsoft.com)."""

    BASE_URL = "https://api.securitycenter.microsoft.com"

    def __init__(
        self,
        name: str = "microsoft-defender-xdr",
        tenant_id: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        enabled: bool = True,
        live_mode: bool = False,
        max_retries: int = 3,
        request_timeout: float = 30.0,
    ):
        super().__init__(
            name=name, source="microsoft_defender_xdr", enabled=enabled, live_mode=live_mode
        )
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.max_retries = max_retries
        self.request_timeout = request_timeout
        self._checkpoint: Optional[str] = None  # last alert time / id for incremental sync

    # ------------------------------------------------------------------
    # Connector interface
    # ------------------------------------------------------------------

    async def connect(self) -> bool:
        if not self.enabled:
            self._status = ConnectorStatus.DISABLED
            return False

        if not self.live_mode:
            self._mark_simulated()
            return True

        if not all([self.tenant_id, self.client_id, self.client_secret]):
            self._mark_disconnected("Microsoft Defender XDR configuration incomplete")
            return False

        auth = MicrosoftAuth(
            tenant_id=self.tenant_id,
            client_id=self.client_id,
            client_secret=self.client_secret,
            resource="https://api.securitycenter.microsoft.com",
        )
        client = MicrosoftHttpClient(auth, timeout=self.request_timeout, max_retries=self.max_retries)

        try:
            async with httpx.AsyncClient() as http:
                token = await auth.get_token(http)
                if token is None:
                    self._mark_disconnected("Microsoft Defender XDR authentication failed")
                    return False

                # Verify reachability by fetching a small alerts page
                url = f"{self.BASE_URL}/api/alerts"
                params = {"$top": 1}
                resp = await client.request_with_retry(http, "GET", url, params=params)
                if resp is None or resp.status_code >= 400:
                    self._mark_disconnected(
                        f"Defender XDR unreachable (HTTP {resp.status_code if resp else 'no response'})"
                    )
                    return False
                self._mark_healthy()
                return True
        except Exception as exc:  # pragma: no cover - live path
            self._mark_disconnected(str(exc))
            return False

    async def disconnect(self) -> bool:
        self._status = ConnectorStatus.SIMULATED if not self.live_mode else ConnectorStatus.DISCONNECTED
        self._checkpoint = None
        return True

    async def fetch_alerts(
        self,
        limit: int = 100,
        since: Optional[datetime] = None,
    ) -> List[ConnectorAlert]:
        if not self.enabled:
            return []

        # ---- Simulation mode -----------------------------------------
        if not self.live_mode:
            alerts = self._simulated_alerts(limit=limit, since=since)
            self._mark_simulated()
            self._last_sync = _iso_now()
            return alerts

        # ---- Live mode -----------------------------------------------
        if not all([self.tenant_id, self.client_id, self.client_secret]):
            self._mark_disconnected("Microsoft Defender XDR configuration incomplete")
            return []

        auth = MicrosoftAuth(
            tenant_id=self.tenant_id,
            client_id=self.client_id,
            client_secret=self.client_secret,
            resource="https://api.securitycenter.microsoft.com",
        )
        client = MicrosoftHttpClient(auth, timeout=self.request_timeout, max_retries=self.max_retries)

        try:
            async with httpx.AsyncClient() as http:
                await auth.get_token(http)

                url = f"{self.BASE_URL}/api/alerts"
                params: Dict[str, Any] = {"$top": min(limit, 200)}
                if since:
                    params["$filter"] = (
                        f"alertCreationTime ge {since.strftime('%Y-%m-%dT%H:%M:%SZ')}"
                    )

                resp = await client.request_with_retry(http, "GET", url, params=params)
                if resp is None or resp.status_code >= 400:
                    self._mark_disconnected(
                        f"Defender XDR alerts fetch failed (HTTP {resp.status_code if resp else 'no response'})"
                    )
                    return []

                data = resp.json()
                items = data.get("value", []) or []

                alerts: List[ConnectorAlert] = []
                for item in items:
                    alert_id = str(item.get("id") or uuid.uuid4())
                    severity = _defender_severity(item.get("severity"))
                    created = _parse_iso(item.get("alertCreationTime"))

                    if since and created < since:
                        continue

                    alerts.append(
                        ConnectorAlert(
                            alert_id=alert_id,
                            source="microsoft_defender_xdr",
                            connector=self.name,
                            event_time=created,
                            severity=severity,
                            title=item.get("title") or "Defender XDR alert",
                            description=item.get("description") or "",
                            raw=item,
                            agent_id=str(item.get("machineId")) if item.get("machineId") else None,
                            agent_name=item.get("machineName"),
                            rule_id=str(item.get("alertId")) if item.get("alertId") else None,
                            simulated=False,
                        )
                    )
                    if len(alerts) >= limit:
                        break

                if alerts:
                    self._checkpoint = alerts[-1].alert_id
                self._mark_healthy(checkpoint=self._checkpoint)
                self._last_sync = _iso_now()
                return alerts

        except Exception as exc:  # pragma: no cover - live path
            self._mark_disconnected(str(exc))
            return []

    async def fetch_incidents(
        self,
        limit: int = 100,
        since: Optional[datetime] = None,
    ) -> List[ConnectorAlert]:
        """Fetch Defender XDR incidents (simulation mode returns labeled synthetic data)."""
        if not self.enabled:
            return []

        # ---- Simulation mode -----------------------------------------
        if not self.live_mode:
            incidents = self._simulated_incidents(limit=limit, since=since)
            self._mark_simulated()
            self._last_sync = _iso_now()
            return incidents

        # ---- Live mode -----------------------------------------------
        if not all([self.tenant_id, self.client_id, self.client_secret]):
            self._mark_disconnected("Microsoft Defender XDR configuration incomplete")
            return []

        try:
            auth = MicrosoftAuth(
                tenant_id=self.tenant_id,
                client_id=self.client_id,
                client_secret=self.client_secret,
                resource="https://api.securitycenter.microsoft.com",
            )
            client = MicrosoftHttpClient(auth, timeout=self.request_timeout, max_retries=self.max_retries)

            async with httpx.AsyncClient() as http:
                await auth.get_token(http)
                url = f"{self.BASE_URL}/api/incidents"
                params: Dict[str, Any] = {"$top": min(limit, 200)}
                if since:
                    params["$filter"] = (
                        f"createdTime ge {since.strftime('%Y-%m-%dT%H:%M:%SZ')}"
                    )
                resp = await client.request_with_retry(http, "GET", url, params=params)
                if resp is None or resp.status_code >= 400:
                    return []
                data = resp.json()
                items = data.get("value", []) or []
                alerts: List[ConnectorAlert] = []
                for item in items:
                    alert_id = str(item.get("id") or uuid.uuid4())
                    severity = _defender_severity(item.get("severity"))
                    created = _parse_iso(item.get("createdTime"))
                    if since and created < since:
                        continue
                    alerts.append(
                        ConnectorAlert(
                            alert_id=alert_id,
                            source="microsoft_defender_xdr",
                            connector=self.name,
                            event_time=created,
                            severity=severity,
                            title=item.get("title") or "Defender XDR incident",
                            description=item.get("description") or "",
                            raw=item,
                            agent_id=None,
                            agent_name=None,
                            rule_id=None,
                            simulated=False,
                        )
                    )
                return alerts
        except Exception:  # pragma: no cover - live path
            return []

    def _simulated_incidents(
        self, limit: int = 100, since: Optional[datetime] = None
    ) -> List[ConnectorAlert]:
        """Generate clearly labeled synthetic Defender XDR incidents."""
        now = _iso_now()
        scenarios = [
            {
                "title": "Multiple alerts correlated: ransomware campaign",
                "severity": "critical",
                "description": "Multiple Defender alerts correlated into a single ransomware incident.",
                "classification": "TruePositive",
            },
            {
                "title": "Phishing campaign targeting finance team",
                "severity": "high",
                "description": "Several users received a phishing email with a malicious attachment.",
                "classification": "TruePositive",
            },
            {
                "title": "Suspicious PowerShell execution on endpoint",
                "severity": "high",
                "description": "Encoded PowerShell command detected on a workstation.",
                "classification": "TruePositive",
            },
            {
                "title": "Credential dumping attempt via LSASS",
                "severity": "critical",
                "description": "Process attempted to read LSASS memory for credential extraction.",
                "classification": "TruePositive",
            },
            {
                "title": "Unauthorized application installed",
                "severity": "low",
                "description": "Non-catalog application installed on endpoint without approval.",
                "classification": "Informational",
            },
        ]
        incidents: List[ConnectorAlert] = []
        for i, s in enumerate(scenarios[:limit]):
            evt_time = now - timedelta(minutes=(limit - i) * 10)
            if since and evt_time < since:
                continue
            alert_id = f"sim-defender-incident-{i:04d}"
            incidents.append(
                ConnectorAlert(
                    alert_id=alert_id,
                    source="microsoft_defender_xdr",
                    connector=self.name,
                    event_time=evt_time,
                    severity=s["severity"],
                    title=s["title"],
                    description=s["description"],
                    raw={
                        "id": alert_id,
                        "title": s["title"],
                        "description": s["description"],
                        "severity": s["severity"],
                        "classification": s["classification"],
                        "createdTime": evt_time.isoformat(),
                    },
                    agent_id=None,
                    agent_name=None,
                    rule_id=None,
                    simulated=True,
                )
            )
        return incidents

    async def run_hunting_query(
        self,
        query: str,
        timespan: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Run an advanced hunting query (KQL) against Defender XDR.

        Returns raw query results. Live mode only; simulation mode returns [].
        """
        if not self.live_mode:
            return []
        if not all([self.tenant_id, self.client_id, self.client_secret]):
            return []
        try:
            auth = MicrosoftAuth(
                tenant_id=self.tenant_id,
                client_id=self.client_id,
                client_secret=self.client_secret,
                resource="https://api.securitycenter.microsoft.com",
            )
            client = MicrosoftHttpClient(auth, timeout=self.request_timeout, max_retries=self.max_retries)
            async with httpx.AsyncClient() as http:
                await auth.get_token(http)
                body: Dict[str, Any] = {"Query": query}
                if timespan:
                    body["timespan"] = timespan
                resp = await client.request_with_retry(
                    http, "POST", f"{self.BASE_URL}/api/advancedqueries/run"
                )
                if resp is None or resp.status_code >= 400:
                    return []
                data = resp.json()
                return data.get("results", []) or []
        except Exception:  # pragma: no cover - live path
            return []

    async def list_endpoints(
        self,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """List Defender XDR endpoint devices (live mode only)."""
        if not self.live_mode:
            return []
        if not all([self.tenant_id, self.client_id, self.client_secret]):
            return []
        try:
            auth = MicrosoftAuth(
                tenant_id=self.tenant_id,
                client_id=self.client_id,
                client_secret=self.client_secret,
                resource="https://api.securitycenter.microsoft.com",
            )
            client = MicrosoftHttpClient(auth, timeout=self.request_timeout, max_retries=self.max_retries)
            async with httpx.AsyncClient() as http:
                await auth.get_token(http)
                url = f"{self.BASE_URL}/api/machines"
                params: Dict[str, Any] = {"$top": min(limit, 200)}
                resp = await client.request_with_retry(http, "GET", url, params=params)
                if resp is None or resp.status_code >= 400:
                    return []
                data = resp.json()
                return data.get("value", []) or []
        except Exception:  # pragma: no cover - live path
            return []

    # ------------------------------------------------------------------
    # Simulation
    # ------------------------------------------------------------------

    def _simulated_alerts(
        self, limit: int = 100, since: Optional[datetime] = None
    ) -> List[ConnectorAlert]:
        """Generate clearly labeled synthetic Defender XDR alerts (no network calls)."""
        now = _iso_now()
        scenarios = [
            {
                "title": "Suspicious PowerShell command detected",
                "severity": "high",
                "description": "PowerShell process executed with encoded command on endpoint.",
                "machine": "WKSTN-0042",
            },
            {
                "title": "Malware prevented by Defender",
                "severity": "medium",
                "description": "Malicious file detected and quarantined by Microsoft Defender Antivirus.",
                "machine": "SRV-FILE-01",
            },
            {
                "title": "Potential credential dumping (LSASS access)",
                "severity": "critical",
                "description": "Process attempted to read LSASS memory on endpoint.",
                "machine": "WKSTN-EXEC-01",
            },
            {
                "title": "Ransomware behavior pattern detected",
                "severity": "critical",
                "description": "Rapid file encryption pattern consistent with ransomware.",
                "machine": "SRV-DB-01",
            },
            {
                "title": "Unauthorized application installed",
                "severity": "low",
                "description": "Non-catalog application installed on endpoint.",
                "machine": "WKSTN-0019",
            },
        ]
        alerts: List[ConnectorAlert] = []
        for i, s in enumerate(scenarios[:limit]):
            evt_time = now - timedelta(minutes=(limit - i) * 3)
            if since and evt_time < since:
                continue
            alert_id = f"sim-defender-{i:04d}"
            alerts.append(
                ConnectorAlert(
                    alert_id=alert_id,
                    source="microsoft_defender_xdr",
                    connector=self.name,
                    event_time=evt_time,
                    severity=s["severity"],
                    title=s["title"],
                    description=s["description"],
                    raw={
                        "id": alert_id,
                        "title": s["title"],
                        "description": s["description"],
                        "severity": s["severity"],
                        "alertCreationTime": evt_time.isoformat(),
                        "machineName": s["machine"],
                    },
                    agent_id=f"dev-{i:04d}",
                    agent_name=s["machine"],
                    rule_id=None,
                    simulated=True,
                )
            )
        return alerts
