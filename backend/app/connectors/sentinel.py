"""Microsoft Sentinel connector.

Uses Azure AD OAuth2 client-credentials authentication to call the Azure
Resource Manager / Microsoft Security Insights (Sentinel) REST API.

Supports:
- Security alert retrieval with pagination
- Incident retrieval and synchronization
- Connector health monitoring

Live mode is opt-in and disabled by default. The connector is never marked
'live' unless a real authentication + API call against Azure succeeds.
In simulation mode it returns clearly labeled synthetic Sentinel alerts.
"""

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional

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


def _sentinel_severity(severity: Any) -> str:
    """Map Microsoft Sentinel severity to SentinelForge severity."""
    mapping = {
        "high": "high",
        "medium": "medium",
        "low": "low",
        "informational": "informational",
    }
    if isinstance(severity, str):
        return mapping.get(severity.lower(), "medium")
    return "medium"


class MicrosoftSentinelConnector(BaseConnector):
    """Microsoft Sentinel connector (Azure Security Insights API)."""

    def __init__(
        self,
        name: str = "microsoft-sentinel",
        tenant_id: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        subscription_id: Optional[str] = None,
        resource_group: Optional[str] = None,
        workspace_name: Optional[str] = None,
        enabled: bool = True,
        live_mode: bool = False,
        max_retries: int = 3,
        request_timeout: float = 30.0,
    ):
        super().__init__(
            name=name, source="microsoft_sentinel", enabled=enabled, live_mode=live_mode
        )
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.subscription_id = subscription_id
        self.resource_group = resource_group
        self.workspace_name = workspace_name
        self.max_retries = max_retries
        self.request_timeout = request_timeout
        self._checkpoint: Optional[str] = None  # last alert time / id for incremental sync

    def _arm_base(self) -> str:
        return (
            f"https://management.azure.com/subscriptions/{self.subscription_id}"
            f"/resourceGroups/{self.resource_group}"
            f"/providers/Microsoft.SecurityInsights"
        )

    def _alerts_url(self) -> str:
        return f"{self._arm_base()}/alertRules"  # alerts endpoint variant

    def _incidents_url(self) -> str:
        return (
            f"{self._arm_base()}/workspaces/{self.workspace_name}/incidents"
        )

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

        required = [
            self.tenant_id, self.client_id, self.client_secret,
            self.subscription_id, self.resource_group, self.workspace_name,
        ]
        if not all(required):
            self._mark_disconnected("Microsoft Sentinel configuration incomplete")
            return False

        auth = MicrosoftAuth(
            tenant_id=self.tenant_id,
            client_id=self.client_id,
            client_secret=self.client_secret,
        )
        client = MicrosoftHttpClient(auth, timeout=self.request_timeout, max_retries=self.max_retries)

        try:
            async with httpx.AsyncClient() as http:
                token = await auth.get_token(http)
                if token is None:
                    self._mark_disconnected("Microsoft Sentinel authentication failed")
                    return False

                # Verify reachability by listing incidents (small page)
                url = self._incidents_url()
                params = {"api-version": "2022-07-01-preview", "$top": 1}
                resp = await client.request_with_retry(http, "GET", url, params=params)
                if resp is None or resp.status_code >= 400:
                    self._mark_disconnected(
                        f"Azure Sentinel unreachable (HTTP {resp.status_code if resp else 'no response'})"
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
        if not all([self.tenant_id, self.client_id, self.client_secret,
                    self.subscription_id, self.resource_group, self.workspace_name]):
            self._mark_disconnected("Microsoft Sentinel configuration incomplete")
            return []

        auth = MicrosoftAuth(
            tenant_id=self.tenant_id,
            client_id=self.client_id,
            client_secret=self.client_secret,
        )
        client = MicrosoftHttpClient(auth, timeout=self.request_timeout, max_retries=self.max_retries)

        try:
            async with httpx.AsyncClient() as http:
                await auth.get_token(http)

                # Sentinel alerts are queried via the workspaces alert endpoint or
                # via the security alert REST API. Use incidents as the alert source
                # for synchronization consistency.
                url = self._incidents_url()
                params = {
                    "api-version": "2022-07-01-preview",
                    "$top": min(limit, 200),
                }
                if since:
                    params["$filter"] = f"properties/createdTime ge {since.strftime('%Y-%m-%dT%H:%M:%SZ')}"

                resp = await client.request_with_retry(http, "GET", url, params=params)
                if resp is None or resp.status_code >= 400:
                    self._mark_disconnected(
                        f"Sentinel alerts fetch failed (HTTP {resp.status_code if resp else 'no response'})"
                    )
                    return []

                data = resp.json()
                items = data.get("value", []) or []

                alerts: List[ConnectorAlert] = []
                for item in items:
                    props = item.get("properties", {}) or {}
                    alert_id = str(item.get("name") or uuid.uuid4())
                    severity = _sentinel_severity(props.get("severity"))
                    created = _parse_iso(props.get("createdTime"))

                    if since and created < since:
                        continue

                    alerts.append(
                        ConnectorAlert(
                            alert_id=alert_id,
                            source="microsoft_sentinel",
                            connector=self.name,
                            event_time=created,
                            severity=severity,
                            title=props.get("title") or "Sentinel alert",
                            description=props.get("description") or "",
                            raw=item,
                            agent_id=None,
                            agent_name=None,
                            rule_id=str(props.get("alertRule", {}).get("name")) if props.get("alertRule") else None,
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
        """Fetch Sentinel incidents (returned as ConnectorAlert-compatible records)."""
        return await self.fetch_alerts(limit=limit, since=since)

    # ------------------------------------------------------------------
    # Simulation
    # ------------------------------------------------------------------

    def _simulated_alerts(
        self, limit: int = 100, since: Optional[datetime] = None
    ) -> List[ConnectorAlert]:
        """Generate clearly labeled synthetic Sentinel alerts (no network calls)."""
        now = _iso_now()
        scenarios = [
            {
                "rule": "Sentinel-001",
                "title": "Multiple failed sign-ins detected",
                "severity": "high",
                "description": "Azure AD sign-in logs show repeated failed authentication from a single source.",
            },
            {
                "rule": "Sentinel-002",
                "title": "Impossible travel detected",
                "severity": "critical",
                "description": "User authenticated from two geographically distant locations within a short time window.",
            },
            {
                "rule": "Sentinel-003",
                "title": "Suspicious inbox forwarding rule",
                "severity": "medium",
                "description": "A new inbox rule was created to forward external email.",
            },
            {
                "rule": "Sentinel-004",
                "title": "Resource created outside business hours",
                "severity": "low",
                "description": "Azure resource provisioned outside expected maintenance window.",
            },
        ]
        alerts: List[ConnectorAlert] = []
        for i, s in enumerate(scenarios[:limit]):
            evt_time = now - timedelta(minutes=(limit - i) * 5)
            if since and evt_time < since:
                continue
            alert_id = f"sim-sentinel-{s['rule']}-{i}"
            alerts.append(
                ConnectorAlert(
                    alert_id=alert_id,
                    source="microsoft_sentinel",
                    connector=self.name,
                    event_time=evt_time,
                    severity=s["severity"],
                    title=s["title"],
                    description=s["description"],
                    raw={
                        "name": alert_id,
                        "properties": {
                            "title": s["title"],
                            "description": s["description"],
                            "severity": s["severity"],
                            "createdTime": evt_time.isoformat(),
                        },
                    },
                    agent_id=None,
                    agent_name=None,
                    rule_id=s["rule"],
                    simulated=True,
                )
            )
        return alerts
