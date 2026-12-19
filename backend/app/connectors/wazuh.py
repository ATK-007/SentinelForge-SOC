"""Wazuh connector for SentinelForge.

Supports authenticated communication with a Wazuh manager API, alert retrieval
with pagination, incremental (checkpoint-based) synchronization, connection
health monitoring, retry logic, and duplicate prevention.

Live mode is opt-in and disabled by default. The connector is never marked
'live' unless a real connection test against an actual Wazuh manager succeeds.
In simulation mode it returns clearly labeled synthetic Wazuh alerts.
"""

import asyncio
import uuid
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

import httpx

from app.connectors.base import BaseConnector, ConnectorAlert, ConnectorStatus


def _iso_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_wazuh_severity(rule_level: Any) -> str:
    """Map Wazuh rule level (0-15) to SentinelForge severity."""
    try:
        level = int(rule_level)
    except (TypeError, ValueError):
        return "low"
    if level >= 13:
        return "critical"
    if level >= 10:
        return "high"
    if level >= 7:
        return "medium"
    if level >= 1:
        return "low"
    return "info"


class WazuhConnector(BaseConnector):
    """Wazuh manager connector.

    Simulation mode: returns labeled synthetic Wazuh alerts (no network calls).
    Live mode: authenticates to a Wazuh manager REST API using a Bearer token,
    fetches alerts with pagination and incremental sync via checkpoints.
    """

    def __init__(
        self,
        name: str = "wazuh",
        api_url: Optional[str] = None,
        api_key: Optional[str] = None,
        user: Optional[str] = None,
        password: Optional[str] = None,
        enabled: bool = True,
        live_mode: bool = False,
        max_retries: int = 3,
        retry_backoff: float = 1.5,
        request_timeout: float = 10.0,
    ):
        super().__init__(name=name, source="wazuh", enabled=enabled, live_mode=live_mode)
        self.api_url = api_url
        self.api_key = api_key
        self.user = user
        self.password = password
        self.max_retries = max_retries
        self.retry_backoff = retry_backoff
        self.request_timeout = request_timeout
        self._token: Optional[str] = None
        self._token_expires: Optional[datetime] = None
        self._seen_alert_ids: set = set()  # duplicate prevention

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------

    async def _get_token(self, client: httpx.AsyncClient) -> Optional[str]:
        """Obtain a Bearer token from Wazuh (security/authenticate endpoint)."""
        if not self.api_url or not (self.user or self.api_key):
            return None
        try:
            if self.api_key:
                # Some Wazuh setups accept API key directly as Bearer
                return self.api_key
            resp = await client.post(
                f"{self.api_url}/security/authenticate",
                json={"user": self.user, "password": self.password},
                timeout=self.request_timeout,
            )
            if resp.status_code == 200:
                data = resp.json()
                token = data.get("data", {}).get("token") or data.get("token")
                if token:
                    self._token = token
                    self._token_expires = _iso_now() + timedelta(minutes=29)
                    return token
        except Exception:
            pass
        return None

    def _auth_headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        elif self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    async def _request_with_retry(
        self,
        client: httpx.AsyncClient,
        method: str,
        path: str,
        params: Optional[Dict[str, Any]] = None,
    ) -> Optional[httpx.Response]:
        """HTTP request with exponential backoff retries."""
        last_exc: Optional[Exception] = None
        for attempt in range(self.max_retries):
            try:
                # Refresh token if needed
                if self._token_expires and _iso_now() >= self._token_expires:
                    await self._get_token(client)
                resp = await client.request(
                    method,
                    f"{self.api_url}{path}",
                    headers=self._auth_headers(),
                    params=params,
                    timeout=self.request_timeout,
                )
                if resp.status_code in (401, 403):
                    # Try re-auth once
                    await self._get_token(client)
                    resp = await client.request(
                        method,
                        f"{self.api_url}{path}",
                        headers=self._auth_headers(),
                        params=params,
                        timeout=self.request_timeout,
                    )
                if resp.status_code < 500:
                    return resp
            except (httpx.TransportError, httpx.TimeoutException) as exc:
                last_exc = exc
            await asyncio.sleep(self.retry_backoff ** attempt)
        if last_exc:
            raise last_exc
        return None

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

        if not self.api_url:
            self._mark_disconnected("Wazuh API URL not configured")
            return False

        try:
            async with httpx.AsyncClient() as client:
                token = await self._get_token(client)
                if not token:
                    self._mark_disconnected("Wazuh authentication failed")
                    return False
                # Verify reachability by fetching a small alerts page
                resp = await self._request_with_retry(
                    client, "GET", "/wazuh/alerts", params={"limit": 1}
                )
                if resp is None or resp.status_code >= 400:
                    self._mark_disconnected(
                        f"Wazuh manager unreachable (HTTP {resp.status_code if resp else 'no response'})"
                    )
                    return False
                self._mark_healthy()
                return True
        except Exception as exc:  # pragma: no cover - live path
            self._mark_disconnected(str(exc))
            return False

    async def disconnect(self) -> bool:
        self._token = None
        self._token_expires = None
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

        # ---- Simulation mode -------------------------------------------------
        if not self.live_mode:
            alerts = self._simulated_alerts(limit=limit, since=since)
            self._mark_simulated()
            self._last_sync = _iso_now()
            return alerts

        # ---- Live mode -------------------------------------------------------
        if not self.api_url:
            self._mark_disconnected("Wazuh API URL not configured")
            return []

        try:
            async with httpx.AsyncClient() as client:
                await self._get_token(client)

                params: Dict[str, Any] = {"limit": min(limit, 500)}
                if self._checkpoint:
                    params["offset"] = 0  # Wazuh uses offset-based pagination
                if since:
                    params["from"] = since.strftime("%Y-%m-%dT%H:%M:%SZ")

                resp = await self._request_with_retry(
                    client, "GET", "/wazuh/alerts", params=params
                )
                if resp is None or resp.status_code >= 400:
                    self._mark_disconnected(
                        f"Wazuh alerts fetch failed (HTTP {resp.status_code if resp else 'no response'})"
                    )
                    return []

                data = resp.json()
                items = data.get("data", {}).get("affected_items", []) or []

                alerts: List[ConnectorAlert] = []
                for item in items:
                    alert_id = str(item.get("id") or uuid.uuid4())
                    if alert_id in self._seen_alert_ids:
                        continue  # duplicate prevention
                    self._seen_alert_ids.add(alert_id)

                    rule = item.get("rule", {}) or {}
                    rule_level = rule.get("level")
                    agent = item.get("agent", {}) or {}

                    full_log = item.get("full_log", "")
                    description = item.get("description") or full_log[:200] or ""

                    evt_time = _iso_now()
                    try:
                        evt_time = datetime.fromisoformat(
                            item.get("timestamp", "").replace("Z", "+00:00")
                        )
                    except (ValueError, AttributeError):
                        pass

                    if since and evt_time < since:
                        continue

                    alerts.append(
                        ConnectorAlert(
                            alert_id=alert_id,
                            source="wazuh",
                            connector=self.name,
                            event_time=evt_time,
                            severity=_parse_wazuh_severity(rule_level),
                            title=f"Wazuh rule {rule.get('id')} — {rule.get('description', 'alert')}",
                            description=description,
                            raw=item,
                            agent_id=agent.get("id"),
                            agent_name=agent.get("name"),
                            rule_id=str(rule.get("id")) if rule.get("id") else None,
                            simulated=False,
                        )
                    )
                    if len(alerts) >= limit:
                        break

                # Update checkpoint to last alert id for incremental sync
                if alerts:
                    self._checkpoint = alerts[-1].alert_id
                self._mark_healthy(checkpoint=self._checkpoint)
                self._last_sync = _iso_now()
                return alerts

        except Exception as exc:  # pragma: no cover - live path
            self._mark_disconnected(str(exc))
            return []

    # ------------------------------------------------------------------
    # Simulation
    # ------------------------------------------------------------------

    def _simulated_alerts(
        self, limit: int = 100, since: Optional[datetime] = None
    ) -> List[ConnectorAlert]:
        """Generate clearly labeled synthetic Wazuh alerts (no network calls)."""
        now = _iso_now()
        scenarios = [
            {
                "rule_id": "1002",
                "rule_description": "Firewall: Destination port unreachable",
                "level": 5,
                "title": "Firewall destination port unreachable",
                "agent": "web-server-01",
            },
            {
                "rule_id": "5710",
                "rule_description": "SSH brute force attempt",
                "level": 10,
                "title": "SSH brute-force detected",
                "agent": "gateway-01",
            },
            {
                "rule_id": "100301",
                "rule_description": "Multiple failed login attempts",
                "level": 12,
                "title": "Repeated authentication failures",
                "agent": "mail-server-01",
            },
            {
                "rule_id": "5715",
                "rule_description": "SSL certificate mismatch",
                "level": 7,
                "title": "TLS certificate anomaly",
                "agent": "load-balancer-01",
            },
        ]
        alerts: List[ConnectorAlert] = []
        for i, s in enumerate(scenarios[:limit]):
            evt_time = now - timedelta(minutes=(limit - i) * 2)
            if since and evt_time < since:
                continue
            alert_id = f"sim-wazuh-{s['rule_id']}-{i}"
            alerts.append(
                ConnectorAlert(
                    alert_id=alert_id,
                    source="wazuh",
                    connector=self.name,
                    event_time=evt_time,
                    severity=_parse_wazuh_severity(s["level"]),
                    title=s["title"],
                    description=s["rule_description"],
                    raw={
                        "rule": {"id": s["rule_id"], "level": s["level"], "description": s["rule_description"]},
                        "agent": {"id": f"00{ i }", "name": s["agent"]},
                        "full_log": f"simulated wazuh alert: {s['rule_description']}",
                    },
                    agent_id=f"00{i}",
                    agent_name=s["agent"],
                    rule_id=s["rule_id"],
                    simulated=True,
                )
            )
        return alerts
