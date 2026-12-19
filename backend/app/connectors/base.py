"""Base connector class and shared data models for all security connectors.

Connectors are intentionally optional: by default they run in simulation mode
and return clearly labeled synthetic data. Live mode is opt-in and must never
claim connectivity unless actually tested against the real service.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class ConnectorStatus(str, Enum):
    """Connector status — one of live | simulated | disabled | disconnected.

    'live' is only set after a successful real connection test.
    'simulated' means the connector returns labeled synthetic data.
    'disabled' means the feature flag is off.
    'disconnected' means live mode was attempted but connection failed.
    """

    LIVE = "live"
    SIMULATED = "simulated"
    DISABLED = "disabled"
    DISCONNECTED = "disconnected"


@dataclass
class ConnectorAlert:
    """Normalized alert produced by a connector."""

    alert_id: str
    source: str  # e.g. "wazuh", "sysmon"
    connector: str  # e.g. "wazuh-manager-01"
    event_time: datetime
    severity: str  # info, low, medium, high, critical
    title: str
    description: Optional[str] = None
    raw: Optional[Dict[str, Any]] = None
    agent_id: Optional[str] = None
    agent_name: Optional[str] = None
    rule_id: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    simulated: bool = True


@dataclass
class ConnectorHealth:
    """Health status of a connector."""

    connector: str
    status: ConnectorStatus
    last_sync: Optional[datetime] = None
    error_message: Optional[str] = None
    details: Optional[Dict[str, Any]] = None


class BaseConnector:
    """Abstract base for all SentinelForge security connectors.

    Subclasses must implement connect, disconnect, health, and fetch_alerts.
    All connectors support simulation mode (default) and optional live mode.
    """

    def __init__(
        self,
        name: str,
        source: str,
        enabled: bool = True,
        live_mode: bool = False,
    ):
        self.name = name
        self.source = source
        self.enabled = enabled
        self.live_mode = live_mode
        self._status = (
            ConnectorStatus.DISABLED if not enabled else ConnectorStatus.SIMULATED
        )
        self._last_sync: Optional[datetime] = None
        self._error_message: Optional[str] = None
        self._checkpoint: Optional[str] = None  # incremental sync cursor

    @property
    def status(self) -> ConnectorStatus:
        return self._status

    @property
    def last_sync(self) -> Optional[datetime]:
        return self._last_sync

    @property
    def error_message(self) -> Optional[str]:
        return self._error_message

    @property
    def checkpoint(self) -> Optional[str]:
        return self._checkpoint

    def health(self) -> ConnectorHealth:
        """Report current connector health."""
        return ConnectorHealth(
            connector=self.name,
            status=self._status,
            last_sync=self._last_sync,
            error_message=self._error_message,
            details={"source": self.source, "simulated": self._status == ConnectorStatus.SIMULATED},
        )

    async def connect(self) -> bool:
        """Establish connection to the source. Returns True on success."""
        raise NotImplementedError

    async def disconnect(self) -> bool:
        """Close the connection. Returns True on success."""
        raise NotImplementedError

    async def fetch_alerts(
        self,
        limit: int = 100,
        since: Optional[datetime] = None,
    ) -> List[ConnectorAlert]:
        """Fetch alerts from the source.

        Args:
            limit: maximum number of alerts to return.
            since: only return alerts newer than this timestamp.
        """
        raise NotImplementedError

    def _mark_healthy(self, checkpoint: Optional[str] = None):
        self._status = (
            ConnectorStatus.LIVE if self.live_mode else ConnectorStatus.SIMULATED
        )
        self._last_sync = datetime.now(timezone.utc)
        self._error_message = None
        if checkpoint is not None:
            self._checkpoint = checkpoint

    def _mark_disconnected(self, error: str):
        self._status = ConnectorStatus.DISCONNECTED
        self._error_message = error
        self._last_sync = datetime.now(timezone.utc)

    def _mark_simulated(self):
        self._status = ConnectorStatus.SIMULATED
        self._last_sync = datetime.now(timezone.utc)
        self._error_message = None
        self._checkpoint = None

    def to_health_dict(self) -> Dict[str, Any]:
        h = self.health()
        return {
            "connector": h.connector,
            "status": h.status.value,
            "last_sync": h.last_sync.isoformat() if h.last_sync else None,
            "error_message": h.error_message,
            "details": h.details,
        }
