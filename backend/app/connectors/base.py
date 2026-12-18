"""Base connector class for SentinelForge security connectors.

All connectors inherit from BaseConnector and implement a common interface:
- connect() / disconnect() — connection management
- health() — connection health status
- fetch_alerts() — retrieve alerts with pagination
- acknowledge() — duplicate prevention via processed alert IDs

Connectors report status as: live, simulated, disabled, or disconnected.
Never claim an integration is working unless tested against the actual service.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


@dataclass
class ConnectorStatus:
    """Connector health status."""
    name: str
    status: str  # live | simulated | disabled | disconnected
    last_sync_at: Optional[datetime] = None
    error_message: Optional[str] = None
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "connector_name": self.name,
            "status": self.status,
            "last_sync_at": self.last_sync_at.isoformat() if self.last_sync_at else None,
            "error_message": self.error_message,
            "details": self.details,
        }


@dataclass
class ConnectorAlert:
    """Normalized alert from a connector."""
    source_event_id: str
    source: str
    event_time: datetime
    severity: str
    title: str
    description: Optional[str] = None
    raw_payload: dict = field(default_factory=dict)
    is_simulated: bool = False


class BaseConnector(ABC):
    """Abstract base class for all security connectors."""

    def __init__(self, name: str, enabled: bool = False):
        self.name = name
        self.enabled = enabled
        self._connected = False
        self._last_sync: Optional[datetime] = None
        self._processed_ids: set[str] = set()  # duplicate prevention
        self._error: Optional[str] = None

    @abstractmethod
    async def connect(self) -> bool:
        """Establish connection to the source system. Returns True on success."""

    @abstractmethod
    async def disconnect(self) -> bool:
        """Close connection. Returns True on success."""

    @abstractmethod
    async def health(self) -> ConnectorStatus:
        """Return current connector health status."""

    @abstractmethod
    async def fetch_alerts(
        self, last_sync: Optional[datetime] = None, limit: int = 100
    ) -> list[ConnectorAlert]:
        """Fetch alerts since last_sync, up to limit."""

    def is_duplicate(self, alert_id: str) -> bool:
        """Check if an alert has already been processed (duplicate prevention)."""
        return alert_id in self._processed_ids

    def mark_processed(self, alert_id: str) -> None:
        """Mark an alert as processed to prevent duplicate handling."""
        self._processed_ids.add(alert_id)

    def clear_processed(self, older_than: Optional[datetime] = None) -> None:
        """Clear processed IDs cache (optionally only old entries)."""
        if older_than is None:
            self._processed_ids.clear()
        else:
            # In a production implementation, track timestamps per ID
            pass

    def status_from_health(self, healthy: bool, error: Optional[str] = None) -> str:
        """Determine status string from health check result."""
        if not self.enabled:
            return "disabled"
        if not self._connected:
            return "disconnected"
        if healthy:
            return "live"
        return "disconnected"
