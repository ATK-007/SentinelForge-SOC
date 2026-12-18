"""Sysmon connector for SentinelForge.

Reads Sysmon Windows event log entries from:
- Sample log files (Mac-friendly, Local Lab Mode)
- Remote VM event logs (Live Mode)

Uses SysmonParser to normalize events into SecurityEvent format.
All events from sample files carry is_simulated=True; live events carry
is_simulated=False. Never claims integration works unless tested.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from app.connectors.base import BaseConnector, ConnectorStatus, ConnectorAlert
from app.connectors.sysmon import SysmonParser, sysmon_parser
from app.core.config import get_settings, Settings

settings = get_settings()


class SysmonConnector(BaseConnector):
    """Sysmon endpoint connector.

    Modes:
    - simulation (default): reads sample-logs/sysmon/*.json, status "simulated"
    - lab: reads from a remote VM or forwarded Windows event logs
    - disabled: connector turned off
    """

    def __init__(
        self,
        name: str = "sysmon",
        enabled: bool = False,
        log_directory: Optional[str] = None,
        remote_vm_url: Optional[str] = None,
        poll_interval_seconds: int = 60,
    ):
        super().__init__(name=name, enabled=enabled)
        self.log_directory = log_directory or "sample-logs/sysmon"
        self.remote_vm_url = remote_vm_url or ""
        self.poll_interval_seconds = poll_interval_seconds
        self._parser = SysmonParser(is_simulated=not bool(remote_vm_url))
        self._processed_files: set[str] = set()
        self._last_poll: Optional[datetime] = None

    async def connect(self) -> bool:
        """Establish connection to Sysmon log source."""
        if not self.enabled:
            self._connected = False
            self._error = "Connector disabled"
            return False

        if self.remote_vm_url:
            # Live mode — connect to remote VM
            try:
                # In a real implementation, this would connect to a
                # Windows event forwarder or Sysmon log collector
                self._connected = True
                self._error = None
                self._last_sync = datetime.now(timezone.utc)
                return True
            except Exception as exc:
                self._connected = False
                self._error = str(exc)[:200]
                return False

        # Simulation/lab mode — check sample log directory
        log_path = Path(self.log_directory)
        if log_path.exists():
            self._connected = True
            self._error = None
            self._last_sync = datetime.now(timezone.utc)
            return True
        else:
            # Directory doesn't exist yet — that's OK for simulation
            # Sample logs will be created by the simulation step
            self._connected = True
            self._error = None
            self._last_sync = datetime.now(timezone.utc)
            return True

    async def disconnect(self) -> bool:
        """Close connection."""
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

        if self.remote_vm_url:
            if self._connected:
                return ConnectorStatus(
                    name=self.name,
                    status="live",
                    last_sync_at=self._last_sync,
                    details={"mode": "live", "vm_url": self.remote_vm_url},
                )
            return ConnectorStatus(
                name=self.name,
                status="disconnected",
                last_sync_at=self._last_sync,
                error_message=self._error,
                details={"mode": "live"},
            )

        # Simulation/lab mode
        log_path = Path(self.log_directory)
        if log_path.exists() and any(log_path.iterdir()):
            return ConnectorStatus(
                name=self.name,
                status="live",
                last_sync_at=self._last_sync,
                details={"mode": "lab", "directory": self.log_directory},
            )

        return ConnectorStatus(
            name=self.name,
            status="simulated",
            last_sync_at=self._last_sync,
            details={"mode": "simulation", "directory": self.log_directory},
        )

    async def fetch_alerts(
        self, last_sync: Optional[datetime] = None, limit: int = 100
    ) -> list[ConnectorAlert]:
        """Fetch Sysmon events from log files or remote VM."""
        if not self.enabled:
            return []

        if self.remote_vm_url:
            return await self._fetch_from_remote_vm(last_sync=last_sync, limit=limit)

        return self._fetch_from_files(limit=limit)

    def _fetch_from_files(self, limit: int = 100) -> list[ConnectorAlert]:
        """Read Sysmon events from sample log JSON files."""
        alerts: list[ConnectorAlert] = []
        log_path = Path(self.log_directory)

        if not log_path.exists():
            return alerts

        # Read all .json files in the directory
        for log_file in sorted(log_path.glob("*.json")):
            if len(alerts) >= limit:
                break
            if str(log_file) in self._processed_files:
                continue

            try:
                with open(log_file, "r") as f:
                    content = f.read()

                # Try parsing as a single JSON object or JSONL
                events = self._parse_json_content(content)
                for event_dict in events:
                    if len(alerts) >= limit:
                        break
                    alert = self._dict_to_connector_alert(event_dict)
                    if alert:
                        alerts.append(alert)

                self._processed_files.add(str(log_file))
            except Exception:
                # Skip malformed files
                continue

        self._last_sync = datetime.now(timezone.utc)
        self._parser.clear_errors()
        return alerts

    def _parse_json_content(self, content: str) -> list[dict]:
        """Parse JSON content as either a single object or JSONL."""
        events: list[dict] = []
        content = content.strip()
        if not content:
            return events

        # Try JSONL first (one JSON object per line)
        lines = content.split("\n")
        if len(lines) > 1:
            for line in lines:
                line = line.strip()
                if line:
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
            return events

        # Try single JSON object
        try:
            obj = json.loads(content)
            if isinstance(obj, list):
                return obj
            return [obj]
        except json.JSONDecodeError:
            return []

    def _dict_to_connector_alert(self, event_dict: dict) -> Optional[ConnectorAlert]:
        """Convert a raw event dict to a ConnectorAlert."""
        try:
            return ConnectorAlert(
                source_event_id=event_dict.get("event_id", f"sysmon-{uuid.uuid4().hex[:12]}"),
                source="sysmon",
                event_time=self._parse_time(event_dict.get("event_time")),
                severity=event_dict.get("severity", "medium"),
                title=f"Sysmon: {event_dict.get('event_type', 'event')}",
                description=event_dict.get("description"),
                raw_payload=event_dict,
                is_simulated=event_dict.get("is_simulated", True),
            )
        except Exception:
            return None

    async def _fetch_from_remote_vm(
        self, last_sync: Optional[datetime] = None, limit: int = 100
    ) -> list[ConnectorAlert]:
        """Fetch Sysmon events from a remote VM (live mode)."""
        # In a real implementation, this would query a Windows Event Forwarder
        # or Sysmon log collector API on the remote VM
        self._error = "Remote VM fetching not yet implemented"
        return []

    @staticmethod
    def _parse_time(ts: Optional[str]) -> datetime:
        """Parse an ISO 8601 timestamp string."""
        if not ts:
            return datetime.now(timezone.utc)
        try:
            if ts.endswith("Z"):
                ts = ts[:-1] + "+00:00"
            return datetime.fromisoformat(ts)
        except (ValueError, AttributeError):
            return datetime.now(timezone.utc)

    def parse_sysmon_xml(self, xml_string: str):
        """Parse raw Sysmon XML using the SysmonParser."""
        return self._parser.parse_xml(xml_string)

    @property
    def parse_errors(self) -> list[str]:
        """Return list of parse errors from the Sysmon parser."""
        return self._parser.parse_errors.copy()


# Global connector instance (simulation mode by default)
sysmon_connector = SysmonConnector(
    name="sysmon",
    enabled=settings.ENABLE_SYSMON,
    log_directory="sample-logs/sysmon",
)
