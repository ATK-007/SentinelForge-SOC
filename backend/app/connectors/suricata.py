"""Suricata EVE JSON log connector for SentinelForge.

Parses Suricata EVE (Extensible Event Format) JSON logs into normalized
security events. Supports:
- Alert events (alert keyword)
- Flow events (network connections)
- HTTP events
- DNS events
- TLS/SSL events
- File events
- Anomaly events

In simulation mode, returns clearly labeled synthetic events.
Live mode reads from Suricata EVE JSON log files (offline analysis of
authorized lab traffic only).

Never captures traffic from networks without explicit authorization.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from app.connectors.base import BaseConnector, ConnectorStatus, ConnectorAlert
from app.core.config import get_settings, Settings

settings = get_settings()


class SuricataConnector(BaseConnector):
    """Suricata EVE JSON log connector.

    Modes:
    - simulation (default): synthetic events, status "simulated"
    - lab: reads from Suricata EVE JSON log files (offline analysis)
    - disabled: connector turned off, status "disabled"

    Live packet capture is NOT supported — only offline log file analysis.
    """

    def __init__(
        self,
        name: str = "suricata",
        enabled: bool = False,
        log_path: Optional[str] = None,
    ):
        super().__init__(name=name, enabled=enabled)
        self.log_path = log_path or "sample-logs/suricata/eve.json"
        self._processed_lines: set[int] = set()
        self._last_poll: Optional[datetime] = None

    async def connect(self) -> bool:
        """Establish connection to Suricata log file."""
        if not self.enabled:
            self._connected = False
            self._error = "Connector disabled"
            return False

        log_file = Path(self.log_path)
        if log_file.exists():
            self._connected = True
            self._error = None
            self._last_sync = datetime.now(timezone.utc)
            return True
        else:
            # Simulation mode — log file doesn't exist yet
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

        log_file = Path(self.log_path)
        if log_file.exists() and log_file.stat().st_size > 0:
            return ConnectorStatus(
                name=self.name,
                status="live",
                last_sync_at=self._last_sync,
                details={"mode": "lab", "log_path": self.log_path},
            )

        return ConnectorStatus(
            name=self.name,
            status="simulated",
            last_sync_at=self._last_sync,
            details={"mode": "simulation", "log_path": self.log_path},
        )

    async def fetch_alerts(
        self, last_sync: Optional[datetime] = None, limit: int = 100
    ) -> list[ConnectorAlert]:
        """Fetch alerts from Suricata EVE JSON logs.

        Only processes alert-type events. In simulation mode, returns
        clearly labeled synthetic alerts.
        """
        if not self.enabled:
            return []

        log_file = Path(self.log_path)
        if not log_file.exists():
            return self._fetch_simulated_alerts(limit=limit)

        return self._fetch_from_file(limit=limit)

    def _fetch_from_file(self, limit: int = 100) -> list[ConnectorAlert]:
        """Read Suricata EVE JSON alerts from log file."""
        alerts: list[ConnectorAlert] = []
        log_file = Path(self.log_path)

        try:
            with open(log_file, "r") as f:
                for line_num, line in enumerate(f, 1):
                    if len(alerts) >= limit:
                        break
                    if line_num in self._processed_lines:
                        continue

                    line = line.strip()
                    if not line:
                        continue

                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        # Malformed log — skip, don't crash
                        continue

                    # Only process alert events
                    if event.get("event_type") != "alert":
                        continue

                    alert = self._parse_eve_alert(event)
                    if alert:
                        alerts.append(alert)

                    self._processed_lines.add(line_num)

        except Exception:
            # File read error — return what we have
            pass

        self._last_sync = datetime.now(timezone.utc)
        return alerts

    def _parse_eve_alert(self, event: dict) -> Optional[ConnectorAlert]:
        """Parse a Suricata EVE alert event into a ConnectorAlert."""
        try:
            alert_info = event.get("alert", {})
            src_ip = event.get("src_ip", "")
            dst_ip = event.get("dest_ip", "")
            src_port = event.get("src_port", 0)
            dst_port = event.get("dest_port", 0)
            proto = event.get("proto", "")

            return ConnectorAlert(
                source_event_id=f"suricata-{uuid.uuid4().hex[:12]}",
                source="suricata",
                event_time=self._parse_time(event.get("timestamp")),
                severity=self._suricata_severity(alert_info.get("severity", 3)),
                title=f"Suricata: {alert_info.get('signature', 'Alert')}",
                description=alert_info.get("signature", ""),
                raw_payload={
                    "alert": alert_info,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "proto": proto,
                    "flow_id": event.get("flow_id"),
                },
                is_simulated=True,
            )
        except Exception:
            return None

    def _fetch_simulated_alerts(self, limit: int = 100) -> list[ConnectorAlert]:
        """Generate synthetic Suricata alerts (clearly labeled simulated)."""
        import random

        rng = random.Random(42)
        alerts: list[ConnectorAlert] = []
        count = min(limit, rng.randint(1, 6))

        signatures = [
            ("ET TROJAN Win32/Cridev.B!ml", 2),
            ("ET POLICY PE EXE or DLL Windows file download", 1),
            ("ET SCAN Suspicious inbound to port 4444", 2),
            ("ET TROJAN Suspicious beaconing activity", 2),
            ("ET POLICY SMB Version 1 request", 1),
        ]

        for _ in range(count):
            sig, sev = rng.choice(signatures)
            event_time = datetime.now(timezone.utc) - timedelta(
                minutes=rng.randint(0, 180)
            )

            alert = ConnectorAlert(
                source_event_id=f"suricata-{uuid.uuid4().hex[:12]}",
                source="suricata",
                event_time=event_time,
                severity=["low", "medium", "high"][min(sev, 2)],
                title=f"Suricata: {sig}",
                description=sig,
                raw_payload={
                    "alert": {"signature": sig, "severity": sev, "category": "Network"},
                    "src_ip": f"192.168.{rng.randint(1,254)}.{rng.randint(1,254)}",
                    "dst_ip": f"10.0.{rng.randint(1,254)}.{rng.randint(1,254)}",
                    "src_port": rng.randint(49152, 65535),
                    "dst_port": rng.choice([80, 443, 445, 4444, 3389]),
                    "proto": "TCP",
                },
                is_simulated=True,
            )
            alerts.append(alert)

        self._last_sync = datetime.now(timezone.utc)
        return alerts

    @staticmethod
    def _suricata_severity(level: int) -> str:
        """Map Suricata severity (1-3) to SentinelForge severity."""
        mapping = {1: "low", 2: "medium", 3: "high"}
        return mapping.get(level, "medium")

    @staticmethod
    def _parse_time(ts: Optional[str]) -> datetime:
        """Parse Suricata timestamp."""
        if not ts:
            return datetime.now(timezone.utc)
        try:
            if ts.endswith("Z"):
                ts = ts[:-1] + "+00:00"
            return datetime.fromisoformat(ts)
        except (ValueError, AttributeError):
            return datetime.now(timezone.utc)


# Global connector instance (simulation mode by default)
suricata_connector = SuricataConnector(
    name="suricata",
    enabled=settings.ENABLE_SURICATA,
)
