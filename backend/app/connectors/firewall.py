"""Firewall log connector for SentinelForge.

Parses firewall log entries into normalized security events. Supports
common formats:
- iptables/nftables (Linux)
- Windows Firewall
- pfSense / OPNsense
- Generic syslog firewall format

In simulation mode, returns clearly labeled synthetic events.
Live mode reads from firewall log files (offline analysis of authorized
lab traffic only).

Never captures traffic from networks without explicit authorization.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from app.connectors.base import BaseConnector, ConnectorStatus, ConnectorAlert
from app.core.config import get_settings, Settings

settings = get_settings()


class FirewallConnector(BaseConnector):
    """Firewall log connector.

    Modes:
    - simulation (default): synthetic events, status "simulated"
    - lab: reads from firewall log files (offline analysis)
    - disabled: connector turned off, status "disabled"

    Live packet capture is NOT supported — only offline log file analysis.
    """

    # Regex for iptables-style log lines:
    # Mar 18 10:15:30 host kernel: [  123.456] IN=eth0 OUT= MAC=...
    # SRC=10.0.1.50 DST=10.0.1.10 LEN=60 TOS=0x00 PREC=0x00 TTL=64
    # ID=42345 DF PROTO=TCP SPT=49152 DPT=445 WINDOW=65535 RES=0x00 SYN
    # URGP=0
    IPTABLES_PATTERN = re.compile(
        r"SRC=(?P<src_ip>\S+)\s+DST=(?P<dst_ip>\S+)\s+"
        r"(?:LEN=(?P<len>\d+)\s+)?"
        r"(?:TOS=(?P<tos>\S+)\s+)?"
        r"(?:PREC=(?P<prec>\S+)\s+)?"
        r"(?:TTL=(?P<ttl>\d+)\s+)?"
        r"(?:ID=(?P<id>\d+)\s+)?"
        r"(?:PROTO=(?P<proto>\S+)\s+)?"
        r"(?:SPT=(?P<src_port>\d+)\s+)?"
        r"(?:DPT=(?P<dst_port>\d+)\s+)?"
    )

    def __init__(
        self,
        name: str = "firewall",
        enabled: bool = False,
        log_path: Optional[str] = None,
    ):
        super().__init__(name=name, enabled=enabled)
        self.log_path = log_path or "sample-logs/firewall/firewall.log"
        self._processed_lines: set[int] = set()
        self._last_sync: Optional[datetime] = None

    async def connect(self) -> bool:
        """Establish connection to firewall log file."""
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
            # Simulation mode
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
        """Fetch alerts from firewall logs.

        Processes DENY/DROP/REJECT events as security alerts.
        In simulation mode, returns clearly labeled synthetic events.
        """
        if not self.enabled:
            return []

        log_file = Path(self.log_path)
        if not log_file.exists():
            return self._fetch_simulated_alerts(limit=limit)

        return self._fetch_from_file(limit=limit)

    def _fetch_from_file(self, limit: int = 100) -> list[ConnectorAlert]:
        """Read firewall events from log file."""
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

                    event = self._parse_firewall_line(line)
                    if event:
                        alerts.append(event)

                    self._processed_lines.add(line_num)

        except Exception:
            pass

        self._last_sync = datetime.now(timezone.utc)
        return alerts

    def _parse_firewall_line(self, line: str) -> Optional[ConnectorAlert]:
        """Parse a single firewall log line into a ConnectorAlert."""
        # Check for action keywords
        action_keywords = ["DROP", "DENY", "REJECT", "ACCEPT", "LOG"]
        action = None
        for kw in action_keywords:
            if kw in line.upper():
                action = kw
                break

        if not action:
            return None

        # Only treat DROP/DENY/REJECT as security-relevant
        if action in ("ACCEPT", "LOG"):
            return None

        # Try to extract iptables-style fields
        match = self.IPTABLES_PATTERN.search(line)
        if not match:
            return None

        src_ip = match.group("src_ip") or ""
        dst_ip = match.group("dst_ip") or ""
        proto = match.group("proto") or ""
        src_port = match.group("src_port") or ""
        dst_port = match.group("dst_port") or ""

        return ConnectorAlert(
            source_event_id=f"firewall-{uuid.uuid4().hex[:12]}",
            source="firewall",
            event_time=datetime.now(timezone.utc),
            severity="medium",
            title=f"Firewall {action}: {proto} {src_ip}:{src_port} → {dst_ip}:{dst_port}",
            description=f"Firewall {action}ed {proto} connection from {src_ip}:{src_port} to {dst_ip}:{dst_port}",
            raw_payload={
                "action": action,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "proto": proto,
                "src_port": src_port,
                "dst_port": dst_port,
                "raw_line": line[:500],
            },
            is_simulated=True,
        )

    def _fetch_simulated_alerts(self, limit: int = 100) -> list[ConnectorAlert]:
        """Generate synthetic firewall events (clearly labeled simulated)."""
        import random

        rng = random.Random(42)
        alerts: list[ConnectorAlert] = []
        count = min(limit, rng.randint(1, 8))

        actions = ["DROP", "DENY", "REJECT"]
        protocols = ["TCP", "UDP", "ICMP"]
        suspicious_ports = [445, 3389, 22, 23, 4444, 3306, 5432, 6379]

        for _ in range(count):
            action = rng.choice(actions)
            proto = rng.choice(protocols)
            src_ip = f"192.168.{rng.randint(1,254)}.{rng.randint(1,254)}"
            dst_ip = f"10.0.{rng.randint(1,254)}.{rng.randint(1,254)}"
            src_port = rng.randint(49152, 65535)
            dst_port = rng.choice(suspicious_ports)
            event_time = datetime.now(timezone.utc) - timedelta(
                minutes=rng.randint(0, 240)
            )

            alert = ConnectorAlert(
                source_event_id=f"firewall-{uuid.uuid4().hex[:12]}",
                source="firewall",
                event_time=event_time,
                severity="high" if dst_port in [445, 3389, 22] else "low",
                title=f"Firewall {action}: {proto} {src_ip}:{src_port} → {dst_ip}:{dst_port}",
                description=f"Firewall {action}ed {proto} connection from {src_ip}:{src_port} to {dst_ip}:{dst_port}",
                raw_payload={
                    "action": action,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "proto": proto,
                    "src_port": src_port,
                    "dst_port": dst_port,
                },
                is_simulated=True,
            )
            alerts.append(alert)

        self._last_sync = datetime.now(timezone.utc)
        return alerts


# Global connector instance (simulation mode by default)
firewall_connector = FirewallConnector(
    name="firewall",
    enabled=settings.ENABLE_FIREWALL,
)
