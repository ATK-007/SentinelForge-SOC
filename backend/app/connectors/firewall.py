"""Firewall log connector for SentinelForge.

Parses firewall log entries into normalized ConnectorAlert objects. Supports
common formats:
- iptables/nftables (Linux) — DROP/DENY/REJECT lines
- Windows Firewall
- pfSense / OPNsense
- Generic syslog firewall format

Live packet capture is NOT supported — only offline analysis of authorized
lab log files. Live mode reads from firewall log files.

In simulation mode, returns clearly labeled synthetic events.
Never captures traffic from networks without explicit authorization.
"""

import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.connectors.base import BaseConnector, ConnectorAlert, ConnectorStatus


def _iso_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(ts: Optional[str]) -> datetime:
    if not ts:
        return _iso_now()
    try:
        return datetime.fromisoformat(ts)
    except (ValueError, AttributeError):
        return _iso_now()


# iptables/nftables kernel log lines contain key=value pairs in varying order.
# Extract SRC, DST, SPT, DPT, PROTO independently (order-independent).
_IPTABLES_RE = re.compile(
    r"SRC=(?P<src_ip>\S+)",
)
_DST_RE = re.compile(r"DST=(?P<dst_ip>\S+)")
_SPT_RE = re.compile(r"SPT=(?P<src_port>\d+)")
_DPT_RE = re.compile(r"DPT=(?P<dst_port>\d+)")
_PROTO_RE = re.compile(r"PROTO=(?P<proto>\S+)")


def _firewall_severity(action: Optional[str], dst_port: Optional[int]) -> str:
    """Map firewall action + port to SentinelForge severity."""
    action = (action or "").upper()
    if action in ("DROP", "DENY", "REJECT") and dst_port in (445, 3389, 22, 23):
        return "high"
    if action in ("DROP", "DENY", "REJECT"):
        return "medium"
    return "low"


class FirewallConnector(BaseConnector):
    """Firewall log connector.

    Modes:
    - simulation (default): synthetic events, status "simulated"
    - lab: reads from firewall log files (offline analysis)
    - disabled: connector turned off, status "disabled"

    Live packet capture is NOT supported — only offline log file analysis.
    """

    def __init__(
        self,
        name: str = "firewall",
        log_path: Optional[str] = None,
        enabled: bool = True,
        live_mode: bool = False,
    ):
        super().__init__(name=name, source="firewall", enabled=enabled, live_mode=live_mode)
        self.log_path = log_path or "sample-logs/network/firewall/iptables.log"
        self._seen_alert_ids: set = set()  # duplicate prevention

    async def connect(self) -> bool:
        if not self.enabled:
            self._status = ConnectorStatus.DISABLED
            return False

        if self.live_mode:
            log_file = Path(self.log_path)
            if log_file.exists() and log_file.stat().st_size > 0:
                self._mark_healthy()
                return True
            self._mark_disconnected("Firewall log file not found or empty")
            return False

        # Simulation mode
        self._mark_simulated()
        return True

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

        if self.live_mode:
            return self._fetch_from_file(limit=limit, since=since)

        # Simulation mode
        alerts = self._simulated_alerts(limit=limit, since=since)
        self._mark_simulated()
        self._last_sync = _iso_now()
        return alerts

    # ------------------------------------------------------------------
    # File-based (lab) ingestion
    # ------------------------------------------------------------------

    def _fetch_from_file(
        self,
        limit: int = 100,
        since: Optional[datetime] = None,
    ) -> List[ConnectorAlert]:
        """Read firewall log lines from a file (offline analysis)."""
        alerts: List[ConnectorAlert] = []
        log_file = Path(self.log_path)

        try:
            with open(log_file, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if len(alerts) >= limit:
                        break
                    line = line.strip()
                    if not line:
                        continue
                    # Skip non-security-relevant lines (e.g., ACCEPT).
                    if any(k in line.upper() for k in ("ACCEPT", "PERMIT", "ALLOW")):
                        continue
                    alert = self._parse_firewall_line(line)
                    if alert is None:
                        continue
                    if since and alert.event_time < since:
                        continue
                    if alert.alert_id in self._seen_alert_ids:
                        continue  # duplicate prevention
                    self._seen_alert_ids.add(alert.alert_id)
                    alerts.append(alert)

        except (OSError, UnicodeDecodeError):
            # File read error: return what we have.
            pass

        self._last_sync = _iso_now()
        return alerts

    def _parse_firewall_line(self, line: str) -> Optional[ConnectorAlert]:
        """Parse a single firewall log line into a ConnectorAlert."""
        try:
            src_match = _IPTABLES_RE.search(line)
            dst_match = _DST_RE.search(line)
            spt_match = _SPT_RE.search(line)
            dpt_match = _DPT_RE.search(line)
            proto_match = _PROTO_RE.search(line)

            if not src_match or not dst_match:
                # Generic syslog firewall line: best-effort extraction.
                return self._parse_generic_firewall_line(line)

            src_ip = src_match.group("src_ip")
            dst_ip = dst_match.group("dst_ip")
            src_port = int(spt_match.group("src_port")) if spt_match else 0
            dst_port = int(dpt_match.group("dst_port")) if dpt_match else 0
            proto = proto_match.group("proto").upper() if proto_match else "TCP"

            # Determine action from line text.
            action = "DENY"
            for kw in ("DROP", "DENY", "REJECT"):
                if kw in line.upper():
                    action = kw
                    break

            severity = _firewall_severity(action, dst_port)

            raw_payload: Dict[str, Any] = {
                "action": action,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "proto": proto,
                "line": line,
            }

            return ConnectorAlert(
                alert_id=f"firewall-{uuid.uuid4()}",
                source="firewall",
                connector=self.name,
                event_time=_iso_now(),
                severity=severity,
                title=f"Firewall {action}: {src_ip} -> {dst_ip}:{dst_port}",
                description=f"{proto} {src_ip}:{src_port} -> {dst_ip}:{dst_port} {action}",
                raw=raw_payload,
                agent_id=None,
                agent_name=None,
                rule_id=None,
                simulated=True,
            )
        except (ValueError, AttributeError):
            return None

    def _parse_generic_firewall_line(self, line: str) -> Optional[ConnectorAlert]:
        """Best-effort parse of a generic syslog firewall line."""
        # Extract any IP addresses present.
        ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
        if not ips:
            return None
        action = "DENY"
        severity = "low"
        raw_payload: Dict[str, Any] = {"action": action, "line": line}
        return ConnectorAlert(
            alert_id=f"firewall-{uuid.uuid4()}",
            source="firewall",
            connector=self.name,
            event_time=_iso_now(),
            severity=severity,
            title="Firewall event",
            description=line[:200],
            raw=raw_payload,
            agent_id=None,
            agent_name=None,
            rule_id=None,
            simulated=True,
        )

    # ------------------------------------------------------------------
    # Simulation
    # ------------------------------------------------------------------

    def _simulated_alerts(
        self, limit: int = 100, since: Optional[datetime] = None
    ) -> List[ConnectorAlert]:
        """Generate clearly labeled synthetic firewall alerts (no network calls)."""
        now = _iso_now()
        scenarios = [
            ("DROP", "198.51.100.23", "10.0.0.5", 445, "SMB access blocked from external IP"),
            ("DROP", "203.0.113.47", "10.0.0.10", 3389, "RDP access blocked from external IP"),
            ("REJECT", "192.0.2.88", "10.0.0.20", 22, "SSH access blocked from external IP"),
            ("DROP", "45.142.121.9", "10.0.0.30", 23, "Telnet access blocked from external IP"),
            ("DENY", "91.218.234.11", "10.0.0.40", 445, "SMB access blocked from external IP"),
        ]
        alerts: List[ConnectorAlert] = []
        count = min(limit, len(scenarios))
        for i, (action, src_ip, dst_ip, dst_port, description) in enumerate(scenarios[:count]):
            evt_time = now - timedelta(minutes=(count - i) * 3)
            if since and evt_time < since:
                continue
            alert_id = f"sim-firewall-{i:04d}"
            alerts.append(
                ConnectorAlert(
                    alert_id=alert_id,
                    source="firewall",
                    connector=self.name,
                    event_time=evt_time,
                    severity=_firewall_severity(action, dst_port),
                    title=f"Firewall {action}: {src_ip} -> {dst_ip}:{dst_port}",
                    description=description,
                    raw={
                        "action": action,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "src_port": 49152 + i,
                        "dst_port": dst_port,
                        "proto": "tcp",
                        "line": f"kernel: IN=eth0 OUT= MAC= SRC={src_ip} DST={dst_ip} "
                                f"SPT={49152+i} DPT={dst_port} PROTO=tcp",
                    },
                    agent_id=None,
                    agent_name=None,
                    rule_id=None,
                    simulated=True,
                )
            )
        return alerts
