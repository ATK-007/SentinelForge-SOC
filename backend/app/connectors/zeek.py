"""Zeek log connector for SentinelForge.

Parses Zeek (formerly Bro) TSV log files into normalized ConnectorAlert
objects. Supports:
- conn.log — network connections
- dns.log — DNS queries and responses
- notice.log — Zeek notices/alerts
- http.log — HTTP requests
- ssl.log / x509.log — TLS/SSL connections
- files.log — file transfers

Live packet capture is NOT supported — only offline analysis of authorized
lab log files. Live mode reads from Zeek log files.

In simulation mode, returns clearly labeled synthetic events.
Never captures traffic from networks without explicit authorization.
"""

import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional

from app.connectors.base import BaseConnector, ConnectorAlert, ConnectorStatus


def _iso_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(ts: Optional[str]) -> datetime:
    if not ts or ts == "-":
        return _iso_now()
    try:
        return datetime.fromisoformat(ts)
    except (ValueError, AttributeError):
        return _iso_now()


def _zeek_severity(notice: Optional[str]) -> str:
    """Map Zeek notice severity to SentinelForge severity."""
    if not notice:
        return "low"
    n = notice.lower()
    if any(k in n for k in ("critical", "exploit", "malware")):
        return "critical"
    if any(k in n for k in ("high", "brute", "scan")):
        return "high"
    if any(k in n for k in ("medium", "suspicious", "anomaly")):
        return "medium"
    return "low"


class ZeekConnector(BaseConnector):
    """Zeek log connector.

    Modes:
    - simulation (default): synthetic events, status "simulated"
    - lab: reads from Zeek TSV log files (offline analysis)
    - disabled: connector turned off, status "disabled"

    Live packet capture is NOT supported — only offline log file analysis.
    """

    def __init__(
        self,
        name: str = "zeek",
        log_dir: Optional[str] = None,
        enabled: bool = True,
        live_mode: bool = False,
    ):
        super().__init__(name=name, source="zeek", enabled=enabled, live_mode=live_mode)
        self.log_dir = log_dir or "sample-logs/network/zeek"
        self._seen_alert_ids: set = set()  # duplicate prevention

    async def connect(self) -> bool:
        if not self.enabled:
            self._status = ConnectorStatus.DISABLED
            return False

        if self.live_mode:
            log_dir = Path(self.log_dir)
            if log_dir.is_dir() and any(log_dir.iterdir()):
                self._mark_healthy()
                return True
            self._mark_disconnected("Zeek log directory not found or empty")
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
            return self._fetch_from_files(limit=limit, since=since)

        # Simulation mode
        alerts = self._simulated_alerts(limit=limit, since=since)
        self._mark_simulated()
        self._last_sync = _iso_now()
        return alerts

    # ------------------------------------------------------------------
    # File-based (lab) ingestion
    # ------------------------------------------------------------------

    def _fetch_from_files(
        self,
        limit: int = 100,
        since: Optional[datetime] = None,
    ) -> List[ConnectorAlert]:
        """Read Zeek TSV log files (offline analysis)."""
        alerts: List[ConnectorAlert] = []
        log_dir = Path(self.log_dir)

        log_files = ["notice.log", "conn.log", "dns.log", "http.log", "ssl.log", "files.log"]
        for fname in log_files:
            if len(alerts) >= limit:
                break
            fpath = log_dir / fname
            if not fpath.exists():
                continue
            try:
                alerts.extend(self._parse_zeek_file(fpath, limit - len(alerts), since))
            except (OSError, UnicodeDecodeError):
                # Malformed/unreadable log: skip file, do not crash.
                continue

        self._last_sync = _iso_now()
        return alerts[:limit]

    def _parse_zeek_file(
        self,
        fpath: Path,
        limit: int,
        since: Optional[datetime],
    ) -> List[ConnectorAlert]:
        """Parse a single Zeek TSV log file into ConnectorAlert objects.

        Zeek TSV files start with comment lines (prefixed with #), including a
        #fields line that defines column names. Data rows are tab-separated.
        Comment lines are skipped; only data rows are parsed.
        """
        alerts: List[ConnectorAlert] = []
        try:
            with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except (OSError, UnicodeDecodeError):
            # Malformed/unreadable log: skip file, do not crash.
            return alerts

        # Extract column names from the #fields line.
        field_names: List[str] = []
        data_start = 0
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith("#fields"):
                parts = stripped.split("\t")
                field_names = parts[1:]  # skip the "#fields" label
                data_start = i + 1
                break

        if not field_names:
            return alerts

        for line in lines[data_start:]:
            if len(alerts) >= limit:
                break
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            values = stripped.split("\t")
            row = dict(zip(field_names, values))
            try:
                alert = self._row_to_alert(row, fpath.name)
                if alert is None:
                    continue
                if since and alert.event_time < since:
                    continue
                if alert.alert_id in self._seen_alert_ids:
                    continue  # duplicate prevention
                self._seen_alert_ids.add(alert.alert_id)
                alerts.append(alert)
            except Exception:
                # Malformed row: skip row, do not crash.
                continue

        return alerts

    def _row_to_alert(self, row: Dict[str, str], source_file: str) -> Optional[ConnectorAlert]:
        """Convert a Zeek TSV row into a ConnectorAlert."""
        ts = row.get("ts") or row.get("time")
        event_time = _parse_time(ts)

        # Determine alert content based on log type.
        if source_file == "notice.log":
            notice = row.get("note", "Zeek notice")
            severity = _zeek_severity(notice)
            title = f"Zeek notice: {notice}"
            description = row.get("msg", notice)
            raw = dict(row)
            rule_id = row.get("note")
        elif source_file == "dns.log":
            query = row.get("query", "")
            severity = "low"
            title = f"Zeek DNS query: {query}"
            description = f"DNS query {query} from {row.get('id.orig_h')}"
            raw = dict(row)
            rule_id = "zeek-dns"
        elif source_file == "conn.log":
            severity = "low"
            title = f"Zeek connection: {row.get('id.orig_h')} -> {row.get('id.resp_h')}"
            description = f"{row.get('proto')} connection to port {row.get('id.resp_p')}"
            raw = dict(row)
            rule_id = "zeek-conn"
        else:
            severity = "info"
            title = f"Zeek event ({source_file})"
            description = f"Zeek log entry from {source_file}"
            raw = dict(row)
            rule_id = f"zeek-{source_file.split('.')[0]}"


        return ConnectorAlert(
            alert_id=f"zeek-{source_file}-{row.get('uid', uuid.uuid4())}",
            source="zeek",
            connector=self.name,
            event_time=event_time,
            severity=severity,
            title=title,
            description=description,
            raw=raw,
            agent_id=None,
            agent_name=None,
            rule_id=rule_id,
            simulated=True,
        )

    # ------------------------------------------------------------------
    # Simulation
    # ------------------------------------------------------------------

    def _simulated_alerts(
        self, limit: int = 100, since: Optional[datetime] = None
    ) -> List[ConnectorAlert]:
        """Generate clearly labeled synthetic Zeek alerts (no network calls)."""
        now = _iso_now()
        scenarios = [
            ("Notice: Scan detected", "high", "Multiple connection attempts from a single source"),
            ("Notice: Suspicious DNS query", "medium", "DNS query to uncommon TLD"),
            ("Notice: Brute force attempt", "high", "Repeated authentication failures"),
            ("Notice: Malware download", "critical", "File downloaded from known-bad URL"),
            ("Connection to darknet", "medium", "Connection to unallocated address space"),
        ]
        alerts: List[ConnectorAlert] = []
        count = min(limit, len(scenarios))
        for i, (title, severity, description) in enumerate(scenarios[:count]):
            evt_time = now - timedelta(minutes=(count - i) * 4)
            if since and evt_time < since:
                continue
            alert_id = f"sim-zeek-{i:04d}"
            alerts.append(
                ConnectorAlert(
                    alert_id=alert_id,
                    source="zeek",
                    connector=self.name,
                    event_time=evt_time,
                    severity=severity,
                    title=title,
                    description=description,
                    raw={
                        "note": title,
                        "msg": description,
                        "id.orig_h": f"192.168.1.{i + 100}",
                        "id.resp_h": f"10.0.0.{i + 200}",
                        "uid": f"zeek-{uuid.uuid4()}",
                    },
                    agent_id=None,
                    agent_name=None,
                    rule_id=f"zeek-{i}",
                    simulated=True,
                )
            )
        return alerts
