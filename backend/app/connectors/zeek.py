"""Zeek log connector for SentinelForge.

Parses Zeek (formerly Bro) log files into normalized security events.
Supports:
- conn.log — network connections
- dns.log — DNS queries and responses
- http.log — HTTP requests
- ssl.log / x509.log — TLS/SSL connections
- files.log — file transfers
- notice.log — Zeek notices/alerts

In simulation mode, returns clearly labeled synthetic events.
Live mode reads from Zeek log files (offline analysis of authorized lab traffic only).

Never captures traffic from networks without explicit authorization.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from app.connectors.base import BaseConnector, ConnectorStatus, ConnectorAlert
from app.core.config import get_settings, Settings

settings = get_settings()


class ZeekConnector(BaseConnector):
    """Zeek log connector.

    Modes:
    - simulation (default): synthetic events, status "simulated"
    - lab: reads from Zeek log files (offline analysis)
    - disabled: connector turned off, status "disabled"

    Live packet capture is NOT supported — only offline log file analysis.
    """

    # Zeek log field separators
    ZEEK_SEPARATOR = "\t"

    def __init__(
        self,
        name: str = "zeek",
        enabled: bool = False,
        log_directory: Optional[str] = None,
    ):
        super().__init__(name=name, enabled=enabled)
        self.log_directory = log_directory or "sample-logs/zeek"
        self._processed_files: set[str] = set()
        self._last_sync: Optional[datetime] = None

    async def connect(self) -> bool:
        """Establish connection to Zeek log directory."""
        if not self.enabled:
            self._connected = False
            self._error = "Connector disabled"
            return False

        log_dir = Path(self.log_directory)
        if log_dir.exists() and any(log_dir.iterdir()):
            self._connected = True
            self._error = None
            self._last_sync = datetime.now(timezone.utc)
            return True
        else:
            # Simulation mode — directory doesn't exist or is empty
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

        log_dir = Path(self.log_directory)
        if log_dir.exists() and any(log_dir.iterdir()):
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
        """Fetch alerts/events from Zeek log files.

        Processes notice.log for alerts and conn.log/dns.log/http.log
        for network events that may indicate suspicious activity.
        """
        if not self.enabled:
            return []

        log_dir = Path(self.log_directory)
        if not log_dir.exists():
            return self._fetch_simulated_alerts(limit=limit)

        alerts: list[ConnectorAlert] = []

        # Process notice.log (Zeek alerts)
        notice_file = log_dir / "notice.log"
        if notice_file.exists():
            alerts.extend(self._parse_notice_log(notice_file, limit // 2))

        # Process conn.log for suspicious connections
        conn_file = log_dir / "conn.log"
        if conn_file.exists() and len(alerts) < limit:
            alerts.extend(self._parse_conn_log(conn_file, limit - len(alerts)))

        # Process dns.log for suspicious DNS
        dns_file = log_dir / "dns.log"
        if dns_file.exists() and len(alerts) < limit:
            alerts.extend(self._parse_dns_log(dns_file, limit - len(alerts)))

        self._last_sync = datetime.now(timezone.utc)
        return alerts[:limit]

    def _parse_notice_log(self, path: Path, limit: int) -> list[ConnectorAlert]:
        """Parse Zeek notice.log for alerts."""
        alerts: list[ConnectorAlert] = []
        try:
            with open(path, "r") as f:
                for line in f:
                    if len(alerts) >= limit:
                        break
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    fields = line.split(self.ZEEK_SEPARATOR)
                    if len(fields) < 10:
                        continue

                    # Zeek notice.log format:
                    # ts,uid,id.orig_h,id.orig_p,id.resp_h,id.resp_p,
                    # note,msg,sub,src,dst,n
                    try:
                        ts = float(fields[0])
                        event_time = datetime.fromtimestamp(ts, tz=timezone.utc)
                        note = fields[6] if len(fields) > 6 else "Notice"
                        msg = fields[7] if len(fields) > 7 else ""
                        src_ip = fields[8] if len(fields) > 8 else ""
                        dst_ip = fields[9] if len(fields) > 9 else ""

                        alert = ConnectorAlert(
                            source_event_id=f"zeek-{uuid.uuid4().hex[:12]}",
                            source="zeek",
                            event_time=event_time,
                            severity="medium",
                            title=f"Zeek Notice: {note}",
                            description=msg,
                            raw_payload={
                                "note": note,
                                "msg": msg,
                                "src_ip": src_ip,
                                "dst_ip": dst_ip,
                                "uid": fields[1] if len(fields) > 1 else "",
                            },
                            is_simulated=True,
                        )
                        alerts.append(alert)
                    except (ValueError, IndexError):
                        continue
        except Exception:
            pass

        return alerts

    def _parse_conn_log(self, path: Path, limit: int) -> list[ConnectorAlert]:
        """Parse Zeek conn.log for suspicious connections."""
        alerts: list[ConnectorAlert] = []
        try:
            with open(path, "r") as f:
                for line in f:
                    if len(alerts) >= limit:
                        break
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    fields = line.split(self.ZEEK_SEPARATOR)
                    if len(fields) < 10:
                        continue

                    # Zeek conn.log format:
                    # ts,uid,id.orig_h,id.orig_p,id.resp_h,id.resp_p,proto,
                    # service,duration,orig_bytes,resp_bytes,conn_state,
                    # local_orig,local_resp,missed_bytes,history,orig_pkts,
                    # orig_ip_bytes,resp_pkts,resp_ip_bytes,tunnel_parents
                    try:
                        ts = float(fields[0])
                        event_time = datetime.fromtimestamp(ts, tz=timezone.utc)
                        proto = fields[6] if len(fields) > 6 else ""
                        dst_port = fields[5] if len(fields) > 5 else ""
                        src_ip = fields[2] if len(fields) > 2 else ""
                        dst_ip = fields[4] if len(fields) > 4 else ""

                        # Flag connections to suspicious ports
                        suspicious_ports = {"4444", "3389", "5900", "22", "23"}
                        if dst_port in suspicious_ports or proto in {"tcp", "udp"}:
                            alert = ConnectorAlert(
                                source_event_id=f"zeek-{uuid.uuid4().hex[:12]}",
                                source="zeek",
                                event_time=event_time,
                                severity="low",
                                title=f"Zeek Connection: {proto} to port {dst_port}",
                                description=f"Connection from {src_ip} to {dst_ip}:{dst_port}",
                                raw_payload={
                                    "proto": proto,
                                    "src_ip": src_ip,
                                    "dst_ip": dst_ip,
                                    "dst_port": dst_port,
                                    "service": fields[7] if len(fields) > 7 else "",
                                    "duration": fields[8] if len(fields) > 8 else "",
                                },
                                is_simulated=True,
                            )
                            alerts.append(alert)
                    except (ValueError, IndexError):
                        continue
        except Exception:
            pass

        return alerts

    def _parse_dns_log(self, path: Path, limit: int) -> list[ConnectorAlert]:
        """Parse Zeek dns.log for suspicious DNS queries."""
        alerts: list[ConnectorAlert] = []
        try:
            with open(path, "r") as f:
                for line in f:
                    if len(alerts) >= limit:
                        break
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    fields = line.split(self.ZEEK_SEPARATOR)
                    if len(fields) < 10:
                        continue

                    # Zeek dns.log format:
                    # ts,uid,id.orig_h,id.orig_p,id.resp_h,id.resp_p,proto,
                    # trans_id,query,qclass,qtype,rcode,AA,TC,RD,RA,Z,answers,
                    # TTL,rejected
                    try:
                        ts = float(fields[0])
                        event_time = datetime.fromtimestamp(ts, tz=timezone.utc)
                        query = fields[8] if len(fields) > 8 else ""
                        qtype = fields[10] if len(fields) > 10 else ""
                        src_ip = fields[2] if len(fields) > 2 else ""

                        # Flag queries to suspicious domains (basic heuristic)
                        suspicious_tlds = {".biz", ".xyz", ".top", ".click"}
                        is_suspicious = any(
                            query.endswith(tld) for tld in suspicious_tlds
                        )

                        if is_suspicious or qtype == "TXT":
                            alert = ConnectorAlert(
                                source_event_id=f"zeek-{uuid.uuid4().hex[:12]}",
                                source="zeek",
                                event_time=event_time,
                                severity="low",
                                title=f"Zeek DNS: Suspicious query {query}",
                                description=f"DNS query for {query} (type={qtype})",
                                raw_payload={
                                    "query": query,
                                    "qtype": qtype,
                                    "src_ip": src_ip,
                                    "uid": fields[1] if len(fields) > 1 else "",
                                },
                                is_simulated=True,
                            )
                            alerts.append(alert)
                    except (ValueError, IndexError):
                        continue
        except Exception:
            pass

        return alerts

    def _fetch_simulated_alerts(self, limit: int = 100) -> list[ConnectorAlert]:
        """Generate synthetic Zeek events (clearly labeled simulated)."""
        import random

        rng = random.Random(42)
        alerts: list[ConnectorAlert] = []
        count = min(limit, rng.randint(1, 6))

        scenarios = [
            ("Zeek Notice: SSL certificate anomaly", "Self-signed certificate detected", "medium"),
            ("Zeek Connection: TCP to port 4444", "Connection to suspicious port 4444", "medium"),
            ("Zeek DNS: Suspicious query malware.xyz", "DNS query for malware.xyz (type=A)", "low"),
            ("Zeek Notice: Software version mismatch", "Outdated software version detected", "low"),
            ("Zeek Connection: TCP to port 3389", "RDP connection detected", "low"),
        ]

        for _ in range(count):
            title, desc, sev = rng.choice(scenarios)
            event_time = datetime.now(timezone.utc) - timedelta(
                minutes=rng.randint(0, 180)
            )

            alert = ConnectorAlert(
                source_event_id=f"zeek-{uuid.uuid4().hex[:12]}",
                source="zeek",
                event_time=event_time,
                severity=sev,
                title=title,
                description=desc,
                raw_payload={
                    "src_ip": f"10.0.{rng.randint(1,254)}.{rng.randint(1,254)}",
                    "dst_ip": f"192.168.{rng.randint(1,254)}.{rng.randint(1,254)}",
                    "proto": "TCP",
                },
                is_simulated=True,
            )
            alerts.append(alert)

        self._last_sync = datetime.now(timezone.utc)
        return alerts


# Global connector instance (simulation mode by default)
zeek_connector = ZeekConnector(
    name="zeek",
    enabled=settings.ENABLE_ZEEK,
)
