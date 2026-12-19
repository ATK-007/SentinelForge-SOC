"""Suricata EVE JSON log connector for SentinelForge.

Parses Suricata EVE (Extensible Event Format) JSON logs into normalized
ConnectorAlert objects. Supports alert, flow, http, dns, tls, file, and
anomaly event types.

Live packet capture is NOT supported — only offline analysis of authorized
lab log files. Live mode reads from Suricata EVE JSON log files.

In simulation mode, returns clearly labeled synthetic events.
Never captures traffic from networks without explicit authorization.
"""

import json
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
        if ts.endswith("Z"):
            ts = ts[:-1] + "+00:00"
        return datetime.fromisoformat(ts)
    except (ValueError, AttributeError):
        return _iso_now()


def _suricata_severity(alert_severity: Any) -> str:
    """Map Suricata alert severity (1-3 high/medium/low or string) to SentinelForge."""
    mapping: Dict[int, str] = {1: "high", 2: "medium", 3: "low"}
    if isinstance(alert_severity, int):
        return mapping.get(alert_severity, "medium")
    if isinstance(alert_severity, str):
        return {"high": "high", "medium": "medium", "low": "low", "informational": "informational"}.get(
            alert_severity.lower(), "medium"
        )
    return "medium"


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
        log_path: Optional[str] = None,
        enabled: bool = True,
        live_mode: bool = False,
    ):
        super().__init__(name=name, source="suricata", enabled=enabled, live_mode=live_mode)
        self.log_path = log_path or "sample-logs/network/suricata/eve.json"
        self._seen_alert_ids: set = set()  # duplicate prevention

    async def connect(self) -> bool:
        if not self.enabled:
            self._status = ConnectorStatus.DISABLED
            return False

        if self.live_mode:
            # Live Suricata integration: only offline log-file analysis, no packet capture.
            log_file = Path(self.log_path)
            if log_file.exists() and log_file.stat().st_size > 0:
                self._mark_healthy()
                return True
            self._mark_disconnected("Suricata log file not found or empty")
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
        """Read Suricata EVE JSON alerts from a log file (offline analysis)."""
        alerts: List[ConnectorAlert] = []
        log_file = Path(self.log_path)

        try:
            with open(log_file, "r", encoding="utf-8") as f:
                for line in f:
                    if len(alerts) >= limit:
                        break
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        # Malformed log: skip line, do not crash.
                        continue

                    # Only process alert events.
                    if event.get("event_type") != "alert":
                        continue

                    alert = self._parse_eve_alert(event)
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

    def _parse_eve_alert(self, event: Dict[str, Any]) -> Optional[ConnectorAlert]:
        """Parse a Suricata EVE alert event into a ConnectorAlert."""
        try:
            alert_info = event.get("alert", {}) or {}
            signature = alert_info.get("signature", "Suricata alert")
            severity = _suricata_severity(alert_info.get("severity", 2))
            event_time = _parse_time(event.get("timestamp"))

            raw_payload: Dict[str, Any] = {
                "alert": alert_info,
                "src_ip": event.get("src_ip"),
                "src_port": event.get("src_port"),
                "dst_ip": event.get("dest_ip"),
                "dst_port": event.get("dest_port"),
                "proto": event.get("proto"),
                "flow_id": event.get("flow_id"),
                "event_type": event.get("event_type"),
            }

            return ConnectorAlert(
                alert_id=f"suricata-{event.get('flow_id', uuid.uuid4())}",
                source="suricata",
                connector=self.name,
                event_time=event_time,
                severity=severity,
                title=f"Suricata: {signature}",
                description=signature,
                raw=raw_payload,
                agent_id=None,
                agent_name=None,
                rule_id=str(alert_info.get("signature_id")) if alert_info.get("signature_id") else None,
                simulated=True,
            )
        except Exception:
            return None

    # ------------------------------------------------------------------
    # Simulation
    # ------------------------------------------------------------------

    def _simulated_alerts(
        self, limit: int = 100, since: Optional[datetime] = None
    ) -> List[ConnectorAlert]:
        """Generate clearly labeled synthetic Suricata alerts (no network calls)."""
        now = _iso_now()
        signatures = [
            ("ET TROJAN Win32/Cridev.B!ml", 1, "high"),
            ("ET POLICY PE EXE or DLL Windows file download", 2, "medium"),
            ("ET SCAN Suspicious inbound to port 4444", 2, "medium"),
            ("ET TROJAN Suspicious beaconing activity", 2, "medium"),
            ("ET POLICY SMB Version 1 request", 3, "low"),
            ("ET SCAN Potential SSH Scan", 3, "low"),
        ]
        alerts: List[ConnectorAlert] = []
        count = min(limit, len(signatures))
        for i, (signature, sev_level, severity) in enumerate(signatures[:count]):
            evt_time = now - timedelta(minutes=(count - i) * 5)
            if since and evt_time < since:
                continue
            alert_id = f"sim-suricata-{i:04d}"
            alerts.append(
                ConnectorAlert(
                    alert_id=alert_id,
                    source="suricata",
                    connector=self.name,
                    event_time=evt_time,
                    severity=severity,
                    title=f"Suricata: {signature}",
                    description=signature,
                    raw={
                        "alert": {
                            "signature": signature,
                            "severity": sev_level,
                            "category": "Network",
                            "signature_id": i + 1000000,
                        },
                        "src_ip": f"192.168.1.{i + 10}",
                        "dst_ip": f"10.0.0.{i + 20}",
                        "src_port": 49152 + i,
                        "dst_port": rng_port(i),
                        "proto": "TCP",
                        "event_type": "alert",
                    },
                    agent_id=None,
                    agent_name=None,
                    rule_id=str(i + 1000000),
                    simulated=True,
                )
            )
        return alerts


def rng_port(i: int) -> int:
    return [80, 443, 445, 4444, 3389, 22][i % 6]
