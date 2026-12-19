"""Sysmon connector and Windows Event Log (Sysmon) parsers.

Parses Sysmon XML events (Event IDs 1, 3, 11, 13, 22) into normalized
ConnectorAlert objects. Reads from imported sample-log JSON files by default
(simulation mode) or a remote VM/sysmon log source in live mode.

Live mode is opt-in and disabled by default. A connector is never marked 'live'
unless it has successfully connected to an actual Sysmon event source.
"""

import json
import os
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.connectors.base import BaseConnector, ConnectorAlert, ConnectorHealth, ConnectorStatus


def uuid4() -> str:
    return str(uuid.uuid4())


# Sysmon event IDs we care about and their categories.
SYSMON_EVENT_IDS = {
    "1": "process_create",
    "3": "network_connect",
    "11": "file_create",
    "13": "registry_value_set",
    "22": "dns_query",
}

# Sysmon severity mapping (Sysmon doesn't have native severity; we infer it).
SYSMON_SEVERITY = {
    "process_create": "medium",
    "network_connect": "low",
    "file_create": "low",
    "registry_value_set": "info",
    "dns_query": "info",
}


def _parse_iso(ts: Optional[str]) -> datetime:
    if not ts:
        return datetime.now(timezone.utc)
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(timezone.utc)


def _get_text(elem: Optional[ET.Element], default: str = "") -> str:
    return elem.text if elem is not None and elem.text else default


def _get_data(fields: list, name: str) -> str:
    """Extract a <Data Name='...'> value from Sysmon event data."""
    for d in fields:
        if d.get("Name") == name:
            return d.text or ""
    return ""


def parse_sysmon_xml(xml_string: str) -> List[Dict[str, Any]]:
    """Parse a Sysmon XML event (single event or multiple wrapped in <Events>).

    Returns a list of normalized event dicts.
    """
    events: List[Dict[str, Any]] = []
    try:
        root = ET.fromstring(xml_string)
    except ET.ParseError:
        return events

    # Handle either a single <Event> or a wrapper <Events><Event>...</Event></Events>
    event_elems = root.findall(".//Event")
    if not event_elems:
        event_elems = [root] if root.tag == "Event" else []

    for ev in event_elems:
        system = ev.find("System")
        if system is None:
            continue
        event_id = _get_text(system.find("EventID"))
        event_category = SYSMON_EVENT_IDS.get(event_id)
        if not event_category:
            continue  # skip event types we don't parse

        time_created = system.find("TimeCreated")
        event_time = _parse_iso(time_created.get("SystemTime") if time_created is not None else None)

        computer = _get_text(system.find("Computer"))
        data = ev.find("EventData")
        data_fields = data.findall("Data") if data is not None else []

        normalized: Dict[str, Any] = {
            "event_id_sysmon": event_id,
            "event_category": event_category,
            "event_time": event_time.isoformat(),
            "computer": computer,
            "source": "sysmon",
            "simulated": False,  # caller sets simulated based on mode
        }

        if event_category == "process_create":
            normalized.update({
                "process_name": _get_data(data_fields, "Image").split("\\")[-1],
                "process_path": _get_data(data_fields, "Image"),
                "command_line": _get_data(data_fields, "CommandLine"),
                "pid": _get_data(data_fields, "ProcessId"),
                "parent_pid": _get_data(data_fields, "ParentProcessId"),
                "parent_process": _get_data(data_fields, "ParentImage").split("\\")[-1]
                if _get_data(data_fields, "ParentImage")
                else "",
                "user": _get_data(data_fields, "User"),
                "hash_sha256": _get_data(data_fields, "Hashes").split("SHA256=")[-1]
                if "SHA256=" in _get_data(data_fields, "Hashes")
                else "",
            })
        elif event_category == "network_connect":
            normalized.update({
                "process_name": _get_data(data_fields, "Image").split("\\")[-1],
                "process_path": _get_data(data_fields, "Image"),
                "src_ip": _get_data(data_fields, "SourceIp"),
                "src_port": _get_data(data_fields, "SourcePort"),
                "dst_ip": _get_data(data_fields, "DestinationIp"),
                "dst_port": _get_data(data_fields, "DestinationPort"),
                "protocol": _get_data(data_fields, "Protocol"),
            })
        elif event_category == "file_create":
            normalized.update({
                "process_name": _get_data(data_fields, "Image").split("\\")[-1],
                "target_filename": _get_data(data_fields, "TargetFilename"),
                "creation_utc": _get_data(data_fields, "CreationUtcTime"),
            })
        elif event_category == "registry_value_set":
            normalized.update({
                "process_name": _get_data(data_fields, "Image").split("\\")[-1],
                "registry_key": _get_data(data_fields, "Object"),
                "value_name": _get_data(data_fields, "Value"),
            })
        elif event_category == "dns_query":
            normalized.update({
                "process_name": _get_data(data_fields, "Image").split("\\")[-1],
                "query_name": _get_data(data_fields, "QueryName"),
                "query_type": _get_data(data_fields, "QueryType"),
                "response": _get_data(data_fields, "Answers"),
            })

        events.append(normalized)

    return events


def parse_sysmon_json_file(path: str) -> List[Dict[str, Any]]:
    """Parse a JSON file containing Sysmon events.

    Accepts either a list of event dicts or a dict with an 'events' key.
    Each event dict may contain a 'raw_xml' key (Sysmon XML) or pre-normalized fields.
    """
    p = Path(path)
    if not p.exists():
        return []
    try:
        with open(p, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except (json.JSONDecodeError, OSError, UnicodeDecodeError):
        # Malformed log: skip file, do not crash.
        return []

    if isinstance(raw, dict):
        raw = raw.get("events", [])

    events: List[Dict[str, Any]] = []
    for item in raw:
        if isinstance(item, str):
            events.extend(parse_sysmon_xml(item))
        elif isinstance(item, dict):
            if "raw_xml" in item:
                events.extend(parse_sysmon_xml(item["raw_xml"]))
            else:
                item["source"] = "sysmon"
                item.setdefault("simulated", False)
                events.append(item)

    return events


class SysmonConnector(BaseConnector):
    """Sysmon endpoint connector.

    Simulation mode: reads from sample-logs/sysmon/*.json (imported logs only).
    Live mode: connects to a remote VM/sysmon log source (opt-in, disabled by default).
    """

    def __init__(
        self,
        name: str = "sysmon",
        sample_logs_dir: str = "sample-logs/sysmon",
        enabled: bool = True,
        live_mode: bool = False,
        vm_host: Optional[str] = None,
        vm_port: Optional[int] = None,
    ):
        super().__init__(name=name, source="sysmon", enabled=enabled, live_mode=live_mode)
        self.sample_logs_dir = sample_logs_dir
        self.vm_host = vm_host
        self.vm_port = vm_port

    async def connect(self) -> bool:
        if not self.enabled:
            self._status = ConnectorStatus.DISABLED
            return False

        if self.live_mode:
            # Attempt live connection to remote VM/sysmon source.
            try:
                # Placeholder for real live integration (e.g., WinEventLog over
                # WinRM, or sysmon logs forwarded over syslog/HTTP).
                # Only mark live if we can actually reach the source.
                if self.vm_host and self.vm_port:
                    # Real implementation would attempt a socket/WinRM connection here.
                    pass
                self._mark_disconnected(
                    "Live Sysmon integration not implemented; no reachable source configured."
                )
                return False
            except Exception as exc:  # pragma: no cover - live path
                self._mark_disconnected(str(exc))
                return False
        else:
            # Simulation mode: verify sample logs exist and are parseable.
            if os.path.isdir(self.sample_logs_dir) and any(
                f.endswith(".json") for f in os.listdir(self.sample_logs_dir)
            ):
                self._mark_simulated()
                return True
            # No sample logs: still simulated (returns empty), but note it.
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
            # Live fetch not implemented; return empty and mark disconnected.
            self._mark_disconnected("Live Sysmon fetch not implemented")
            return []

        # Simulation: read imported sample logs.
        alerts: List[ConnectorAlert] = []
        if not os.path.isdir(self.sample_logs_dir):
            self._mark_simulated()
            return alerts

        seen_ids: set = set()  # duplicate prevention within this fetch
        for fname in sorted(os.listdir(self.sample_logs_dir)):
            if not fname.endswith(".json"):
                continue
            fpath = os.path.join(self.sample_logs_dir, fname)
            try:
                events = parse_sysmon_json_file(fpath)
            except Exception:
                # Malformed log: skip file, do not crash.
                continue
            for ev in events:
                evt_time = _parse_iso(ev.get("event_time"))
                if since and evt_time < since:
                    continue
                alert_id = ev.get("event_id_sysmon") or ev.get("event_id") or str(uuid4())
                if alert_id in seen_ids:
                    continue  # duplicate prevention
                seen_ids.add(alert_id)

                category = ev.get("event_category", "unknown")
                severity = ev.get("severity") or SYSMON_SEVERITY.get(category, "low")

                alerts.append(
                    ConnectorAlert(
                        alert_id=str(alert_id),
                        source="sysmon",
                        connector=self.name,
                        event_time=evt_time,
                        severity=severity,
                        title=f"Sysmon {category.replace('_', ' ').title()}",
                        description=ev.get("command_line") or ev.get("query_name") or ev.get("target_filename") or "",
                        raw=ev,
                        agent_id=ev.get("computer"),
                        agent_name=ev.get("computer"),
                        rule_id=f"sysmon-{event_id_for_category(category)}",
                        simulated=True,
                    )
                )
                if len(alerts) >= limit:
                    break

        self._mark_simulated()
        self._last_sync = datetime.now(timezone.utc)
        return alerts

    def health(self) -> ConnectorHealth:
        return ConnectorHealth(
            connector=self.name,
            status=self._status,
            last_sync=self._last_sync,
            error_message=self._error_message,
            details={
                "source": self.source,
                "simulated": self._status == ConnectorStatus.SIMULATED,
                "sample_logs_dir": self.sample_logs_dir,
                "live_mode": self.live_mode,
            },
        )


def event_id_for_category(category: str) -> str:
    reverse = {v: k for k, v in SYSMON_EVENT_IDS.items()}
    return reverse.get(category, "0")

