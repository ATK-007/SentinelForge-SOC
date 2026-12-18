"""Sysmon event parsers for SentinelForge.

Parses Sysmon Windows event log entries into normalized security events.
Sysmon Event IDs:
- 1: Process creation
- 3: Network connection
- 11: File creation
- 22: DNS query
- 13: Registry value set (relevant endpoint security)
- 1: Process creation (with hash, command line, parent process)

All parsed events carry is_simulated based on the source data.
Never claims real Sysmon integration unless tested against actual Sysmon output.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional
from uuid import uuid4

from xml.etree import ElementTree as ET

from app.models.base import SecurityEvent


@dataclass
class ParsedSysmonEvent:
    """Parsed Sysmon event before conversion to SecurityEvent."""
    event_id: str
    event_type: str
    event_time: datetime
    severity: str
    hostname: str
    source: str = "sysmon"
    is_simulated: bool = False
    actor: Optional[dict] = None
    asset: Optional[dict] = None
    process: Optional[dict] = None
    network: Optional[dict] = None
    dns: Optional[dict] = None
    file: Optional[dict] = None
    raw_xml: Optional[str] = None
    tags: Optional[list[str]] = None


class SysmonParser:
    """Parses raw Sysmon XML events into normalized security events."""

    # Sysmon event ID to type mapping
    EVENT_TYPE_MAP = {
        "1": "process_create",
        "3": "network_connect",
        "11": "file_create",
        "13": "registry_value_set",
        "22": "dns_query",
        "255": "error",
    }

    # Severity mapping based on Sysmon event ID
    SEVERITY_MAP = {
        "1": "medium",      # Process creation - medium by default
        "3": "medium",      # Network connection - medium by default
        "11": "low",        # File creation - low
        "13": "low",        # Registry change - low
        "22": "low",        # DNS query - low
    }

    def __init__(self, is_simulated: bool = False):
        self.is_simulated = is_simulated
        self._parse_errors: list[str] = []

    def parse_xml(self, xml_string: str) -> Optional[ParsedSysmonEvent]:
        """Parse a raw Sysmon XML event string."""
        try:
            root = ET.fromstring(xml_string)
        except ET.ParseError as exc:
            self._parse_errors.append(f"XML parse error: {str(exc)[:100]}")
            return None

        # Extract event data
        event_data = self._extract_event_data(root)
        if not event_data:
            self._parse_errors.append("No event data found in XML")
            return None

        event_id = event_data.get("event_id", "0")
        event_type = self.EVENT_TYPE_MAP.get(event_id, f"sysmon_event_{event_id}")
        severity = self.SEVERITY_MAP.get(event_id, "informational")

        # Extract common fields
        computer = event_data.get("computer", "unknown-host")
        time_created = event_data.get("time_created")
        event_time = self._parse_timestamp(time_created) if time_created else datetime.now(timezone.utc)

        # Build parsed event
        parsed = ParsedSysmonEvent(
            event_id=f"sysmon-{event_data.get('event_id', '0')}-{uuid4_hex()}",
            event_type=event_type,
            event_time=event_time,
            severity=severity,
            hostname=computer,
            source="sysmon",
            is_simulated=self.is_simulated,
            raw_xml=xml_string,
            tags=["simulated" if self.is_simulated else "live", "sysmon"],
        )

        # Event-type-specific parsing
        if event_id == "1":
            self._parse_process_create(event_data, parsed)
        elif event_id == "3":
            self._parse_network_connect(event_data, parsed)
        elif event_id == "11":
            self._parse_file_create(event_data, parsed)
        elif event_id == "22":
            self._parse_dns_query(event_data, parsed)
        elif event_id == "13":
            self._parse_registry_set(event_data, parsed)

        # Set actor and asset
        actor_username = event_data.get("User") or event_data.get("system_user", "")
        if actor_username:
            parsed.actor = {
                "user_id": None,
                "username": actor_username,
                "domain": event_data.get("user_domain", ""),
            }
        parsed.asset = {
            "hostname": computer,
            "os": "Windows",
        }

        return parsed

    def parse_security_event(self, xml_string: str) -> Optional[SecurityEvent]:
        """Parse Sysmon XML and return a SecurityEvent model instance."""
        parsed = self.parse_xml(xml_string)
        if not parsed:
            return None

        return SecurityEvent(
            event_id=parsed.event_id,
            source="sysmon",
            event_time=parsed.event_time,
            event_category=self._category_for_event_type(parsed.event_type),
            event_type=parsed.event_type,
            severity=parsed.severity,
            is_simulated=parsed.is_simulated,
            actor=parsed.actor,
            asset=parsed.asset,
            process=parsed.process,
            network=parsed.network,
            dns=parsed.dns,
            file=parsed.file,
            source_metadata={"raw_xml": parsed.raw_xml, "parser": "sysmon"},
            tags=parsed.tags,
        )

    # ----- Internal parsing methods -----

    def _extract_event_data(self, root: ET.Element) -> dict:
        """Extract key-value data from Sysmon XML event."""
        data: dict = {}

        # Find the EventData section
        event_data = root.find(".//{*}EventData")
        if event_data is not None:
            for item in event_data.findall("{*}Data"):
                name = item.get("Name", "")
                value = item.text or ""
                data[name] = value

        # Extract system info
        system = root.find(".//{*}System")
        if system is not None:
            computer = system.find("{*}Computer")
            if computer is not None:
                data["computer"] = computer.text or "unknown"
            time_created = system.find("{*}TimeCreated")
            if time_created is not None:
                data["time_created"] = time_created.get("SystemTime", "")
            event_id = system.find("{*}EventID")
            if event_id is not None:
                data["event_id"] = event_id.text or "0"
            # Extract user from System section (Sysmon puts User there)
            user = system.find("{*}User")
            if user is not None:
                data["system_user"] = user.text or ""
                data["user_domain"] = ""

        return data

    def _parse_timestamp(self, ts_str: str) -> datetime:
        """Parse Sysmon ISO 8601 timestamp."""
        try:
            # Sysmon format: 2026-12-18T10:15:30.1234567Z
            if ts_str.endswith("Z"):
                ts_str = ts_str[:-1] + "+00:00"
            return datetime.fromisoformat(ts_str)
        except (ValueError, AttributeError):
            return datetime.now(timezone.utc)

    def _parse_process_create(self, data: dict, parsed: ParsedSysmonEvent) -> None:
        """Parse Sysmon Event ID 1 (Process creation)."""
        parsed.process = {
            "pid": self._safe_int(data.get("ProcessId")),
            "ppid": self._safe_int(data.get("ParentProcessId")),
            "name": data.get("Image", "").split("\\")[-1] if data.get("Image") else "",
            "path": data.get("Image", ""),
            "command_line": data.get("CommandLine", ""),
            "user": data.get("User", data.get("system_user", "")),
            "hash": data.get("Hashes", ""),
            "integrity_level": data.get("IntegrityLevel", ""),
        }
        # Elevate severity for suspicious processes
        suspicious = ["powershell.exe", "mshta.exe", "certutil.exe", "rundll32.exe", "cmd.exe"]
        if parsed.process["name"].lower() in suspicious:
            parsed.severity = "high"
            parsed.tags.append("suspicious_process")

    def _parse_network_connect(self, data: dict, parsed: ParsedSysmonEvent) -> None:
        """Parse Sysmon Event ID 3 (Network connection)."""
        parsed.network = {
            "src_ip": data.get("SourceIp", ""),
            "dst_ip": data.get("DestinationIp", ""),
            "src_port": self._safe_int(data.get("SourcePort")),
            "dst_port": self._safe_int(data.get("DestinationPort")),
            "protocol": data.get("Protocol", ""),
            "direction": "outbound",
        }
        parsed.tags.append("network_connection")

    def _parse_file_create(self, data: dict, parsed: ParsedSysmonEvent) -> None:
        """Parse Sysmon Event ID 11 (File creation)."""
        parsed.file = {
            "path": data.get("TargetFilename", ""),
            "action": "create",
            "user": data.get("User", ""),
        }
        parsed.tags.append("file_integrity")

    def _parse_dns_query(self, data: dict, parsed: ParsedSysmonEvent) -> None:
        """Parse Sysmon Event ID 22 (DNS query)."""
        parsed.dns = {
            "query": data.get("QueryName", ""),
            "type": data.get("QueryType", ""),
            "response": data.get("ResponseCode", ""),
        }
        parsed.tags.append("dns_activity")

    def _parse_registry_set(self, data: dict, parsed: ParsedSysmonEvent) -> None:
        """Parse Sysmon Event ID 13 (Registry value set)."""
        parsed.source_metadata = parsed.source_metadata or {}
        parsed.source_metadata["registry"] = {
            "key": data.get("TargetObject", ""),
            "value": data.get("Details", ""),
        }
        parsed.tags.append("registry_change")

    def _category_for_event_type(self, event_type: str) -> str:
        """Map Sysmon event type to SentinelForge event category."""
        mapping = {
            "process_create": "process_activity",
            "network_connect": "network_connection",
            "file_create": "file_integrity",
            "registry_value_set": "endpoint",
            "dns_query": "dns",
        }
        return mapping.get(event_type, "endpoint")

    @staticmethod
    def _safe_int(value: Optional[str]) -> Optional[int]:
        """Safely convert string to int."""
        if value is None:
            return None
        try:
            return int(value)
        except (ValueError, TypeError):
            return None

    @property
    def parse_errors(self) -> list[str]:
        """Return list of parse errors encountered."""
        return self._parse_errors.copy()

    def clear_errors(self) -> None:
        """Clear parse errors."""
        self._parse_errors.clear()


def uuid4_hex() -> str:
    """Generate a short hex string for event IDs."""
    return uuid4().hex[:8]


# Global parser instance (simulation mode by default)
sysmon_parser = SysmonParser(is_simulated=True)
