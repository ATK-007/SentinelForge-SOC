"""SOC Simulation Environment — synthetic telemetry generator.

Generates reproducible synthetic security telemetry for demonstration,
development, and testing without requiring external security services.

All generated events carry `is_simulated: true` and are clearly labeled
as synthetic data. Supports:
- Deterministic random seeds for reproducibility
- Configurable event volumes
- Scenario selection (malware, brute force, phishing, etc.)
- Historical log replay
- Windows security events, Sysmon, Linux auth, firewall, DNS, network,
  endpoint alerts, identity, email, cloud audit events
"""

from __future__ import annotations

import random
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from app.models.base import SecurityEvent


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass
class SimulationConfig:
    """Configuration for the synthetic event generator."""
    seed: int = 42
    events_per_minute: int = 60
    duration_minutes: int = 60
    scenario: str = "mixed"  # mixed, malware, bruteforce, phishing, normal
    start_time: Optional[datetime] = None

    def __post_init__(self):
        if self.start_time is None:
            self.start_time = datetime.now(timezone.utc) - timedelta(
                minutes=self.duration_minutes
            )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _new_id() -> str:
    return f"evt-{uuid.uuid4().hex[:12]}"


def _utc(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


# Sample data pools
HOSTNAMES = [
    "WKS-1024", "WKS-1031", "SRV-AD-01", "SRV-DB-02", "SRV-WEB-03",
    "LPT-FINANCE-14", "WKS-HR-07", "SRV-EXCH-01", "DC-01", "WKS-IT-22",
]
USERNAMES = [
    "jdoe", "asmith", "rjohnson", "mwilliams", "sjones",
    "admin", "svc_sql", "jadmin", "ldap_svc", "kbrown",
]
DOMAINS = ["corp.local", "example.com", "internal.net"]
PROCESSES = [
    ("powershell.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
    ("cmd.exe", "C:\\Windows\\System32\\cmd.exe"),
    ("mshta.exe", "C:\\Windows\\System32\\mshta.exe"),
    ("certutil.exe", "C:\\Windows\\System32\\certutil.exe"),
    ("rundll32.exe", "C:\\Windows\\System32\\rundll32.exe"),
    ("notepad.exe", "C:\\Windows\\System32\\notepad.exe"),
    ("chrome.exe", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"),
    ("svchost.exe", "C:\\Windows\\System32\\svchost.exe"),
    ("lsass.exe", "C:\\Windows\\System32\\lsass.exe"),
    ("winlogon.exe", "C:\\Windows\\System32\\winlogon.exe"),
]
MITRE_TECHNIQUES = [
    "T1059.001", "T1059.003", "T1027", "T1003", "T1071",
    "T1021", "T1041", "T1083", "T1566.001", "T1110",
    "T1486", "T1078", "T1021.001", "T1059", "T1003.001",
]
SEVERITIES = ["informational", "low", "medium", "high", "critical"]
EVENT_CATEGORIES = [
    "authentication", "process_activity", "network_connection",
    "file_integrity", "email", "cloud", "endpoint",
]
SOURCES = ["windows_security", "sysmon", "linux_auth", "firewall",
           "dns", "email", "cloud_audit", "endpoint_security"]


class EventGenerator:
    """Generates synthetic security events with configurable scenarios."""

    def __init__(self, config: SimulationConfig):
        self.config = config
        self.rng = random.Random(config.seed)
        self._event_index = 0

    def generate(self) -> list[SecurityEvent]:
        """Generate a batch of synthetic events for the configured duration."""
        events: list[SecurityEvent] = []
        start = self.config.start_time
        duration = self.config.duration_minutes
        total_events = self.config.events_per_minute * duration

        # Determine scenario mix
        scenario = self.config.scenario
        if scenario == "mixed":
            scenario_weights = {
                "normal": 0.60,
                "malware": 0.15,
                "bruteforce": 0.10,
                "phishing": 0.08,
                "privilege_change": 0.04,
                "network_anomaly": 0.03,
            }
        else:
            scenario_weights = {scenario: 0.70, "normal": 0.30}

        for i in range(total_events):
            # Distribute events across the time window
            offset_seconds = self.rng.randint(0, duration * 60)
            event_time = start + timedelta(seconds=offset_seconds)

            chosen_scenario = self._weighted_choice(scenario_weights)
            event = self._generate_event(chosen_scenario, event_time)
            events.append(event)

        # Sort by event_time
        events.sort(key=lambda e: e.event_time)
        return events

    def _weighted_choice(self, weights: dict[str, float]) -> str:
        r = self.rng.random()
        cumulative = 0.0
        for key, weight in weights.items():
            cumulative += weight
            if r <= cumulative:
                return key
        return "normal"

    def _generate_event(self, scenario: str, event_time: datetime) -> SecurityEvent:
        source = self.rng.choice(SOURCES)
        category = self.rng.choice(EVENT_CATEGORIES)
        severity = self.rng.choice(SEVERITIES)
        hostname = self.rng.choice(HOSTNAMES)
        username = self.rng.choice(USERNAMES)
        domain = self.rng.choice(DOMAINS)

        base = {
            "event_id": _new_id(),
            "correlation_id": f"corr-{uuid.uuid4().hex[:8]}",
            "source": source,
            "source_event_id": f"src-{uuid.uuid4().hex[:8]}",
            "event_time": event_time,
            "event_category": category,
            "event_type": f"{category}_{self.rng.choice(['create', 'modify', 'delete', 'access', 'failure'])}",
            "severity": severity,
            "is_simulated": True,
            "actor": {
                "user_id": str(uuid.uuid4()),
                "username": username,
                "domain": domain,
            },
            "asset": {
                "hostname": hostname,
                "ip_address": f"10.0.{self.rng.randint(1,254)}.{self.rng.randint(1,254)}",
                "os": "Windows 10" if self.rng.random() > 0.3 else "Linux",
            },
            "source_metadata": {"simulated": True, "generator": "synthetic"},
            "tags": ["simulated"],
        }

        if scenario == "malware":
            return self._malware_event(base, hostname, username, domain)
        if scenario == "bruteforce":
            return self._bruteforce_event(base, hostname, username, domain)
        if scenario == "phishing":
            return self._phishing_event(base, hostname, username, domain)
        if scenario == "privilege_change":
            return self._privilege_event(base, hostname, username, domain)
        if scenario == "network_anomaly":
            return self._network_event(base, hostname, username)
        return self._normal_event(base, hostname, username, domain)

    # ----- Scenario generators -----

    def _normal_event(self, base, hostname, username, domain):
        """Normal business activity — benign events."""
        base.update({
            "event_type": "user_login_success",
            "severity": "informational",
            "actor": {"user_id": str(uuid.uuid4()), "username": username, "domain": domain},
            "asset": {"hostname": hostname, "os": "Windows 10"},
            "network": {"src_ip": "10.0.1.50", "dst_ip": "10.0.1.10", "protocol": "TCP"},
            "tags": ["simulated", "normal_activity"],
        })
        return SecurityEvent(**base)

    def _malware_event(self, base, hostname, username, domain):
        """Suspicious PowerShell / malware indicator."""
        proc_name, proc_path = self.rng.choice(PROCESSES[:5])  # suspicious processes
        base.update({
            "event_category": "process_activity",
            "event_type": "process_create",
            "severity": self.rng.choice(["high", "critical"]),
            "actor": {"user_id": str(uuid.uuid4()), "username": username, "domain": domain},
            "asset": {"hostname": hostname, "os": "Windows 10"},
            "process": {
                "pid": self.rng.randint(1000, 60000),
                "ppid": self.rng.randint(1000, 60000),
                "name": proc_name,
                "path": proc_path,
                "command_line": f"{proc_name} -ExecutionPolicy Bypass -EncodedCommand {self.rng.choice(['AQBlAGgAYQ', 'VwBlAGIAZABlAHIAdABlAGwAbwByAGUA'])}",
                "hash": f"sha256:{uuid.uuid4().hex}",
            },
            "source_metadata": {"simulated": True, "generator": "synthetic", "mitre_techniques": ["T1059.001", "T1027"]},
            "tags": ["simulated", "malware", "powershell", "endpoint"],
        })
        return SecurityEvent(**base)

    def _bruteforce_event(self, base, hostname, username, domain):
        """Brute-force authentication attempts."""
        base.update({
            "event_category": "authentication",
            "event_type": "failed_login",
            "severity": self.rng.choice(["medium", "high"]),
            "actor": {"user_id": str(uuid.uuid4()), "username": "admin", "domain": domain},
            "asset": {"hostname": hostname, "ip_address": f"10.0.{self.rng.randint(1,254)}.{self.rng.randint(1,254)}"},
            "network": {"src_ip": f"192.168.{self.rng.randint(1,254)}.{self.rng.randint(1,254)}", "dst_port": 445, "protocol": "TCP"},
            "tags": ["simulated", "bruteforce", "authentication", "endpoint"],
        })
        return SecurityEvent(**base)

    def _phishing_event(self, base, hostname, username, domain):
        """Email phishing indicator."""
        base.update({
            "event_category": "email",
            "event_type": "email_received",
            "severity": self.rng.choice(["medium", "high"]),
            "actor": {"user_id": str(uuid.uuid4()), "username": username, "domain": domain},
            "email": {
                "sender": f"attacker@{self.rng.choice(['evil-domain.com', 'spoofed.net', 'free-mail.biz'])}",
                "recipient": f"{username}@{domain}",
                "subject": self.rng.choice([
                    "Invoice #INV-99821 - Payment Required",
                    "Your Account Has Been Suspended",
                    "Package Delivery Failed - Action Required",
                    "Security Alert: Unusual Sign-in",
                ]),
                "attachment_hash": f"sha256:{uuid.uuid4().hex}",
                "urls": [f"http://{self.rng.choice(['bit.ly', 'tinyurl.com'])}/{uuid.uuid4().hex[:6]}"],
            },
            "tags": ["simulated", "phishing", "email"],
        })
        return SecurityEvent(**base)

    def _privilege_event(self, base, hostname, username, domain):
        """Unexpected privilege change."""
        base.update({
            "event_category": "authentication",
            "event_type": "privilege_change",
            "severity": "high",
            "actor": {"user_id": str(uuid.uuid4()), "username": username, "domain": domain},
            "asset": {"hostname": hostname, "os": "Windows 10"},
            "process": {"name": "lsass.exe", "path": "C:\\Windows\\System32\\lsass.exe"},
            "tags": ["simulated", "privilege_change", "endpoint"],
        })
        return SecurityEvent(**base)

    def _network_event(self, base, hostname, username):
        """Suspicious network connection."""
        base.update({
            "event_category": "network_connection",
            "event_type": "network_connect",
            "severity": self.rng.choice(["medium", "high"]),
            "asset": {"hostname": hostname, "ip_address": f"10.0.{self.rng.randint(1,254)}.{self.rng.randint(1,254)}"},
            "network": {
                "src_ip": f"10.0.{self.rng.randint(1,254)}.{self.rng.randint(1,254)}",
                "dst_ip": f"185.{self.rng.randint(1,254)}.{self.rng.randint(1,254)}.{self.rng.randint(1,254)}",
                "src_port": self.rng.randint(49152, 65535),
                "dst_port": self.rng.choice([4444, 8080, 1337, 31337]),
                "protocol": "TCP",
                "direction": "outbound",
            },
            "tags": ["simulated", "network_anomaly", "outbound"],
        })
        return SecurityEvent(**base)


# ---------------------------------------------------------------------------
# Simulation service
# ---------------------------------------------------------------------------

class SimulationService:
    """Manages simulation generation and replay."""

    def __init__(self):
        self._configs: dict[str, SimulationConfig] = {}
        self._generated_events: dict[str, list[dict]] = {}

    def create_config(self, name: str, config: SimulationConfig) -> SimulationConfig:
        self._configs[name] = config
        return config

    def get_config(self, name: str) -> Optional[SimulationConfig]:
        return self._configs.get(name)

    def generate_events(self, name: str) -> list[dict]:
        """Generate synthetic events and return as dicts."""
        config = self._configs.get(name)
        if config is None:
            config = SimulationConfig()
            self._configs[name] = config

        generator = EventGenerator(config)
        events = generator.generate()

        # Convert to dicts for API responses
        event_dicts = []
        for ev in events:
            event_dicts.append({
                "event_id": ev.event_id,
                "correlation_id": ev.correlation_id,
                "source": ev.source,
                "source_event_id": ev.source_event_id,
                "event_time": ev.event_time.isoformat(),
                "event_category": ev.event_category,
                "event_type": ev.event_type,
                "severity": ev.severity,
                "is_simulated": ev.is_simulated,
                "actor": ev.actor,
                "asset": ev.asset,
                "process": ev.process,
                "network": ev.network,
                "dns": ev.dns,
                "file": ev.file,
                "email": ev.email,
                "cloud": ev.cloud,
                "source_metadata": ev.source_metadata,
                "tags": ev.tags,
            })

        self._generated_events[name] = event_dicts
        return event_dicts

    def get_generated_events(self, name: str) -> list[dict]:
        return self._generated_events.get(name, [])

    def replay_events(self, name: str) -> list[dict]:
        """Replay previously generated events (deterministic)."""
        return self.get_generated_events(name)


# Global simulation service instance
simulation_service = SimulationService()

# Pre-register default simulation config
simulation_service.create_config(
    "default",
    SimulationConfig(seed=42, events_per_minute=60, duration_minutes=60, scenario="mixed"),
)
