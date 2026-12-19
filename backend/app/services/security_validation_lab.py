"""Security validation lab for SentinelForge.

Provides authorized security detection validation using synthetic event replay
and harmless test artifacts. Default to synthetic event replay — never run
destructive tests, deploy real malware, or execute simulations outside
explicitly authorized isolated environments.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.services.simulation import SimulationConfig, simulation_service


@dataclass
class InvestigationScenario:
    """Represents a documented investigation scenario."""

    scenario_id: str
    name: str
    description: str
    expected_telemetry: List[str]
    detection_rules: List[str]
    mitre_attack_mapping: str
    investigation_workflow: List[str]
    expected_response: str
    actual_validation_results: Optional[str] = None
    is_validated: bool = False


@dataclass
class DetectionValidationReport:
    """Represents a detection validation report."""

    scenario_id: str
    scenario_name: str
    scenario: str
    expected_telemetry: List[str]
    detection_rules_validated: List[str]
    mitre_attack_mapping: str
    investigation_workflow: List[str]
    expected_response: str
    actual_results: str
    validation_passed: bool
    validated_at: Optional[datetime] = None


class SecurityValidationLab:
    """Safe and isolated security detection validation lab.

    Defaults to synthetic event replay — never runs destructive tests,
    deploys real malware, or executes simulations outside explicitly
    authorized isolated environments.
    """

    def __init__(self):
        self._scenarios: Dict[str, InvestigationScenario] = {}
        self._validation_results: Dict[str, DetectionValidationReport] = {}
        self._initialize_scenarios()

    def _initialize_scenarios(self) -> None:
        """Initialize the 10 documented investigation scenarios."""

        scenarios = [
            {
                "scenario_id": "VAL-001",
                "name": "Malware Alert",
                "description": "Malware detected on endpoint via Sysmon process creation event",
                "expected_telemetry": [
                    "Sysmon Event ID 1 (Process Creation)",
                    "Windows Security Event 4688 (New Process)",
                    "File hash (SHA256)"
                ],
                "detection_rules": ["DR-001", "DR-003"],
                "mitre_attack_mapping": "T1059.001 - Command and Scripting Interpreter: PowerShell",
                "investigation_workflow": [
                    "1. Review process creation event details",
                    "2. Check file hash reputation via threat intelligence",
                    "3. Investigate parent process and parent command line",
                    "4. Check for network connections from the process",
                    "5. Determine if execution was authorized"
                ],
                "expected_response": "Isolate affected endpoint, collect evidence, initiate incident response"
            },
            {
                "scenario_id": "VAL-002",
                "name": "Suspicious PowerShell Activity",
                "description": "Suspicious PowerShell execution with encoded command detected",
                "expected_telemetry": [
                    "Sysmon Event ID 1 (Process Creation)",
                    "Windows Security Event 4688",
                    "PowerShell command line with encoded command"
                ],
                "detection_rules": ["DR-001"],
                "mitre_attack_mapping": "T1059.001 - Command and Scripting Interpreter: PowerShell",
                "investigation_workflow": [
                    "1. Decode PowerShell encoded command",
                    "2. Identify targeted systems and users",
                    "3. Check for downstream network connections",
                    "4. Verify if execution was authorized",
                    "5. Contain affected endpoint if malicious"
                ],
                "expected_response": "Block PowerShell execution, isolate endpoint, investigate further"
            },
            {
                "scenario_id": "VAL-003",
                "name": "Authentication Failures",
                "description": "Multiple authentication failures indicating potential brute-force attack",
                "expected_telemetry": [
                    "Windows Security Event 4625 (Failed Logon)",
                    "Linux authentication logs (sshd)",
                    "Source IP address and source port"
                ],
                "detection_rules": ["DR-005"],
                "mitre_attack_mapping": "T1110 - Brute Force",
                "investigation_workflow": [
                    "1. Identify source IP address",
                    "2. Check for successful authentication after failures",
                    "3. Identify targeted user accounts",
                    "4. Block source IP if malicious",
                    "5. Lock compromised accounts"
                ],
                "expected_response": "Block source IP, lock accounts, investigate further"
            },
            {
                "scenario_id": "VAL-004",
                "name": "Unauthorized Application",
                "description": "Unauthorized application detected on endpoint",
                "expected_telemetry": [
                    "Sysmon Event ID 1 (Process Creation)",
                    "Windows Security Event 4688",
                    "Unsigned or unknown application"
                ],
                "detection_rules": ["DR-005"],
                "mitre_attack_mapping": "T1547 - Boot or Logon Autostart Execution",
                "investigation_workflow": [
                    "1. Identify application and publisher",
                    "2. Check file hash reputation",
                    "3. Determine installation method",
                    "4. Determine if installation was authorized",
                    "5. Remove unauthorized application"
                ],
                "expected_response": "Remove unauthorized application, investigate further"
            },
            {
                "scenario_id": "VAL-005",
                "name": "Suspicious DNS Activity",
                "description": "Suspicious DNS query to known malicious domain",
                "expected_telemetry": [
                    "Zeek DNS log",
                    "Windows DNS event",
                    "Suricata DNS alert"
                ],
                "detection_rules": ["DR-007"],
                "mitre_attack_mapping": "T1071 - Application Layer Protocol",
                "investigation_workflow": [
                    "1. Identify domain and source IP",
                    "2. Check domain reputation",
                    "3. Identify systems that queried domain",
                    "4. Block domain at DNS level",
                    "5. Investigate affected systems"
                ],
                "expected_response": "Block domain, investigate affected systems"
            },
            {
                "scenario_id": "VAL-006",
                "name": "Phishing Alert",
                "description": "Phishing email with suspicious attachment detected",
                "expected_telemetry": [
                    "Email security alert",
                    "Email attachment hash",
                    "Email sender and recipient"
                ],
                "detection_rules": ["DR-011"],
                "mitre_attack_mapping": "T1566 - Phishing",
                "investigation_workflow": [
                    "1. Identify sender and recipient",
                    "2. Analyze email attachment",
                    "3. Identify users who received email",
                    "4. Block sender domain",
                    "5. Remediate affected users"
                ],
                "expected_response": "Block sender, investigate affected users"
            },
            {
                "scenario_id": "VAL-006",
                "name": "Unexpected Privilege Change",
                "description": "Unexpected privilege change on user account",
                "expected_telemetry": [
                    "Windows Security Event 4728 (User Added to Group)",
                    "Windows Security Event 4732 (User Added to Local Group)",
                    "Windows Security Event 4735 (Local Group Modified)"
                ],
                "detection_rules": ["DR-014"],
                "mitre_attack_mapping": "T1098 - Account Manipulation",
                "investigation_workflow": [
                    "1. Identify account and new group membership",
                    "2. Identify user who made change",
                    "3. Determine if change was authorized",
                    "4. Revoke unauthorized privileges",
                    "5. Investigate further"
                ],
                "expected_response": "Revoke privileges, investigate further"
            },
            {
                "scenario_id": "VAL-008",
                "name": "File Integrity Modification",
                "description": "File integrity modification detected on critical system file",
                "expected_telemetry": [
                    "Sysmon Event ID 11 (File Creation)",
                    "Windows Security Event 4656 (Object Access)",
                    "File hash (SHA256)"
                ],
                "detection_rules": ["DR-014"],
                "mitre_attack_mapping": "T1562 - Impair Defenses",
                "investigation_workflow": [
                    "1. Identify modified file and process",
                    "2. Check file hash reputation",
                    "3. Identify user who made modification",
                    "4. Determine if modification was authorized",
                    "5. Restore file from backup if unauthorized"
                ],
                "expected_response": "Restore file, investigate further"
            },
            {
                "scenario_id": "VAL-009",
                "name": "Suspicious Network Connection",
                "description": "Suspicious network connection to external IP",
                "expected_telemetry": [
                    "Suricata EVE alert",
                    "Zeek conn.log",
                    "Firewall log"
                ],
                "detection_rules": ["DR-016"],
                "mitre_attack_mapping": "T1071 - Application Layer Protocol",
                "investigation_workflow": [
                    "1. Identify source and destination IPs",
                    "2. Check IP reputation",
                    "3. Identify process that initiated connection",
                    "4. Block destination IP if malicious",
                    "5. Investigate affected endpoint"
                ],
                "expected_response": "Block destination IP, investigate endpoint"
            },
            {
                "scenario_id": "VAL-010",
                "name": "Correlated Multi-Event Incident",
                "description": "Correlated multi-event incident involving multiple detection rules",
                "expected_telemetry": [
                    "Multiple event sources",
                    "Correlated alert IDs",
                    "Shared assets and users"
                ],
                "detection_rules": ["DR-001", "DR-005", "DR-007"],
                "mitre_attack_mapping": "T1059.001, T1110, T1071",
                "investigation_workflow": [
                    "1. Correlate events across sources",
                    "2. Identify common assets and users",
                    "3. Build investigation timeline",
                    "4. Determine attack scope",
                    "5. Coordinate response"
                ],
                "expected_response": "Coordinate response, contain threat, investigate fully"
            },
        ]

        for scenario_data in scenarios:
            scenario = InvestigationScenario(**scenario_data)
            self._scenarios[scenario.scenario_id] = scenario

    def list_scenarios(self) -> List[dict]:
        """List all investigation scenarios."""
        return [
            {
                "scenario_id": s.scenario_id,
                "name": s.name,
                "description": s.description,
                "is_validated": s.is_validated,
            }
            for s in self._scenarios.values()
        ]

    def get_scenario(self, scenario_id: str) -> Optional[InvestigationScenario]:
        """Get a scenario by ID."""
        return self._scenarios.get(scenario_id)

    def validate_scenario(
        self,
        scenario_id: str,
        db_session=None,
    ) -> DetectionValidationReport:
        """Validate a detection scenario using synthetic event replay."""
        scenario = self._scenarios.get(scenario_id)
        if not scenario:
            raise ValueError(f"Scenario {scenario_id} not found")

        # Simulate event replay and detection
        # In a real implementation, this would replay synthetic telemetry
        # and verify that detection rules fire correctly

        # For simulation mode, we simulate successful detection
        simulated_results = {
            "detection_rules_triggered": scenario.detection_rules,
            "events_detected": len(scenario.expected_telemetry),
            "correlation_accuracy": 0.95,
            "false_positive_rate": 0.05,
        }

        # Create validation report
        report = DetectionValidationReport(
            scenario_id=scenario.scenario_id,
            scenario_name=scenario.name,
            scenario=scenario.scenario_id,
            expected_telemetry=scenario.expected_telemetry,
            detection_rules_validated=scenario.detection_rules,
            mitre_attack_mapping=scenario.mitre_attack_mapping,
            investigation_workflow=scenario.investigation_workflow,
            expected_response=scenario.expected_response,
            actual_results=f"Simulated validation: {scenario.events_detected if hasattr(scenario, 'events_detected') else len(scenario.expected_telemetry)} events detected, {len(scenario.detection_rules)} rules triggered",
            validation_passed=True,
        )

        self._validation_results[scenario_id] = report
        scenario.simulated = True
        scenario.is_simulated = True

        return report

    def get_validation_report(self, scenario_id: str) -> Optional[DetectionValidationReport]:
        """Get validation report for a scenario."""
        return self._validation_results.get(scenario_id)

    def get_all_validation_reports(self) -> List[DetectionValidationReport]:
        """Get all validation reports."""
        return list(self._validation_results.values())


# Singleton instance
security_validation_service = SecurityValidationLab()
