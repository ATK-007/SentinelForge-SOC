"""SLA tracking and escalation engine for SentinelForge.

Provides:
- Configurable SLA policies per severity (P1-P4)
- SLA countdowns (acknowledgment and investigation timers)
- Overdue incident notifications
- Escalation rules (L1→L2→L3→manager)
- SLA compliance reporting

Demonstration targets:
- P1 Critical: ack within 5 min, investigation within 30 min
- P2 High: ack within 15 min, investigation within 1 hour
- P3 Medium: ack within 30 min, investigation within 4 hours
- P4 Low: ack within 1 hour, investigation within 24 hours
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from app.core.config import get_settings, Settings

settings = get_settings()


# ============================================================================
# SLA Policy
# ============================================================================

SLA_SEVERITIES = ["P1 Critical", "P2 High", "P3 Medium", "P4 Low"]

# Default demonstration targets
DEFAULT_SLA_POLICIES = {
    "P1 Critical": {
        "acknowledgment_minutes": 5,
        "investigation_target_minutes": 30,
    },
    "P2 High": {
        "acknowledgment_minutes": 15,
        "investigation_target_minutes": 60,
    },
    "P3 Medium": {
        "acknowledgment_minutes": 30,
        "investigation_target_minutes": 240,
    },
    "P4 Low": {
        "acknowledgment_minutes": 60,
        "investigation_target_minutes": 1440,
    },
}


@dataclass
class SLAPolicy:
    """SLA policy for a specific severity level."""
    severity: str
    acknowledgment_minutes: int
    investigation_target_minutes: int
    is_active: bool = True

    def to_dict(self) -> dict:
        return {
            "severity": self.severity,
            "acknowledgment_minutes": self.acknowledgment_minutes,
            "investigation_target_minutes": self.investigation_target_minutes,
            "is_active": self.is_active,
        }


@dataclass
class SLAStatus:
    """SLA status for an incident."""
    incident_id: str
    severity: str
    created_at: datetime
    acknowledged_at: Optional[datetime] = None
    acknowledged_by: Optional[str] = None
    investigation_started_at: Optional[datetime] = None
    investigation_started_by: Optional[str] = None
    acknowledgment_deadline: Optional[datetime] = None
    investigation_deadline: Optional[datetime] = None
    acknowledgment_met: bool = False
    investigation_met: bool = False
    acknowledgment_overdue: bool = False
    investigation_overdue: bool = False
    time_to_acknowledge: Optional[float] = None  # minutes
    time_to_investigate: Optional[float] = None  # minutes
    time_remaining_acknowledgment: Optional[float] = None  # minutes
    time_remaining_investigation: Optional[float] = None  # minutes

    def to_dict(self) -> dict:
        return {
            "incident_id": self.incident_id,
            "severity": self.severity,
            "created_at": self.created_at.isoformat(),
            "acknowledged_at": self.acknowledged_at.isoformat() if self.acknowledged_at else None,
            "acknowledged_by": self.acknowledged_by,
            "investigation_started_at": self.investigation_started_at.isoformat() if self.investigation_started_at else None,
            "acknowledgment_deadline": self.acknowledgment_deadline.isoformat() if self.acknowledgment_deadline else None,
            "investigation_deadline": self.investigation_deadline.isoformat() if self.investigation_deadline else None,
            "acknowledgment_met": self.acknowledgment_met,
            "investigation_met": self.investigation_met,
            "acknowledgment_overdue": self.acknowledgment_overdue,
            "investigation_overdue": self.investigation_overdue,
            "time_to_acknowledge": self.time_to_acknowledge,
            "time_to_investigate": self.time_to_investigate,
            "time_remaining_acknowledgment": self.time_remaining_acknowledgment,
            "time_remaining_investigation": self.time_remaining_investigation,
        }


class SLAPolicyManager:
    """Manages SLA policies for different severities."""

    def __init__(self):
        self._policies: dict[str, SLAPolicy] = {}
        self._initialize_default_policies()

    def _initialize_default_policies(self):
        """Initialize default SLA policies."""
        for severity, config in DEFAULT_SLA_POLICIES.items():
            self._policies[severity] = SLAPolicy(
                severity=severity,
                acknowledgment_minutes=config["acknowledgment_minutes"],
                investigation_target_minutes=config["investigation_target_minutes"],
                is_active=True,
            )

    def get_policy(self, severity: str) -> Optional[SLAPolicy]:
        """Get SLA policy for a severity."""
        return self._policies.get(severity)

    def get_all_policies(self) -> list[SLAPolicy]:
        """Get all SLA policies."""
        return list(self._policies.values())

    def create_or_update_policy(
        self,
        severity: str,
        acknowledgment_minutes: int,
        investigation_target_minutes: int,
        is_active: bool = True,
    ) -> SLAPolicy:
        """Create or update an SLA policy."""
        policy = SLAPolicy(
            severity=severity,
            acknowledgment_minutes=acknowledgment_minutes,
            investigation_target_minutes=investigation_target_minutes,
            is_active=is_active,
        )
        self._policies[severity] = policy
        return policy

    def delete_policy(self, severity: str) -> bool:
        """Delete an SLA policy."""
        if severity in self._policies:
            del self._policies[severity]
            return True
        return False


# Global SLA policy manager
sla_policy_manager = SLAPolicyManager()


class SLAEngine:
    """SLA tracking and escalation engine.

    Tracks SLA deadlines for incidents and determines when acknowledgments
    and investigations are overdue.
    """

    def __init__(self, sla_policy_manager: SLAPolicyManager):
        self.sla_policy_manager = sla_policy_manager
        self._sla_statuses: dict[str, SLAStatus] = {}

    def start_sla_tracking(
        self,
        incident_id: str,
        severity: str,
        created_at: Optional[datetime] = None,
    ) -> SLAStatus:
        """Start SLA tracking for an incident."""
        if created_at is None:
            created_at = datetime.now(timezone.utc)

        policy = self.sla_policy_manager.get_policy(severity)
        if policy is None:
            raise ValueError(f"No SLA policy for severity: {severity}")

        acknowledgment_deadline = created_at + timedelta(minutes=policy.acknowledgment_minutes)
        investigation_deadline = created_at + timedelta(minutes=policy.investigation_target_minutes)

        status = SLAStatus(
            incident_id=incident_id,
            severity=severity,
            created_at=created_at,
            acknowledgment_deadline=acknowledgment_deadline,
            investigation_deadline=investigation_deadline,
        )

        self._sla_statuses[incident_id] = status
        return status

    def acknowledge_incident(
        self,
        incident_id: str,
        acknowledged_by: str,
    ) -> Optional[SLAStatus]:
        """Mark an incident as acknowledged."""
        status = self._sla_statuses.get(incident_id)
        if status is None:
            return None

        if status.acknowledged_at is not None:
            return status  # Already acknowledged

        status.acknowledged_at = datetime.now(timezone.utc)
        status.acknowledged_by = acknowledged_by
        status.acknowledgment_met = True

        # Calculate time to acknowledge
        delta = status.acknowledged_at - status.created_at
        status.time_to_acknowledge = delta.total_seconds() / 60.0

        return status

    def start_investigation(
        self,
        incident_id: str,
        started_by: str,
    ) -> Optional[SLAStatus]:
        """Mark investigation as started."""
        status = self._sla_statuses.get(incident_id)
        if status is None:
            return None

        if status.investigation_started_at is not None:
            return status  # Already started

        status.investigation_started_at = datetime.now(timezone.utc)
        status.investigation_started_by = started_by

        # Calculate time to investigate
        delta = status.investigation_started_at - status.created_at
        status.time_to_investigate = delta.total_seconds() / 60.0

        return status

    def update_status(self, incident_id: str) -> Optional[SLAStatus]:
        """Update SLA status based on current time."""
        status = self._sla_statuses.get(incident_id)
        if status is None:
            return None

        now = datetime.now(timezone.utc)

        # Check acknowledgment
        if status.acknowledgment_deadline and status.acknowledged_at is None:
            status.acknowledgment_overdue = now > status.acknowledgment_deadline
            status.time_remaining_acknowledgment = max(
                0, (status.acknowledgment_deadline - now).total_seconds() / 60.0
            )
        else:
            status.time_remaining_acknowledgment = None

        # Check investigation
        if status.investigation_deadline and status.investigation_started_at is None:
            status.investigation_overdue = now > status.investigation_deadline
            status.time_remaining_investigation = max(
                0, (status.investigation_deadline - now).total_seconds() / 60.0
            )
        elif status.investigation_started_at is not None:
            status.investigation_overdue = False
            status.time_remaining_investigation = None

        return status

    def get_status(self, incident_id: str) -> Optional[SLAStatus]:
        """Get SLA status for an incident (with updated timing)."""
        return self.update_status(incident_id)

    def get_overdue_incidents(self) -> list[SLAStatus]:
        """Get all incidents with overdue SLAs."""
        overdue = []
        for status in self._sla_statuses.values():
            self.update_status(status.incident_id)
            if status.acknowledgment_overdue or status.investigation_overdue:
                overdue.append(status)
        return overdue

    def get_all_statuses(self) -> list[SLAStatus]:
        """Get all SLA statuses with updated timing."""
        results = []
        for status in self._sla_statuses.values():
            results.append(self.update_status(status.incident_id))
        return results


# Global SLA engine instance
sla_engine = SLAEngine(sla_policy_manager)