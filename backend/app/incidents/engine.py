"""Incident management service for SentinelForge.

Provides complete SOC incident management with full lifecycle tracking,
evidence collection, analyst notes, investigation timelines, and audit trails.

Incident lifecycle: New → Assigned → Under Investigation → Escalated →
Contained → Remediated → Resolved → Closed

Supports false-positive classification and reopened incidents.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from app.core.config import get_settings, Settings

settings = get_settings()


# ============================================================================
# Incident Lifecycle States
# ============================================================================

INCIDENT_STATES = [
    "new",
    "assigned",
    "under_investigation",
    "escalated",
    "contained",
    "remediated",
    "resolved",
    "closed",
]

# Valid state transitions
VALID_TRANSITIONS = {
    "new": ["assigned", "closed"],  # Can close as false positive
    "assigned": ["under_investigation", "new"],  # Can unassign
    "under_investigation": ["escalated", "contained", "resolved", "closed"],
    "escalated": ["contained", "remediated", "resolved", "closed", "under_investigation"],
    "contained": ["remediated", "resolved", "closed", "escalated"],
    "remediated": ["resolved", "closed", "contained"],
    "resolved": ["closed", "under_investigation"],  # Can reopen
    "closed": ["new"],  # Can reopen as new incident
}

INCIDENT_SEVERITIES = ["low", "medium", "high", "critical"]

INCIDENT_STATUSES = INCIDENT_STATES


@dataclass
class Incident:
    """Represents a SOC incident with full lifecycle tracking."""
    incident_id: str
    title: str
    description: str
    severity: str
    status: str
    assigned_to_id: Optional[str] = None
    assigned_to_name: Optional[str] = None
    assigned_by_id: Optional[str] = None
    assigned_at: Optional[datetime] = None
    sla_policy_id: Optional[str] = None
    root_cause: Optional[str] = None
    is_false_positive: bool = False
    is_reopened: bool = False
    reopen_count: int = 0
    mitre_techniques: list = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: Optional[datetime] = None
    closed_at: Optional[datetime] = None
    containment_time: Optional[datetime] = None
    remediation_time: Optional[datetime] = None
    resolution_time: Optional[datetime] = None

    def can_transition(self, new_status: str) -> bool:
        """Check if a status transition is valid."""
        if new_status not in INCIDENT_STATUSES:
            return False
        valid_next = VALID_TRANSITIONS.get(self.status, [])
        return new_status in valid_next

    def transition_to(self, new_status: str, user_id: Optional[str] = None) -> bool:
        """Transition incident to a new status."""
        if not self.can_transition(new_status):
            return False

        old_status = self.status
        self.status = new_status
        self.updated_at = datetime.now(timezone.utc)

        if new_status == "assigned":
            self.assigned_at = datetime.now(timezone.utc)
        elif new_status == "contained":
            self.containment_time = datetime.now(timezone.utc)
        elif new_status == "remediated":
            self.remediation_time = datetime.now(timezone.utc)
        elif new_status == "resolved":
            self.resolution_time = datetime.now(timezone.utc)
        elif new_status == "closed":
            self.closed_at = datetime.now(timezone.utc)
        elif new_status == "new" and self.status == "closed":
            self.is_reopened = True
            self.reopen_count += 1

        return True

    def to_dict(self) -> dict:
        """Convert incident to dictionary for JSON serialization."""
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "status": self.status,
            "assigned_to_id": self.assigned_to_id,
            "assigned_to_name": self.assigned_to_name,
            "assigned_by_id": self.assigned_by_id,
            "assigned_at": self.assigned_at.isoformat() if self.assigned_at else None,
            "sla_policy_id": self.sla_policy_id,
            "root_cause": self.root_cause,
            "is_false_positive": self.is_false_positive,
            "is_reopened": self.is_reopened,
            "reopen_count": self.reopen_count,
            "mitre_techniques": self.mitre_techniques,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "closed_at": self.closed_at.isoformat() if self.closed_at else None,
            "containment_time": self.containment_time.isoformat() if self.containment_time else None,
            "remediation_time": self.remediation_time.isoformat() if self.remediation_time else None,
            "resolution_time": self.resolution_time.isoformat() if self.resolution_time else None,
        }


@dataclass
class InvestigationTimelineEntry:
    """Represents a timeline event in an incident investigation."""
    timeline_id: str
    incident_id: str
    event_time: datetime
    title: str
    description: str
    event_type: str
    source: Optional[str] = None
    created_by_id: Optional[str] = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict:
        return {
            "timeline_id": self.timeline_id,
            "incident_id": self.incident_id,
            "event_time": self.event_time.isoformat(),
            "title": self.title,
            "description": self.description,
            "event_type": self.event_type,
            "source": self.source,
            "created_by_id": self.created_by_id,
            "created_at": self.created_at.isoformat(),
        }


@dataclass
class AnalystNote:
    """Represents an analyst investigation note."""
    note_id: str
    incident_id: str
    author_id: str
    author_name: str
    content: str
    is_private: bool = False
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: Optional[datetime] = None

    def to_dict(self) -> dict:
        return {
            "note_id": self.note_id,
            "incident_id": self.incident_id,
            "author_id": self.author_id,
            "author_name": self.author_name,
            "content": self.content,
            "is_private": self.is_private,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


@dataclass
class EscalationRecord:
    """Represents an SLA escalation record."""
    escalation_id: str
    incident_id: str
    sla_policy_id: str
    escalation_level: int  # 1=L1, 2=L2, 3=L3, 4=manager
    reason: str
    escalated_to_id: Optional[str] = None
    escalated_to_name: Optional[str] = None
    escalated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    resolved_at: Optional[datetime] = None

    def to_dict(self) -> dict:
        return {
            "escalation_id": self.escalation_id,
            "incident_id": self.incident_id,
            "sla_policy_id": self.sla_policy_id,
            "escalation_level": self.escalation_level,
            "escalated_to_id": self.escalated_to_id,
            "escalated_to_name": self.escalated_to_name,
            "reason": self.reason,
            "escalated_at": self.escalated_at.isoformat(),
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
        }


class IncidentManager:
    """Complete incident management system for SOC operations.

    Handles incident lifecycle, assignment, escalation, evidence collection,
    investigation timelines, and audit trails.
    """

    def __init__(self):
        self._incidents: dict[str, Incident] = {}
        self._timelines: dict[str, list[InvestigationTimelineEntry]] = {}
        self._notes: dict[str, list[AnalystNote]] = {}
        self._escalations: dict[str, list[EscalationRecord]] = {}

    def create_incident(
        self,
        incident_id: str,
        title: str,
        description: str,
        severity: str,
        assigned_to_id: Optional[str] = None,
        assigned_to_name: Optional[str] = None,
        assigned_by_id: Optional[str] = None,
        sla_policy_id: Optional[str] = None,
        mitre_techniques: Optional[list[str]] = None,
    ) -> Incident:
        """Create a new incident."""
        incident = Incident(
            incident_id=incident_id,
            title=title,
            description=description,
            severity=severity,
            status="new",
            assigned_to_id=assigned_to_id,
            assigned_to_name=assigned_to_name,
            assigned_by_id=assigned_by_id,
            sla_policy_id=sla_policy_id,
            mitre_techniques=mitre_techniques or [],
        )
        self._incidents[incident_id] = incident
        return incident

    def get_incident(self, incident_id: str) -> Optional[Incident]:
        """Get an incident by ID."""
        return self._incidents.get(incident_id)

    def list_incidents(
        self,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        assigned_to_id: Optional[str] = None,
        is_false_positive: Optional[bool] = None,
    ) -> list[Incident]:
        """List incidents with optional filtering."""
        incidents = list(self._incidents.values())

        if severity:
            incidents = [i for i in incidents if i.severity == severity]
        if status:
            incidents = [i for i in incidents if i.status == status]
        if assigned_to_id is not None:
            incidents = [i for i in incidents if i.assigned_to_id == assigned_to_id]
        if is_false_positive is not None:
            incidents = [i for i in incidents if i.is_false_positive == is_false_positive]

        return incidents

    def update_incident(
        self,
        incident_id: str,
        **kwargs,
    ) -> Optional[Incident]:
        """Update incident fields."""
        incident = self._incidents.get(incident_id)
        if not incident:
            return None

        updatable_fields = [
            "title", "description", "severity", "status", "assigned_to_id",
            "assigned_to_name", "assigned_by_id", "sla_policy_id",
            "root_cause", "is_false_positive", "mitre_techniques",
        ]

        for field, value in kwargs.items():
            if field in updatable_fields:
                setattr(incident, field, value)

        if "status" in kwargs:
            incident.transition_to(kwargs["status"], incident.assigned_by_id)

        incident.updated_at = datetime.now(timezone.utc)
        return incident

    def transition_incident(
        self,
        incident_id: str,
        new_status: str,
        user_id: Optional[str] = None,
    ) -> Optional[Incident]:
        """Transition incident to a new status with validation."""
        incident = self._incidents.get(incident_id)
        if not incident:
            return None

        if not incident.transition_to(new_status, user_id):
            return None

        incident.updated_at = datetime.now(timezone.utc)
        return incident

    def add_timeline_entry(
        self,
        incident_id: str,
        event_time: datetime,
        title: str,
        description: str,
        event_type: str,
        source: Optional[str] = None,
        created_by_id: Optional[str] = None,
    ) -> Optional[InvestigationTimelineEntry]:
        """Add a timeline entry to an incident."""
        incident = self._incidents.get(incident_id)
        if not incident:
            return None

        timeline_entry = InvestigationTimelineEntry(
            timeline_id=f"timeline-{incident_id}-{len(self._timelines.get(incident_id, [])) + 1}",
            incident_id=incident_id,
            event_time=event_time,
            title=title,
            description=description,
            event_type=event_type,
            source=source,
            created_by_id=created_by_id,
        )

        if incident_id not in self._timelines:
            self._timelines[incident_id] = []
        self._timelines[incident_id].append(timeline_entry)

        incident.updated_at = datetime.now(timezone.utc)
        return timeline_entry

    def get_timeline(self, incident_id: str) -> list[InvestigationTimelineEntry]:
        """Get investigation timeline for an incident."""
        return self._timelines.get(incident_id, [])

    def add_analyst_note(
        self,
        incident_id: str,
        author_id: str,
        author_name: str,
        content: str,
        is_private: bool = False,
    ) -> Optional[AnalystNote]:
        """Add an analyst note to an incident."""
        incident = self._incidents.get(incident_id)
        if not incident:
            return None

        note = AnalystNote(
            note_id=f"note-{incident_id}-{len(self._notes.get(incident_id, [])) + 1}",
            incident_id=incident_id,
            author_id=author_id,
            author_name=author_name,
            content=content,
            is_private=is_private,
        )

        if incident_id not in self._notes:
            self._notes[incident_id] = []
        self._notes[incident_id].append(note)

        incident.updated_at = datetime.now(timezone.utc)
        return note

    def get_notes(self, incident_id: str) -> list[AnalystNote]:
        """Get analyst notes for an incident."""
        return self._notes.get(incident_id, [])

    def add_escalation(
        self,
        incident_id: str,
        sla_policy_id: str,
        escalation_level: int,
        escalated_to_id: Optional[str] = None,
        escalated_to_name: Optional[str] = None,
        reason: str = "",
    ) -> Optional[EscalationRecord]:
        """Add an escalation record for an incident."""
        incident = self._incidents.get(incident_id)
        if not incident:
            return None

        escalation = EscalationRecord(
            escalation_id=f"esc-{incident_id}-{len(self._escalations.get(incident_id, [])) + 1}",
            incident_id=incident_id,
            sla_policy_id=sla_policy_id,
            escalation_level=escalation_level,
            escalated_to_id=escalated_to_id,
            escalated_to_name=escalated_to_name,
            reason=reason,
        )

        if incident_id not in self._escalations:
            self._escalations[incident_id] = []
        self._escalations[incident_id].append(escalation)

        incident.updated_at = datetime.now(timezone.utc)
        return escalation

    def get_escalations(self, incident_id: str) -> list[EscalationRecord]:
        """Get escalation records for an incident."""
        return self._escalations.get(incident_id, [])

    def get_incident_statistics(self) -> dict:
        """Get incident statistics."""
        incidents = list(self._incidents.values())
        total = len(incidents)

        by_severity = {}
        by_status = {}

        for inc in incidents:
            by_severity[inc.severity] = by_severity.get(inc.severity, 0) + 1
            by_status[inc.status] = by_status.get(inc.status, 0) + 1

        return {
            "total_incidents": total,
            "by_severity": by_severity,
            "by_status": by_status,
            "open_incidents": by_status.get("new", 0)
            + by_status.get("assigned", 0)
            + by_status.get("under_investigation", 0)
            + by_status.get("escalated", 0)
            + by_status.get("contained", 0)
            + by_status.get("remediated", 0),
        }


# Global incident manager instance
incident_manager = IncidentManager()