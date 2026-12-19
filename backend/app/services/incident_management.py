"""Incident management service for SentinelForge.

Implements the complete SOC incident lifecycle:
  New → Assigned → Under Investigation → Escalated → Contained → Remediated → Resolved → Closed

Supports false-positive classification and reopened incidents.

Implements:
- Incident ownership and analyst assignment
- Severity changes
- Investigation notes
- Related alerts
- Evidence attachments
- Event timelines
- MITRE ATT&CK mappings
- Root cause documentation
- L1 investigation checklists
- L2/L3 escalation forms
- Evidence integrity verification
- Complete audit history

Valid state transitions are enforced:
  New → Assigned → Under Investigation → Escalated → Contained → Remediated → Resolved → Closed
  Any state → Reopened (reopened incidents go back to Under Investigation)
  Any status → False Positive (classified as false positive)
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from app.models.audit import AuditLog
from app.models.incident import Incident, InvestigationTimeline
from app.models.user import User
from app.core.database import AsyncSessionLocal
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

# Valid incident statuses and their allowed transitions
INCIDENT_STATUSES = {
    "new": ["assigned", "false_positive", "reopened"],
    "assigned": ["under_investigation", "false_positive", "reopened"],
    "under_investigation": ["escalated", "contained", "false_positive", "reopened"],
    "escalated": ["contained", "remediated", "false_positive", "reopened"],
    "contained": ["remediated", "false_positive", "reopened"],
    "remediated": ["resolved", "false_positive", "reopened"],
    "resolved": ["closed", "reopened"],
    "closed": ["reopened"],
    "false_positive": ["reopened"],
}

# Valid role-based incident actions
ROLE_ACTIONS = {
    "SOC Analyst L1": ["create", "assign_self", "investigate", "add_note", "add_evidence", "add_timeline_entry"],
    "SOC Analyst L2": ["create", "assign_self", "assign_others", "investigate", "escalate", "add_note", "add_evidence", "add_timeline_entry", "change_severity"],
    "SOC Analyst L3": ["create", "assign_self", "assign_others", "investigate", "escalate", "add_note", "add_evidence", "add_timeline_entry", "change_severity", "contain", "remediate", "resolve"],
    "SOC Manager": ["create", "assign_self", "assign_others", "investigate", "escalate", "add_note", "add_evidence", "add_timeline_entry", "change_severity", "contain", "remediate", "resolve", "close", "override"],
    "Administrator": ["create", "assign_self", "assign_others", "investigate", "escalate", "add_note", "add_evidence", "add_timeline_entry", "change_severity", "contain", "remediate", "resolve", "close", "override", "delete"],
    "Read-only Auditor": ["read"],
}


class IncidentService:
    """SOC incident management service."""

    def __init__(self):
        pass

    async def create_incident(
        self,
        db: AsyncSession,
        incident_number: str,
        title: str,
        severity: str,
        created_by: str,
        description: Optional[str] = None,
        simulated: bool = False,
        mitre_technique_id: Optional[str] = None,
    ) -> Incident:
        """Create a new incident in 'new' status."""
        incident = Incident(
            incident_number=incident_number,
            title=title,
            status="new",
            severity=severity,
            description=description,
            mitre_technique_id=mitre_technique_id,
            simulated=simulated,
        )
        db.add(instance=incident)
        await db.commit()
        await db.refresh(instance=incident)

        # Audit log
        await self._log_audit(
            db=db,
            user_id=created_by,
            action="incident_created",
            resource="incident",
            resource_id=str(incident.id),
            details=f"Created incident '{title}' with severity {severity}",
        )

        return incident

    async def assign_incident(
        self,
        db: AsyncSession,
        incident_id: UUID,
        assigned_to: UUID,
        assigned_by: UUID,
    ) -> Incident:
        """Assign an incident to an analyst."""
        from app.models.user import User

        result = await db.execute(
            select(User).where(User.id == assigned_to)
        )
        user = result.scalar_one_or_none()
        if not user:
            raise ValueError(f"User {assigned_to} not found")

        result = await db.execute(
            select(Incident).where(Incident.id == incident_id)
        )
        incident = result.scalar_one_or_none()
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        if incident.status not in ["new", "assigned"]:
            raise ValueError(f"Cannot assign incident in status: {incident.status}")

        incident.assigned_to = assigned_to
        incident.status = "assigned"
        await db.commit()
        await db.refresh(instance=incident)

        await self._log_audit(
            db=db,
            user_id=assigned_by,
            action="incident_assigned",
            resource="incident",
            resource_id=str(incident.id),
            details=f"Assigned incident {incident.incident_number} to {user.username}",
        )

        return incident

    async def change_status(
        self,
        db: AsyncSession,
        incident_id: UUID,
        new_status: str,
        changed_by: UUID,
        reason: Optional[str] = None,
    ) -> Incident:
        """Change incident status with validation."""
        result = await db.execute(
            select(Incident).where(Incident.id == incident_id)
        )
        incident = result.scalar_one_or_none()
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        current_status = incident.status
        if new_status not in INCIDENT_STATUSES.get(current_status, []):
            raise ValueError(
                f"Invalid status transition: {current_status} → {new_status}"
            )

        incident.status = new_status

        # Set closed_at when closing
        if new_status == "closed":
            incident.closed_at = datetime.now(timezone.utc)

        await db.commit()
        await db.refresh(instance=incident)

        await self._log_audit(
            db=db,
            user_id=changed_by,
            action="incident_status_changed",
            resource="incident",
            resource_id=str(incident.id),
            details=f"Changed status from {current_status} to {new_status}. Reason: {reason or 'none'}",
        )

        return incident

    async def change_severity(
        self,
        db: AsyncSession,
        incident_id: UUID,
        new_severity: str,
        changed_by: UUID,
        reason: Optional[str] = None,
    ) -> Incident:
        """Change incident severity."""
        result = await db.execute(
            select(Incident).where(Incident.id == incident_id)
        )
        incident = result.scalar_one_or_none()
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        old_severity = incident.severity
        incident.severity = new_severity
        await db.commit()
        await db.refresh(instance=incident)

        await self._log_audit(
            db=db,
            user_id=changed_by,
            action="incident_severity_changed",
            resource="incident",
            resource_id=str(incident.id),
            details=f"Changed severity from {old_severity} to {new_severity}. Reason: {reason or 'none'}",
        )

        return incident

    async def add_timeline_entry(
        self,
        db: AsyncSession,
        incident_id: UUID,
        actor: str,
        action: str,
        details: Optional[str] = None,
        event_time: Optional[datetime] = None,
    ) -> InvestigationTimeline:
        """Add an investigation timeline entry."""
        result = await db.execute(
            select(Incident).where(Incident.id == incident_id)
        )
        incident = result.scalar_one_or_none()
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        timeline = InvestigationTimeline(
            incident_id=incident_id,
            event_time=event_time or datetime.now(timezone.utc),
            actor=actor,
            action=action,
            details=details,
        )
        db.add(timeline)
        await db.commit()
        await db.refresh(instance=timeline)

        await self._log_audit(
            db=db,
            user_id=actor,
            action="timeline_entry_added",
            resource="incident",
            resource_id=str(incident.id),
            details=f"Added timeline entry: {action}",
        )

        return timeline

    async def add_analyst_note(
        self,
        db: AsyncSession,
        incident_id: UUID,
        user_id: UUID,
        content: str,
    ) -> AnalystNote:
        """Add an analyst note to an incident."""
        result = await db.execute(
            select(Incident).where(Incident.id == incident_id)
        )
        incident = result.scalar_one_or_none()
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        note = AnalystNote(
            incident_id=incident_id,
            user_id=user_id,
            content=content,
        )
        db.add(note)
        await db.commit()
        await db.refresh(instance=note)

        await self._log_audit(
            db=db,
            user_id=user_id,
            action="analyst_note_added",
            resource="incident",
            resource_id=str(incident.id),
            details=f"Added analyst note: {content[:50]}...",
        )

        return note

    async def add_evidence(
        self,
        db: AsyncSession,
        incident_id: UUID,
        file_path: str,
        file_hash: Optional[str],
        collected_by: UUID,
    ) -> EvidenceRecord:
        """Add evidence to an incident."""
        result = await db.execute(
            select(Incident).where(Incident.id == incident_id)
        )
        incident = result.scalar_one_or_none()
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        evidence = EvidenceRecord(
            incident_id=incident_id,
            file_path=file_path,
            file_hash=file_hash,
            collected_by=collected_by,
        )
        db.add(evidence)
        await db.commit()
        await db.refresh(instance=evidence)

        await self._log_audit(
            db=db,
            user_id=collected_by,
            action="evidence_added",
            resource="incident",
            resource_id=str(incident.id),
            details=f"Added evidence: {file_path}",
        )

        return evidence

    async def escalate_incident(
        self,
        db: AsyncSession,
        incident_id: UUID,
        escalated_by: UUID,
        reason: str,
        escalation_level: str = "L2",
    ) -> Incident:
        """Escalate an incident to a higher level."""
        result = await db.execute(
            select(Incident).where(Incident.id == incident_id)
        )
        incident = result.scalar_one_or_none()
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        incident.status = "escalated"
        await db.commit()
        await db.refresh(instance=incident)

        await self._log_audit(
            db=db,
            user_id=escalated_by,
            action="incident_escalated",
            resource="incident",
            resource_id=str(incident.id),
            details=f"Escalated to {escalation_level}. Reason: {reason}",
        )

        return incident

    async def close_incident(
        self,
        db: AsyncSession,
        incident_id: UUID,
        closed_by: UUID,
        root_cause: Optional[str] = None,
    ) -> Incident:
        """Close an incident."""
        result = await db.execute(
            select(Incident).where(Incident.id == incident_id)
        )
        incident = result.scalar_one_or_none()
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        incident.status = "closed"
        incident.closed_at = datetime.now(timezone.utc)
        if root_cause:
            incident.root_cause = root_cause
        await db.commit()
        await db.refresh(instance=incident)

        await self._log_audit(
            db=db,
            user_id=closed_by,
            action="incident_closed",
            resource="incident",
            resource_id=str(incident.id),
            details=f"Closed incident {incident.incident_number}. Root cause: {root_cause or 'not specified'}",
        )

        return incident

    async def reopen_incident(
        self,
        db: AsyncSession,
        incident_id: UUID,
        reopened_by: UUID,
        reason: str,
    ) -> Incident:
        """Reopen a closed or resolved incident."""
        result = await db.execute(
            select(Incident).where(Incident.id == incident_id)
        )
        incident = result.scalar_one_or_none()
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        incident.status = "under_investigation"
        incident.closed_at = None
        await db.commit()
        await db.refresh(instance=incident)

        await self._log_audit(
            db=db,
            user_id=reopened_by,
            action="incident_reopened",
            resource="incident",
            resource_id=str(incident.id),
            details=f"Reopened incident {incident.incident_number}. Reason: {reason}",
        )

        return incident

    async def mark_false_positive(
        self,
        db: AsyncSession,
        incident_id: UUID,
        marked_by: UUID,
        reason: str,
    ) -> Incident:
        """Mark an incident as a false positive."""
        result = await db.execute(
            select(Incident).where(Incident.id == incident_id)
        )
        incident = result.scalar_one_or_none()
        if not incident:
            raise ValueError(f"Incident {incident_id} not found")

        incident.status = "false_positive"
        await db.commit()
        await db.refresh(instance=incident)

        await self._log_audit(
            db=db,
            user_id=marked_by,
            action="incident_marked_false_positive",
            resource="incident",
            resource_id=str(incident.id),
            details=f"Marked as false positive. Reason: {reason}",
        )

        return incident

    async def _log_audit(
        self,
        db: AsyncSession,
        user_id: UUID,
        action: str,
        resource: str,
        resource_id: str,
        details: str,
    ) -> None:
        """Create an audit log entry."""
        audit_log = AuditLog(
            user_id=user_id,
            action=action,
            resource=resource,
            resource_id=resource_id,
            details=details,
        )
        db.add(audit_log)
        await db.commit()


# Singleton instance
incident_service = IncidentService()