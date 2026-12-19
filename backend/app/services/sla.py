"""SLA tracking and escalation service for SentinelForge.

Implements SLA tracking and escalation engine:

P1 Critical: acknowledgment within 5 minutes, investigation target 30 minutes
P2 High: acknowledgment within 15 minutes, investigation target 1 hour
P3 Medium: acknowledgment within 30 minutes, investigation target 4 hours
P4 Low: acknowledgment within 1 hour, investigation target 24 hours

Implements:
- SLA countdowns
- Acknowledgment tracking
- Overdue incident notifications
- Escalation rules (L1 -> L2 -> L3 -> manager)
- SLA compliance reports
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from app.models.incident import Incident
from app.core.database import AsyncSessionLocal
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

# SLA targets (minutes)
SLA_TARGETS = {
    "critical": {"ack_minutes": 5, "investigation_minutes": 30},
    "high": {"ack_minutes": 15, "investigation_minutes": 60},
    "medium": {"ack_minutes": 30, "investigation_minutes": 240},
    "low": {"ack_minutes": 60, "investigation_minutes": 1440},
}

# Escalation levels
ESCALATION_LEVELS = ["L1", "L2", "L3", "manager"]


class SLAService:
    """SLA tracking and escalation service."""

    def __init__(self):
        pass

    async def calculate_sla_deadlines(
        self,
        severity: str,
        created_at: Optional[datetime] = None,
    ) -> dict:
        """Calculate SLA deadlines based on severity."""
        if severity not in SLA_TARGETS:
            severity = "medium"

        targets = SLA_TARGETS[severity]
        created_at = created_at or datetime.now(timezone.utc)

        ack_deadline = created_at + timedelta(minutes=targets["ack_minutes"])
        investigation_deadline = created_at + timedelta(
            minutes=targets["investigation_minutes"]
        )

        return {
            "severity": severity,
            "ack_deadline": ack_deadline,
            "investigation_deadline": investigation_deadline,
            "ack_minutes": targets["ack_minutes"],
            "investigation_minutes": targets["investigation_minutes"],
        }

    async def calculate_sla_status(
        self,
        incident: dict,
        db: AsyncSession,
    ) -> dict:
        """Calculate SLA status for an incident."""
        severity = incident.get("severity", "medium")
        created_at = incident.get("event_time")
        ack_time = incident.get("ack_time")
        investigation_time = incident.get("investigation_time")

        targets = SLA_TARGETS.get(severity, SLA_TARGETS["medium"])
        ack_deadline = created_at + timedelta(minutes=targets["ack_minutes"])
        investigation_deadline = created_at + timedelta(
            minutes=targets["investigation_minutes"]
        )

        now = datetime.now(timezone.utc)

        # Calculate time remaining
        ack_remaining = (ack_deadline - now).total_seconds() / 60
        investigation_remaining = (
            investigation_deadline - now
        ).total_seconds() / 60

        # Check if acknowledged
        ack_met = (
            ack_time is not None and ack_time <= ack_deadline
        )
        # Check if investigation started
        investigation_met = (
            investigation_time is not None
            and investigation_time <= investigation_deadline
        )

        # Calculate SLA compliance
        ahl = (
            "met"
            if ack_time and ack_time <= ack_deadline
            else "breached"
            if ack_deadline < now
            else "pending"
        )
        inv_met = (
            "met"
            if investigation_time
            and investigation_time <= investigation_deadline
            else "breached"
            if investigation_deadline < now
            else "pending"
        )

        return {
            "severity": severity,
            "ack_deadline": ack_deadline,
            "investigation_deadline": investigation_deadline,
            "ack_minutes": targets["ack_minutes"],
            "investigation_minutes": targets["investigation_minutes"],
            "ack_time": ack_time,
            "investigation_time": investigation_time,
            "ack_met": ack_met,
            "investigation_met": investigation_met,
            "ack_remaining_minutes": max(0, ack_remaining),
            "investigation_remaining_minutes": max(0, investigation_remaining),
            "is_overdue": ack_deadline < now or investigation_deadline < now,
        }

    async def check_sla_breaches(
        self,
        db: AsyncSession,
    ) -> list:
        """Check all incidents for SLA breaches."""
        result = await db.execute(
            select(Incident).where(
                Incident.status.in_(
                    ["new", "assigned", "under_investigation", "escalated"]
                )
            )
        )
        incidents = result.scalars().all()

        breaches = []
        now = datetime.now(timezone.utc)

        for incident in incidents:
            targets = SLA_TARGETS.get(
                incident.severity, SLA_TARGETS["medium"]
            )
            ack_deadline = incident.created_at + timedelta(
                minutes=targets["ack_minutes"]
            )
            investigation_deadline = incident.created_at + timedelta(
                minutes=targets["investigation_minutes"]
            )

            if ack_deadline < now and not incident.acknowledged_at:
                breaches.append(
                    {
                        "incident_id": str(incident.id),
                        "incident_number": incident.incident_number,
                        "severity": incident.severity,
                        "type": "acknowledgment_breach",
                        "deadline": ack_deadline,
                        "overdue_minutes": (
                            now - ack_deadline
                        ).total_seconds()
                        / 60,
                    }
                )

            if investigation_deadline < now and not incident.investigation_started_at:
                breaches.append(
                    {
                        "incident_id": str(incident.id),
                        "incident_number": incident.incident_number,
                        "severity": incident.severity,
                        "type": "investigation_breach",
                        "deadline": investigation_deadline,
                        "overdue_minutes": (
                            now - investigation_deadline
                        ).total_seconds()
                        / 60,
                    }
                )

        return breaches

    async def check_escalations(
        self,
        db: AsyncSession,
    ) -> list:
        """Check for incidents that need escalation."""
        result = await db.execute(
            select(Incident).where(
                Incident.status.in_(["new", "assigned", "under_investigation"])
            )
        )
        incidents = result.scalars().all()

        escalations = []
        now = datetime.now(timezone.utc)

        for incident in incidents:
            targets = SLA_TARGETS.get(
                incident.severity, SLA_TARGETS["medium"]
            )
            ack_deadline = incident.created_at + timedelta(
                minutes=targets["ack_minutes"]
            )

            # If acknowledgment is overdue and no escalation has been triggered
            if ack_deadline < now and not incident.acknowledged_at:
                # Determine escalation level based on how overdue
                overdue_minutes = (now - ack_deadline).total_seconds() / 60

                if overdue_minutes > 60:  # More than 1 hour overdue
                    escalation_level = "manager"
                elif overdue_minutes > 30:  # More than 30 minutes overdue
                    escalation_level = "L3"
                elif overdue_minutes > 15:  # More than 15 minutes overdue
                    escalation_level = "L2"
                else:
                    escalation_level = "L1"

                escalations.append(
                    {
                        "incident_id": str(incident.id),
                        "incident_number": incident.incident_number,
                        "severity": incident.severity,
                        "escalation_level": escalation_level,
                        "reason": (
                            f"Acknowledgment overdue by {int(overdue_minutes)} minutes"
                        ),
                        "overdue_minutes": overdue_minutes,
                    }
                )

        return escalations

    async def calculate_sla_compliance(
        self,
        db: AsyncSession,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> dict:
        """Calculate SLA compliance metrics."""
        result = await db.execute(select(Incident))
        incidents = result.scalars().all()

        total = len(incidents)
        if total == 0:
            return {
                "total_incidents": 0,
                "ack_compliance_rate": 100.0,
                "investigation_compliance_rate": 100.0,
                "overall_compliance_rate": 100.0,
                "breached_count": 0,
            }

        ack_compliant = 0
        investigation_compliant = 0
        breached = 0

        now = datetime.now(timezone.utc)

        for incident in incidents:
            targets = SLA_TARGETS.get(
                incident.severity, SLA_TARGETS["medium"]
            )
            ack_deadline = incident.created_at + timedelta(
                minutes=targets["ack_minutes"]
            )
            investigation_deadline = incident.created_at + timedelta(
                minutes=targets["investigation_minutes"]
            )

            # Check acknowledgment compliance
            if (
                incident.acknowledged_at
                and incident.acknowledged_at <= ack_deadline
            ):
                ack_compliant += 1

            # Check investigation compliance
            if (
                incident.investigation_started_at
                and incident.investigation_started_at
                <= investigation_deadline
            ):
                investigation_compliant += 1

            # Check if breached
            if ack_deadline < now or investigation_deadline < now:
                breached += 1

        return {
            "total_incidents": total,
            "ack_compliance_rate": round(
                (ack_compliant / total) * 100, 2
            ),
            "investigation_compliance_rate": round(
                (investigation_compliant / total) * 100, 2
            ),
            "overall_compliance_rate": round(
                (
                    (ack_compliant + investigation_compliant)
                    / (2 * total)
                )
                * 100,
                2,
            ),
            "breached_count": breached,
            "compliant_count": total - breached,
        }


# Singleton instance
sla_service = SLAService()