"""Incident management API endpoints for SentinelForge.

Provides:
- POST /api/v1/incidents — create incident
- GET /api/v1/incidents — list incidents with filtering
- GET /api/v1/incidents/{incident_id} — get incident details
- PATCH /api/v1/incidents/{incident_id} — update incident
- POST /api/v1/incidents/{incident_id}/transition — transition incident state
- POST /api/v1/incidents/{incident_id}/timeline — add timeline entry
- GET /api/v1/incidents/{incident_id}/timeline — get timeline
- POST /api/v1/incidents/{incident_id}/notes — add analyst note
- GET /api/v1/incidents/{incident_id}/notes — get analyst notes
- POST /api/v1/incidents/{incident_id}/escalations — add escalation
- GET /api/v1/incidents/{incident_id}/escalations — get escalations
- GET /api/v1/incidents/stats — incident statistics
"""

from typing import Optional, List

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.incidents.engine import (
    incident_manager,
    Incident,
    InvestigationTimelineEntry,
    AnalystNote,
    EscalationRecord,
    INCIDENT_STATUSES,
    INCIDENT_SEVERITIES,
)

router = APIRouter(prefix="/incidents", tags=["incidents"])


# ------------------------------------------------------------------
# Incident CRUD
# ------------------------------------------------------------------

@router.post(
    "",
    summary="Create a new incident",
    status_code=status.HTTP_201_CREATED,
)
async def create_incident(
    incident_id: str,
    title: str,
    description: str,
    severity: str,
    assigned_to_id: Optional[str] = Query(default=None),
    assigned_to_name: Optional[str] = Query(default=None),
    assigned_by_id: Optional[str] = Query(default=None),
    sla_policy_id: Optional[str] = Query(default=None),
    mitre_techniques: Optional[str] = Query(default=None),
):
    """Create a new SOC incident."""
    if incident_manager.get_incident(incident_id):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Incident {incident_id} already exists",
        )

    mitre_list = mitre_techniques.split(",") if mitre_techniques else []

    incident = incident_manager.create_incident(
        incident_id=incident_id,
        title=title,
        description=description,
        severity=severity,
        assigned_to_id=assigned_to_id,
        assigned_to_name=assigned_to_name,
        assigned_by_id=assigned_by_id,
        sla_policy_id=sla_policy_id,
        mitre_techniques=mitre_techniques if mitre_techniques else None,
    )

    return incident.to_dict()


@router.get(
    "",
    summary="List incidents with filtering",
)
async def list_incidents(
    severity: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    assigned_to_id: Optional[str] = Query(default=None),
    is_false_positive: Optional[bool] = Query(default=None),
):
    """List incidents with optional filtering by severity, status, assignee."""
    incidents = incident_manager.list_incidents(
        severity=severity,
        status=status,
        assigned_to_id=assigned_to_id,
        is_false_positive=is_false_positive,
    )
    return {
        "total": len(incidents),
        "incidents": [inc.to_dict() for inc in incidents],
    }


@router.get(
    "/{incident_id}",
    summary="Get incident details",
)
async def get_incident(incident_id: str):
    """Get a specific incident by ID."""
    incident = incident_manager.get_incident(incident_id)
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found",
        )
    return incident.to_dict()


@router.patch(
    "/{incident_id}",
    summary="Update incident fields",
)
async def update_incident(
    incident_id: str,
    title: Optional[str] = Query(default=None),
    description: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    assigned_to_id: Optional[str] = Query(default=None),
    assigned_to_name: Optional[str] = Query(default=None),
    assigned_by_id: Optional[str] = Query(default=None),
    sla_policy_id: Optional[str] = Query(default=None),
    root_cause: Optional[str] = Query(default=None),
    is_false_positive: Optional[bool] = Query(default=None),
    mitre_techniques: Optional[str] = Query(default=None),
):
    """Update incident fields. Only provided fields will be updated."""
    incident = incident_manager.get_incident(incident_id)
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found",
        )

    kwargs = {}
    if title is not None:
        kwargs["title"] = title
    if description is not None:
        kwargs["description"] = description
    if severity is not None:
        kwargs["severity"] = severity
    if status is not None:
        kwargs["status"] = status
    if assigned_to_id is not None:
        kwargs["assigned_to_id"] = assigned_to_id
    if assigned_to_name is not None:
        kwargs["assigned_to_name"] = assigned_to_name
    if assigned_by_id is not None:
        kwargs["assigned_by_id"] = assigned_by_id
    if sla_policy_id is not None:
        kwargs["sla_policy_id"] = sla_policy_id
    if root_cause is not None:
        kwargs["root_cause"] = root_cause
    if is_false_positive is not None:
        kwargs["is_false_positive"] = is_false_positive
    if mitre_techniques is not None:
        kwargs["mitre_techniques"] = mitre_techniques.split(",")

    updated = incident_manager.update_incident(incident_id, **kwargs)
    if not updated:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to update incident",
        )
    return updated.to_dict()


@router.post(
    "/{incident_id}/transition",
    summary="Transition incident state",
)
async def transition_incident(
    incident_id: str,
    new_status: str,
    assigned_by_id: Optional[str] = Query(default=None),
):
    """Transition an incident to a new status with validation."""
    incident = incident_manager.get_incident(incident_id)
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found",
        )

    updated = incident_manager.transition_incident(incident_id, new_status, assigned_by_id)
    if not updated:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid transition from {incident.status} to {new_status}. Valid: {list(INCIDENT_STATUSES)}",
        )
    return updated.to_dict()


@router.post(
    "/{incident_id}/timeline",
    summary="Add timeline entry to incident",
)
async def add_timeline_entry(
    incident_id: str,
    event_time: str,
    title: str,
    description: str,
    event_type: str,
    source: Optional[str] = Query(default=None),
    created_by_id: Optional[str] = Query(default=None),
):
    """Add a timeline entry to an incident investigation."""
    from datetime import datetime

    incident = incident_manager.get_incident(incident_id)
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found",
        )

    try:
        event_dt = datetime.fromisoformat(event_time)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid event_time format. Use ISO 8601.",
        )

    entry = incident_manager.add_timeline_entry(
        incident_id=incident_id,
        event_time=event_dt,
        title=title,
        description=description,
        event_type=event_type,
        source=source,
        created_by_id=created_by_id,
    )
    if not entry:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to add timeline entry",
        )
    return entry.to_dict()


@router.get(
    "/{incident_id}/timeline",
    summary="Get investigation timeline",
)
async def get_timeline(incident_id: str):
    """Get investigation timeline entries for an incident."""
    incident = incident_manager.get_incident(incident_id)
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found",
        )

    timeline = incident_manager.get_timeline(incident_id)
    return {
        "incident_id": incident_id,
        "total": len(timeline),
        "timeline": [t.to_dict() for t in timeline],
    }


@router.post(
    "/{incident_id}/notes",
    summary="Add analyst note to incident",
)
async def add_analyst_note(
    incident_id: str,
    author_id: str,
    author_name: str,
    content: str,
    is_private: bool = Query(default=False),
):
    """Add an analyst note to an incident investigation."""
    incident = incident_manager.get_incident(incident_id)
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found",
        )

    note = incident_manager.add_analyst_note(
        incident_id=incident_id,
        author_id=author_id,
        author_name=author_name,
        content=content,
        is_private=is_private,
    )
    if not note:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to add analyst note",
        )
    return note.to_dict()


@router.get(
    "/{incident_id}/notes",
    summary="Get analyst notes for incident",
)
async def get_analyst_notes(incident_id: str):
    """Get all analyst notes for an incident."""
    incident = incident_manager.get_incident(incident_id)
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found",
        )

    notes = incident_manager.get_notes(incident_id)
    return {
        "incident_id": incident_id,
        "total": len(notes),
        "notes": [n.to_dict() for n in notes],
    }


@router.post(
    "/{incident_id}/escalations",
    summary="Add escalation to incident",
)
async def add_escalation(
    incident_id: str,
    sla_policy_id: str,
    escalation_level: int,
    escalated_to_id: Optional[str] = Query(default=None),
    escalated_to_name: Optional[str] = Query(default=None),
    reason: str = "",
):
    """Add an escalation record to an incident."""
    incident = incident_manager.get_incident(incident_id)
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found",
        )

    escalation = incident_manager.add_escalation(
        incident_id=incident_id,
        sla_policy_id=sla_policy_id,
        escalation_level=escalation_level,
        escalated_to_id=escalated_to_id,
        escalated_to_name=escalated_to_name,
        reason=reason,
    )
    if not escalation:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to add escalation",
        )
    return escalation.to_dict()


@router.get(
    "/{incident_id}/escalations",
    summary="Get escalations for incident",
)
async def get_escalations(incident_id: str):
    """Get all escalation records for an incident."""
    incident = incident_manager.get_incident(incident_id)
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found",
        )

    escalations = incident_manager.get_escalations(incident_id)
    return {
        "incident_id": incident_id,
        "total": len(escalations),
        "escalations": [e.to_dict() for e in escalations],
    }


@router.get(
    "/stats",
    summary="Get incident statistics",
)
async def get_incident_statistics():
    """Get overall incident statistics."""
    stats = incident_manager.get_incident_statistics()
    return stats


@router.get(
    "/statuses",
    summary="Get valid incident statuses",
)
async def get_incident_statuses():
    """Get list of valid incident statuses."""
    from app.incidents.engine import INCIDENT_STATUSES
    return {"statuses": INCIDENT_STATUSES}


@router.get(
    "/severities",
    summary="Get valid incident severities",
)
async def get_incident_severities():
    """Get list of valid incident severities."""
    from app.incidents.engine import INCIDENT_SEVERITIES
    return {"severities": INCIDENT_SEVERITIES}