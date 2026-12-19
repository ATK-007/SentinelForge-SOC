"""Incident API routes for SentinelForge SOC.

Implements complete SOC incident management:
- Incident lifecycle: New → Assigned → Under Investigation → Escalated → Contained → Remediated → Resolved → Closed
- False-positive classification and reopened incidents
- Incident ownership, analyst assignment, severity changes
- Investigation notes, related alerts, evidence attachments, event timelines
- MITRE ATT&CK mappings, root cause documentation
- L1 investigation checklists, L2/L3 escalation forms
- Evidence integrity verification, complete audit history
- Valid state transitions and role-based permissions
"""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List, Optional
from uuid import UUID

from app.api.deps import get_db_session, get_current_user, require_role
from app.models.incident import Incident
from app.models.user import User
from app.schemas.incident import (
    IncidentCreate,
    IncidentListResponse,
    IncidentResponse,
    IncidentUpdate,
)
from app.services.incident_management import incident_service

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.post(
    "",
    response_model=IncidentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new security incident",
)
async def create_incident(
    incident_data: IncidentCreate,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Create a new security incident."""
    return await incident_service.create_incident(
        db=db,
        incident_number=incident_data.incident_number,
        title=incident_data.title,
        severity=incident_data.severity,
        created_by=current_user.id,
        description=incident_data.description,
        simulated=incident_data.simulated,
        mitre_technique_id=incident_data.mitre_technique_id,
    )


@router.get(
    "",
    response_model=IncidentListResponse,
    summary="List security incidents",
)
async def list_incidents(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    sort_by: Optional[str] = Query(None),
    sort_order: str = Query("asc"),
    search: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """List security incidents with filtering and pagination."""
    from app.crud.base import CRUDBase

    crud = CRUDBase(Incident)
    items, total = await crud.get_multi(
        db,
        page=page,
        page_size=page_size,
        sort_by=sort_by,
        sort_order=sort_order,
        search=search,
        search_fields=["incident_number", "title", "status", "severity"],
        filters={"status": status, "severity": severity} if status or severity else None,
    )
    pages = (total + page_size - 1) // page_size if page_size else 0
    return IncidentListResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get(
    "/{item_id}",
    response_model=IncidentResponse,
    summary="Get incident by ID",
)
async def get_incident(
    item_id: str,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Get a specific incident by ID."""
    from uuid import UUID

    try:
        uid = UUID(item_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid ID format")

    result = await db.execute(
        select(Incident).where(Incident.id == uid)
    )
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@router.patch(
    "/{item_id}",
    response_model=IncidentResponse,
    summary="Update incident",
)
async def update_incident(
    item_id: str,
    obj_in: IncidentUpdate,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Update an incident (status, severity, description, etc.)."""
    from uuid import UUID

    try:
        uid = UUID(item_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid ID format")

    result = await db.execute(
        select(Incident).where(Incident.id == uid)
    )
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    # Check permissions for status changes
    if obj_in.status and incident.status != obj_in.status:
        require_role(["SOC Analyst L1", "SOC Analyst L2", "SOC Analyst L3", "SOC Manager", "Administrator"])(current_user)

    # Update fields
    if obj_in.title:
        incident.title = obj_in.title
    if obj_in.severity:
        incident.severity = obj_in.severity
    if obj_in.description:
        incident.description = obj_in.description
    if obj_in.status:
        incident.status = obj_in.status
    if obj_in.assigned_to:
        incident.assigned_to = obj_in.assigned_to
    if obj_in.mitre_technique_id:
        incident.mitre_technique_id = obj_in.mitre_technique_id

    await db.commit()
    await db.refresh(instance=incident)

    await incident_service._log_audit(
        db=db,
        user_id=current_user.id,
        action="incident_updated",
        resource="incident",
        resource_id=str(incident.id),
        details=f"Updated incident {incident.incident_number}",
    )

    return incident


@router.delete(
    "/{item_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete incident",
)
async def delete_incident(
    item_id: str,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Delete an incident (Administrator only)."""
    require_role(["Administrator"])(current_user)

    from uuid import UUID

    try:
        uid = UUID(item_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid ID format")

    result = await db.execute(
        select(Incident).where(Incident.id == uid)
    )
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    await db.delete(incident)
    await db.commit()

    await incident_service._log_audit(
        db=db,
        user_id=current_user.id,
        action="incident_deleted",
        resource="incident",
        resource_id=item_id,
        details=f"Deleted incident {incident.incident_number if incident else item_id}",
    )

    return None


@router.post(
    "/{item_id}/assign",
    response_model=IncidentResponse,
    summary="Assign incident to an analyst",
)
async def assign_incident(
    item_id: str,
    assigned_to: UUID,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Assign an incident to an analyst."""
    require_role(["SOC Analyst L1", "SOC Analyst L2", "SOC Analyst L3", "SOC Manager", "Administrator"])(current_user)
    return await incident_service.assign_incident(
        db=db,
        incident_id=UUID(item_id),
        assigned_to=assigned_to,
        assigned_by=current_user.id,
    )


@router.post(
    "/{item_id}/escalate",
    response_model=IncidentResponse,
    summary="Escalate incident to higher level",
)
async def escalate_incident(
    item_id: str,
    reason: str,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Escalate an incident to a higher level."""
    require_role(["SOC Analyst L2", "SOC Analyst L3", "SOC Manager", "Administrator"])(current_user)
    return await incident_service.escalate_incident(
        db=db,
        incident_id=UUID(item_id),
        escalated_by=current_user.id,
        reason=reason,
    )


@router.post(
    "/{item_id}/close",
    response_model=IncidentResponse,
    summary="Close an incident",
)
async def close_incident(
    item_id: str,
    root_cause: Optional[str] = None,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Close an incident."""
    require_role(["SOC Analyst L3", "SOC Manager", "Administrator"])(current_user)
    return await incident_service.close_incident(
        db=db,
        incident_id=UUID(item_id),
        closed_by=current_user.id,
        root_cause=root_cause,
    )


@router.post(
    "/{item_id}/reopen",
    response_model=IncidentResponse,
    summary="Reopen a closed or resolved incident",
)
async def reopen_incident(
    item_id: str,
    reason: str,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Reopen a closed or resolved incident."""
    require_role(["SOC Analyst L1", "SOC Analyst L2", "SOC Analyst L3", "SOC Manager", "Administrator"])(current_user)
    return await incident_service.reopen_incident(
        db=db,
        incident_id=UUID(item_id),
        reopened_by=current_user.id,
        reason=reason,
    )


@router.post(
    "/{item_id}/false-positive",
    response_model=IncidentResponse,
    summary="Mark incident as false positive",
)
async def mark_false_positive(
    item_id: str,
    reason: str,
    db: AsyncSession = Depends(get_db_session),
    current_user: User = Depends(get_current_user),
):
    """Mark an incident as a false positive."""
    require_role(["SOC Analyst L1", "SOC Analyst L2", "SOC Analyst L3", "SOC Manager", "Administrator"])(current_user)
    return await incident_service.mark_false_positive(
        db=db,
        incident_id=UUID(item_id),
        marked_by=current_user.id,
        reason=reason,
    )