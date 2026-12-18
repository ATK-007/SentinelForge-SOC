"""SLA tracking API endpoints for SentinelForge.

Provides:
- SLA policy management (create, get, list, update, delete)
- SLA status tracking (get status, get all statuses)
- SLA escalation tracking
- SLA compliance reporting
"""

from typing import Optional, List

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.sla.engine import (
    sla_policy_manager,
    sla_engine,
    SLAPolicy,
    SLAStatus,
    DEFAULT_SLA_POLICIES,
    SLA_SEVERITIES,
)

router = APIRouter(prefix="/sla", tags=["sla"])


# ------------------------------------------------------------------
# SLA Policy management
# ------------------------------------------------------------------

@router.get(
    "/policies",
    summary="List all SLA policies",
)
async def list_sla_policies():
    """Get all SLA policies."""
    policies = sla_policy_manager.get_all_policies()
    return {
        "total": len(policies),
        "policies": [p.to_dict() for p in policies],
    }


@router.post(
    "/policies",
    summary="Create or update SLA policy",
    status_code=status.HTTP_201_CREATED,
)
async def create_sla_policy(
    severity: str,
    acknowledgment_minutes: int,
    investigation_target_minutes: int,
    is_active: bool = Query(default=True),
):
    """Create or update an SLA policy for a severity level."""
    policy = sla_policy_manager.create_or_update_policy(
        severity=severity,
        acknowledgment_minutes=acknowledgment_minutes,
        investigation_target_minutes=investigation_target_minutes,
        is_active=is_active,
    )
    return policy.to_dict()


@router.get(
    "/policies/{severity}",
    summary="Get SLA policy for a severity",
)
async def get_sla_policy(severity: str):
    """Get SLA policy for a specific severity."""
    policy = sla_policy_manager.get_policy(severity)
    if not policy:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No SLA policy for severity: {severity}",
        )
    return policy.to_dict()


@router.delete(
    "/policies/{severity}",
    summary="Delete SLA policy",
)
async def delete_sla_policy(severity: str):
    """Delete an SLA policy."""
    success = sla_policy_manager.delete_policy(severity)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No SLA policy for severity: {severity}",
        )
    return {"severity": severity, "deleted": True}


# ------------------------------------------------------------------
# SLA status tracking
# ------------------------------------------------------------------

@router.post(
    "/incidents/{incident_id}/start",
    summary="Start SLA tracking for an incident",
)
async def start_sla_tracking(
    incident_id: str,
    severity: str,
    created_at: Optional[str] = Query(default=None),
):
    """Start SLA tracking for an incident."""
    from datetime import datetime

    created_at_dt = None
    if created_at:
        try:
            created_at_dt = datetime.fromisoformat(created_at)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid created_at format. Use ISO 8601.",
            )

    status = sla_engine.start_sla_tracking(
        incident_id=incident_id,
        severity=severity,
        event_time=created_at_dt,
    )
    return status.to_dict()


@router.get(
    "/incidents/{incident_id}",
    summary="Get SLA status for an incident",
)
async def get_sla_status(incident_id: str):
    """Get SLA status for an incident."""
    status = sla_engine.get_status(incident_id)
    if not status:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No SLA tracking for incident: {incident_id}",
        )
    return status.to_dict()


@router.get(
    "/incidents",
    summary="Get all SLA statuses",
)
async def get_all_sla_statuses():
    """Get SLA status for all tracked incidents."""
    statuses = sla_engine.get_all_statuses()
    return {
        "total": len(statuses),
        "statuses": [s.to_dict() for s in statuses],
    }


@router.get(
    "/overdue",
    summary="Get overdue SLA incidents",
)
async def get_overdue_incidents():
    """Get all incidents with overdue SLAs."""
    overdue = sla_engine.get_overdue_incidents()
    return {
        "total": len(overdue),
        "overdue": [s.to_dict() for s in overdue],
    }


@router.post(
    "/incidents/{incident_id}/acknowledge",
    summary="Acknowledge an incident",
)
async def acknowledge_incident(
    incident_id: str,
    acknowledged_by: str,
):
    """Acknowledge an incident (start SLA acknowledgment tracking)."""
    status = sla_engine.acknowledge_incident(incident_id, acknowledged_by)
    if not status:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No SLA tracking for incident: {incident_id}",
        )
    return status.to_dict()


@router.post(
    "/incidents/{incident_id}/investigate",
    summary="Start investigation for an incident",
)
async def start_investigation(
    incident_id: str,
    started_by: str,
):
    """Start investigation for an incident."""
    status = sla_engine.start_investigation(incident_id, started_by)
    if not status:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No SLA tracking for incident: {incident_id}",
        )
    return status.to_dict()


# ------------------------------------------------------------------
# SLA configuration reference
# ------------------------------------------------------------------

@router.get(
    "/default-policies",
    summary="Get default SLA policies",
)
async def get_default_sla_policies():
    """Get default SLA policy targets."""
    return {
        "policies": DEFAULT_SLA_POLICIES,
        "severities": SLA_SEVERITIES,
        "description": "Demonstration targets - not universal industry standards",
    }