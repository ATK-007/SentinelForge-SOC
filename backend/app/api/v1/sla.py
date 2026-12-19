"""SLA policy and tracking API routes.

Supports SLA policy management, SLA tracking, and escalation management.

SLA Targets:
- P1 Critical: acknowledgment within 5 minutes, investigation target 30 minutes
- P2 High: acknowledgment within 15 minutes, investigation target 1 hour
- P3 Medium: acknowledgment within 30 minutes, investigation target 4 hours
- P4 Low: acknowledgment within 1 hour, investigation target 24 hours
"""

from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db_session, get_current_user
from app.api.router_factory import create_crud_router
from app.crud.base import CRUDBase
from app.models.sla import SlaPolicy
from app.models.incident import Incident
from app.schemas.sla import (
    SlaPolicyCreate,
    SlaPolicyListResponse,
    SlaPolicyResponse,
    SlaPolicyUpdate,
)
from app.services.sla import sla_service

router = APIRouter(prefix="/sla", tags=["sla"])

crud = CRUDBase(SlaPolicy)

router = create_crud_router(
    prefix="/sla",
    tags=["sla"],
    model_name="SlaPolicy",
    crud=crud,
    create_schema=SlaPolicyCreate,
    update_schema=SlaPolicyUpdate,
    response_schema=SlaPolicyResponse,
    list_response=SlaPolicyListResponse,
    search_fields=["severity"],
)


@router.post(
    "/calculate",
    response_model=dict,
    summary="Calculate SLA targets for a severity level",
)
async def calculate_sla(
    severity: str,
    event_time: Optional[str] = None,
):
    """Calculate SLA deadlines for a given severity level."""
    event_time_dt = None
    if event_time:
        try:
            event_time_dt = datetime.fromisoformat(event_time.replace("Z", "+00:00"))
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid event_time format")

    return await sla_service.calculate_sla_deadlines(severity, event_time_dt)


@router.get(
    "/health",
    response_model=dict,
    summary="Get SLA health status for all incidents",
)
async def sla_health(
    db: AsyncSession = Depends(get_db_session),
):
    """Get SLA health status for all active incidents."""
    return await sla_service.check_sla_breaches(db)


@router.get(
    "/metrics",
    response_model=dict,
    summary="Get SLA compliance metrics",
)
async def sla_metrics(
    db: AsyncSession = Depends(get_db_session),
    start_date: Optional[str] = Query(None),
    end_date: Optional[str] = Query(None),
):
    """Get SLA compliance metrics."""
    start_dt = None
    end_dt = None
    if start_date:
        try:
            start_dt = datetime.fromisoformat(start_date.replace("Z", "+00:00"))
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid start_date format")
    if end_date:
        try:
            end_dt = datetime.fromisoformat(end_date.replace("Z", "+00:00"))
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid end_date format")

    return await sla_service.calculate_sla_compliance(db, start_dt, end_dt)


@router.post(
    "/escalations/check",
    response_model=dict,
    summary="Check for SLA escalations",
)
async def check_escalations(
    db: AsyncSession = Depends(get_db_session),
):
    """Check for SLA escalations that need to be triggered."""
    return await sla_service.check_escalations(db)