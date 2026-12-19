"""Incident API routes."""

from fastapi import APIRouter

from app.api.router_factory import create_crud_router
from app.crud.base import CRUDBase
from app.models.incident import Incident
from app.schemas.incident import (
    IncidentCreate,
    IncidentListResponse,
    IncidentResponse,
    IncidentUpdate,
)

router = APIRouter(prefix="/incidents", tags=["incidents"])

crud = CRUDBase(Incident)

router = create_crud_router(
    prefix="/incidents",
    tags=["incidents"],
    model_name="Incident",
    crud=crud,
    create_schema=IncidentCreate,
    update_schema=IncidentUpdate,
    response_schema=IncidentResponse,
    list_response=IncidentListResponse,
    search_fields=["incident_number", "title", "status", "severity"],
)
