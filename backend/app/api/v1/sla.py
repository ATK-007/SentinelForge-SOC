"""SLA policy API routes."""

from fastapi import APIRouter

from app.api.router_factory import create_crud_router
from app.crud.base import CRUDBase
from app.models.sla import SlaPolicy
from app.schemas.sla import (
    SlaPolicyCreate,
    SlaPolicyListResponse,
    SlaPolicyResponse,
    SlaPolicyUpdate,
)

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
