"""Security alert API routes."""

from fastapi import APIRouter

from app.api.router_factory import create_crud_router
from app.crud.base import CRUDBase
from app.models.alert import SecurityAlert
from app.schemas.alert import (
    AlertCreate,
    AlertListResponse,
    AlertResponse,
    AlertUpdate,
)

router = APIRouter(prefix="/alerts", tags=["alerts"])

crud = CRUDBase(SecurityAlert)

router = create_crud_router(
    prefix="/alerts",
    tags=["alerts"],
    model_name="Alert",
    crud=crud,
    create_schema=AlertCreate,
    update_schema=AlertUpdate,
    response_schema=AlertResponse,
    list_response=AlertListResponse,
    search_fields=["alert_id", "rule_id", "severity", "status", "title"],
)
