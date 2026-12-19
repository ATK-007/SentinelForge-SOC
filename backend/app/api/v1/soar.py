"""SOAR playbook API routes."""

from fastapi import APIRouter

from app.api.router_factory import create_crud_router
from app.crud.base import CRUDBase
from app.models.soar import SoarPlaybook
from app.schemas.soar import (
    SoarPlaybookCreate,
    SoarPlaybookListResponse,
    SoarPlaybookResponse,
    SoarPlaybookUpdate,
)

router = APIRouter(prefix="/soar/playbooks", tags=["soar"])

crud = CRUDBase(SoarPlaybook)

router = create_crud_router(
    prefix="/soar/playbooks",
    tags=["soar"],
    model_name="SoarPlaybook",
    crud=crud,
    create_schema=SoarPlaybookCreate,
    update_schema=SoarPlaybookUpdate,
    response_schema=SoarPlaybookResponse,
    list_response=SoarPlaybookListResponse,
    search_fields=["name", "description"],
)
