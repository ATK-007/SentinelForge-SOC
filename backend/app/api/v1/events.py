"""Security event API routes."""

from fastapi import APIRouter

from app.api.router_factory import create_crud_router
from app.crud.base import CRUDBase
from app.models.event import SecurityEvent
from app.schemas.event import (
    EventCreate,
    EventListResponse,
    EventResponse,
    EventUpdate,
)

router = APIRouter(prefix="/events", tags=["events"])

crud = CRUDBase(SecurityEvent)

router = create_crud_router(
    prefix="/events",
    tags=["events"],
    model_name="Event",
    crud=crud,
    create_schema=EventCreate,
    update_schema=EventUpdate,
    response_schema=EventResponse,
    list_response=EventListResponse,
    search_fields=["event_id", "source", "category", "severity"],
)
