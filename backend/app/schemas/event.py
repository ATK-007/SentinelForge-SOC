"""Security event schemas."""

from datetime import datetime
from typing import Any, List, Optional
from uuid import UUID

from pydantic import Field

from app.schemas.base import BaseSchema, TimestampSchema


class EventBase(BaseSchema):
    event_id: str = Field(..., min_length=1, max_length=255)
    event_time: datetime
    source: str = Field(..., min_length=1, max_length=50)
    source_connector: Optional[str] = None
    category: Optional[str] = None
    severity: Optional[str] = None
    severity_score: Optional[int] = None
    data: Optional[dict[str, Any]] = None
    asset_id: Optional[UUID] = None
    raw_reference: Optional[str] = None
    simulated: bool = False


class EventCreate(EventBase):
    pass


class EventUpdate(BaseSchema):
    event_id: Optional[str] = Field(None, min_length=1, max_length=255)
    event_time: Optional[datetime] = None
    source: Optional[str] = Field(None, min_length=1, max_length=50)
    source_connector: Optional[str] = None
    category: Optional[str] = None
    severity: Optional[str] = None
    severity_score: Optional[int] = None
    data: Optional[dict[str, Any]] = None
    asset_id: Optional[UUID] = None
    raw_reference: Optional[str] = None
    simulated: Optional[bool] = None


class EventResponse(TimestampSchema):
    id: UUID
    event_id: str
    event_time: datetime
    ingest_time: datetime
    source: str
    source_connector: Optional[str] = None
    category: Optional[str] = None
    severity: Optional[str] = None
    severity_score: Optional[int] = None
    data: Optional[dict[str, Any]] = None
    asset_id: Optional[UUID] = None
    raw_reference: Optional[str] = None
    simulated: bool

    model_config = {"from_attributes": True}


class EventListResponse(BaseSchema):
    items: List[EventResponse]
    total: int


class EventIngestRequest(BaseSchema):
    events: list[EventCreate]
