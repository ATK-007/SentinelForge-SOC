"""Incident schemas."""

from datetime import datetime
from typing import List, Optional
from uuid import UUID

from pydantic import Field

from app.schemas.base import BaseSchema, TimestampSchema


class IncidentBase(BaseSchema):
    incident_number: str = Field(..., min_length=1, max_length=50)
    title: str = Field(..., min_length=1, max_length=255)
    status: str = Field("new", min_length=1, max_length=40)
    severity: str = Field(..., min_length=1, max_length=20)
    assigned_to: Optional[UUID] = None
    description: Optional[str] = None
    root_cause: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    simulated: bool = False


class IncidentCreate(IncidentBase):
    pass


class IncidentUpdate(BaseSchema):
    title: Optional[str] = Field(None, min_length=1, max_length=255)
    status: Optional[str] = Field(None, min_length=1, max_length=40)
    severity: Optional[str] = Field(None, min_length=1, max_length=20)
    assigned_to: Optional[UUID] = None
    description: Optional[str] = None
    root_cause: Optional[str] = None
    mitre_technique_id: Optional[str] = None


class IncidentResponse(TimestampSchema):
    id: UUID
    incident_number: str
    title: str
    status: str
    severity: str
    assigned_to: Optional[UUID] = None
    description: Optional[str] = None
    root_cause: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    closed_at: Optional[datetime] = None
    simulated: bool

    model_config = {"from_attributes": True}


class IncidentListResponse(BaseSchema):
    items: List[IncidentResponse]
    total: int
