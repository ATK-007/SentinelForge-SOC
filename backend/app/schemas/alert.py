"""Security alert schemas."""

from datetime import datetime
from typing import List, Optional
from uuid import UUID

from pydantic import Field

from app.schemas.base import BaseSchema, TimestampSchema


class AlertBase(BaseSchema):
    alert_id: str = Field(..., min_length=1, max_length=100)
    rule_id: str = Field(..., min_length=1, max_length=100)
    severity: str = Field(..., min_length=1, max_length=20)
    risk_score: Optional[int] = None
    status: str = Field("new", min_length=1, max_length=30)
    title: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    incident_id: Optional[UUID] = None
    simulated: bool = False


class AlertCreate(AlertBase):
    pass


class AlertUpdate(BaseSchema):
    severity: Optional[str] = Field(None, min_length=1, max_length=20)
    risk_score: Optional[int] = None
    status: Optional[str] = Field(None, min_length=1, max_length=30)
    title: Optional[str] = Field(None, min_length=1, max_length=255)
    description: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    incident_id: Optional[UUID] = None


class AlertResponse(TimestampSchema):
    id: UUID
    alert_id: str
    rule_id: str
    severity: str
    risk_score: Optional[int] = None
    status: str
    title: str
    description: Optional[str] = None
    mitre_technique_id: Optional[str] = None
    first_seen: datetime
    last_seen: datetime
    incident_id: Optional[UUID] = None
    simulated: bool

    model_config = {"from_attributes": True}


class AlertListResponse(BaseSchema):
    items: List[AlertResponse]
    total: int
