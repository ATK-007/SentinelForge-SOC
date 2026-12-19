"""SLA policy schemas."""

from typing import List, Optional
from uuid import UUID

from pydantic import Field

from app.schemas.base import BaseSchema, TimestampSchema


class SlaPolicyBase(BaseSchema):
    severity: str = Field(..., min_length=1, max_length=20)
    ack_minutes: int = Field(..., ge=0)
    investigation_minutes: int = Field(..., ge=0)


class SlaPolicyCreate(SlaPolicyBase):
    pass


class SlaPolicyUpdate(BaseSchema):
    ack_minutes: Optional[int] = Field(None, ge=0)
    investigation_minutes: Optional[int] = Field(None, ge=0)


class SlaPolicyResponse(TimestampSchema):
    id: UUID
    severity: str
    ack_minutes: int
    investigation_minutes: int

    model_config = {"from_attributes": True}


class SlaPolicyListResponse(BaseSchema):
    items: List[SlaPolicyResponse]
    total: int
