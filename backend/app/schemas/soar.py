"""SOAR playbook and execution schemas."""

from datetime import datetime
from typing import Any, List, Optional
from uuid import UUID

from pydantic import Field

from app.schemas.base import BaseSchema, TimestampSchema


class SoarPlaybookBase(BaseSchema):
    name: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    steps: Optional[list[dict[str, Any]]] = None
    enabled: bool = True
    requires_approval: bool = True


class SoarPlaybookCreate(SoarPlaybookBase):
    pass


class SoarPlaybookUpdate(BaseSchema):
    name: Optional[str] = Field(None, min_length=1, max_length=255)
    description: Optional[str] = None
    steps: Optional[list[dict[str, Any]]] = None
    enabled: Optional[bool] = None
    requires_approval: Optional[bool] = None


class SoarPlaybookResponse(TimestampSchema):
    id: UUID
    name: str
    description: Optional[str] = None
    steps: Optional[list[dict[str, Any]]] = None
    enabled: bool
    requires_approval: bool

    model_config = {"from_attributes": True}


class SoarPlaybookListResponse(BaseSchema):
    items: List[SoarPlaybookResponse]
    total: int


class SoarExecutionBase(BaseSchema):
    playbook_id: UUID
    incident_id: Optional[UUID] = None
    status: str = Field("pending", min_length=1, max_length=30)
    result: Optional[str] = None


class SoarExecutionCreate(SoarExecutionBase):
    pass


class SoarExecutionResponse(TimestampSchema):
    id: UUID
    playbook_id: UUID
    incident_id: Optional[UUID] = None
    status: str
    result: Optional[str] = None
    executed_at: datetime

    model_config = {"from_attributes": True}


class SoarExecutionListResponse(BaseSchema):
    items: List[SoarExecutionResponse]
    total: int


class ApprovalRequestBase(BaseSchema):
    incident_id: UUID
    action: str = Field(..., min_length=1, max_length=255)
    status: str = Field("pending", min_length=1, max_length=30)


class ApprovalRequestCreate(ApprovalRequestBase):
    pass


class ApprovalRequestResponse(TimestampSchema):
    id: UUID
    incident_id: UUID
    action: str
    approver_id: Optional[UUID] = None
    status: str
    requested_at: datetime
    decided_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class ApprovalDecision(BaseSchema):
    status: str = Field(..., min_length=1, max_length=30)  # approved or rejected


class ApprovalRequestListResponse(BaseSchema):
    items: List[ApprovalRequestResponse]
    total: int
