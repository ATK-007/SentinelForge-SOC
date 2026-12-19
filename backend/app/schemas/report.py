"""Report schemas."""

from datetime import datetime
from typing import List, Optional
from uuid import UUID

from pydantic import Field

from app.schemas.base import BaseSchema, TimestampSchema


class ReportBase(BaseSchema):
    report_type: str = Field(..., min_length=1, max_length=50)
    title: str = Field(..., min_length=1, max_length=255)
    generated_by: Optional[UUID] = None
    format: str = Field("json", min_length=1, max_length=20)
    file_path: Optional[str] = None


class ReportCreate(ReportBase):
    pass


class ReportUpdate(BaseSchema):
    report_type: Optional[str] = Field(None, min_length=1, max_length=50)
    title: Optional[str] = Field(None, min_length=1, max_length=255)
    generated_by: Optional[UUID] = None
    format: Optional[str] = Field(None, min_length=1, max_length=20)
    file_path: Optional[str] = None


class ReportResponse(TimestampSchema):
    id: UUID
    report_type: str
    title: str
    generated_by: Optional[UUID] = None
    format: str
    file_path: Optional[str] = None
    generated_at: datetime

    model_config = {"from_attributes": True}


class ReportListResponse(BaseSchema):
    items: List[ReportResponse]
    total: int
