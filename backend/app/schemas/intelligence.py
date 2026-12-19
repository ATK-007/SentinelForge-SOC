"""Threat intelligence schemas."""

from datetime import datetime
from typing import List, Optional
from uuid import UUID

from pydantic import Field

from app.schemas.base import BaseSchema, TimestampSchema


class IndicatorBase(BaseSchema):
    indicator: str = Field(..., min_length=1, max_length=500)
    indicator_type: str = Field(..., min_length=1, max_length=30)
    source: str = Field(..., min_length=1, max_length=100)
    confidence: Optional[int] = Field(None, ge=0, le=100)
    score: Optional[int] = Field(None, ge=0, le=100)
    attribution: Optional[str] = None
    expires_at: Optional[datetime] = None


class IndicatorCreate(IndicatorBase):
    pass


class IndicatorUpdate(BaseSchema):
    indicator: Optional[str] = Field(None, min_length=1, max_length=500)
    indicator_type: Optional[str] = Field(None, min_length=1, max_length=30)
    source: Optional[str] = Field(None, min_length=1, max_length=100)
    confidence: Optional[int] = Field(None, ge=0, le=100)
    score: Optional[int] = Field(None, ge=0, le=100)
    attribution: Optional[str] = None
    expires_at: Optional[datetime] = None


class IndicatorResponse(TimestampSchema):
    id: UUID
    indicator: str
    indicator_type: str
    source: str
    confidence: Optional[int] = None
    score: Optional[int] = None
    attribution: Optional[str] = None
    expires_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class IndicatorListResponse(BaseSchema):
    items: List[IndicatorResponse]
    total: int
