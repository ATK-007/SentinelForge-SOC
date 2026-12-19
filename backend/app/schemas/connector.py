"""Connector health schemas."""

from datetime import datetime
from typing import List, Optional
from uuid import UUID

from pydantic import Field

from app.schemas.base import BaseSchema, TimestampSchema


class ConnectorHealthBase(BaseSchema):
    connector: str = Field(..., min_length=1, max_length=100)
    status: str = Field(..., min_length=1, max_length=30)
    last_sync: Optional[datetime] = None
    error_message: Optional[str] = None


class ConnectorHealthCreate(ConnectorHealthBase):
    pass


class ConnectorHealthUpdate(BaseSchema):
    status: Optional[str] = Field(None, min_length=1, max_length=30)
    last_sync: Optional[datetime] = None
    error_message: Optional[str] = None


class ConnectorHealthResponse(TimestampSchema):
    id: UUID
    connector: str
    status: str
    last_sync: Optional[datetime] = None
    error_message: Optional[str] = None

    model_config = {"from_attributes": True}


class ConnectorHealthListResponse(BaseSchema):
    items: List[ConnectorHealthResponse]
    total: int
