"""Asset and endpoint schemas."""

from datetime import datetime
from typing import List, Optional
from uuid import UUID

from pydantic import Field

from app.schemas.base import BaseSchema, TimestampSchema


class AssetBase(BaseSchema):
    hostname: str = Field(..., min_length=1, max_length=255)
    ip_address: Optional[str] = None
    os: Optional[str] = None
    asset_type: Optional[str] = None
    criticality: Optional[str] = None
    owner: Optional[str] = None
    is_active: bool = True


class AssetCreate(AssetBase):
    pass


class AssetUpdate(BaseSchema):
    hostname: Optional[str] = Field(None, min_length=1, max_length=255)
    ip_address: Optional[str] = None
    os: Optional[str] = None
    asset_type: Optional[str] = None
    criticality: Optional[str] = None
    owner: Optional[str] = None
    is_active: Optional[bool] = None


class AssetResponse(TimestampSchema):
    id: UUID
    hostname: str
    ip_address: Optional[str] = None
    os: Optional[str] = None
    asset_type: Optional[str] = None
    criticality: Optional[str] = None
    owner: Optional[str] = None
    last_seen: Optional[datetime] = None
    is_active: bool

    model_config = {"from_attributes": True}


class AssetListResponse(BaseSchema):
    items: List[AssetResponse]
    total: int


class EndpointBase(BaseSchema):
    agent_id: str = Field(..., min_length=1, max_length=255)
    hostname: str = Field(..., min_length=1, max_length=255)
    os: Optional[str] = None
    agent_version: Optional[str] = None
    health_status: Optional[str] = None
    is_active: bool = True


class EndpointCreate(EndpointBase):
    pass


class EndpointResponse(TimestampSchema):
    id: UUID
    agent_id: str
    hostname: str
    os: Optional[str] = None
    agent_version: Optional[str] = None
    health_status: Optional[str] = None
    last_seen: Optional[datetime] = None
    is_active: bool

    model_config = {"from_attributes": True}
