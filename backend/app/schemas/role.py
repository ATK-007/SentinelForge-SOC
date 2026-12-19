"""Role schemas."""

from typing import List, Optional
from uuid import UUID

from pydantic import Field

from app.schemas.base import BaseSchema, TimestampSchema


class RoleBase(BaseSchema):
    name: str = Field(..., min_length=1, max_length=50)
    description: Optional[str] = None
    permissions: Optional[str] = None


class RoleCreate(RoleBase):
    pass


class RoleUpdate(BaseSchema):
    name: Optional[str] = Field(None, min_length=1, max_length=50)
    description: Optional[str] = None
    permissions: Optional[str] = None


class RoleResponse(TimestampSchema):
    id: UUID
    name: str
    description: Optional[str] = None
    permissions: Optional[str] = None

    model_config = {"from_attributes": True}


class RoleListResponse(BaseSchema):
    items: List[RoleResponse]
    total: int
