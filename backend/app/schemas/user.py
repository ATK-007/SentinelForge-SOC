"""User schemas."""

from typing import List, Optional
from uuid import UUID

from pydantic import Field

from app.schemas.base import BaseSchema, TimestampSchema


class UserBase(BaseSchema):
    email: str
    username: str = Field(..., min_length=1, max_length=100)
    full_name: Optional[str] = None
    role_id: Optional[UUID] = None
    is_active: bool = True
    is_superuser: bool = False


class UserCreate(UserBase):
    password: str = Field(..., min_length=8)


class UserUpdate(BaseSchema):
    email: Optional[str] = None
    username: Optional[str] = Field(None, min_length=1, max_length=100)
    full_name: Optional[str] = None
    role_id: Optional[UUID] = None
    is_active: Optional[bool] = None
    is_superuser: Optional[bool] = None


class UserResponse(TimestampSchema):
    id: UUID
    email: str
    username: str
    full_name: Optional[str] = None
    role_id: Optional[UUID] = None
    is_active: bool
    is_superuser: bool
    last_login: Optional[str] = None

    model_config = {"from_attributes": True}


class UserListResponse(BaseSchema):
    items: List[UserResponse]
    total: int
