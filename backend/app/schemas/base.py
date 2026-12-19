"""Base Pydantic schemas used across the API."""

from datetime import datetime
from typing import Generic, Optional, TypeVar
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class BaseSchema(BaseModel):
    """Base schema with ORM mode enabled."""

    model_config = ConfigDict(from_attributes=True)


class TimestampSchema(BaseSchema):
    """Schema with created_at/updated_at timestamps."""

    created_at: datetime
    updated_at: datetime


# --- Pagination ---

T = TypeVar("T")


class PaginationParams(BaseModel):
    """Pagination, sorting, and filtering parameters for list endpoints."""

    page: int = Field(1, ge=1, description="Page number (1-based)")
    page_size: int = Field(20, ge=1, le=100, description="Items per page")
    sort_by: Optional[str] = Field(None, description="Field to sort by")
    sort_order: str = Field("asc", description="Sort direction: asc or desc")
    search: Optional[str] = Field(None, description="Free-text search term")


class PaginatedResponse(BaseSchema, Generic[T]):
    """Generic paginated list response."""

    items: list[T]
    total: int
    page: int
    page_size: int
    pages: int


# --- Error ---

class ErrorDetail(BaseSchema):
    """A single error detail."""

    field: Optional[str] = None
    message: str


class ErrorResponse(BaseSchema):
    """Consistent API error response."""

    error: str = Field(..., description="Machine-readable error code")
    message: str = Field(..., description="Human-readable message")
    details: Optional[list[ErrorDetail]] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)


# --- Token ---

class Token(BaseSchema):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class TokenData(BaseSchema):
    user_id: Optional[UUID] = None
    refresh_token: Optional[str] = None


class LoginRequest(BaseSchema):
    email: str
    password: str


class RefreshRequest(BaseSchema):
    refresh_token: str
