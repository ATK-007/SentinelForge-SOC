"""User API routes."""

from fastapi import APIRouter

from app.api.router_factory import create_crud_router
from app.crud.base import CRUDBase
from app.models.user import User
from app.schemas.user import (
    UserCreate,
    UserListResponse,
    UserResponse,
    UserUpdate,
)

router = APIRouter(prefix="/users", tags=["users"])

crud = CRUDBase(User)

router = create_crud_router(
    prefix="/users",
    tags=["users"],
    model_name="User",
    crud=crud,
    create_schema=UserCreate,
    update_schema=UserUpdate,
    response_schema=UserResponse,
    list_response=UserListResponse,
    search_fields=["email", "username", "full_name"],
)
