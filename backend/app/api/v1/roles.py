"""Role API routes."""

from fastapi import APIRouter

from app.api.router_factory import create_crud_router
from app.crud.base import CRUDBase
from app.models.user import Role
from app.schemas.role import (
    RoleCreate,
    RoleListResponse,
    RoleResponse,
    RoleUpdate,
)

router = APIRouter(prefix="/roles", tags=["roles"])

crud = CRUDBase(Role)

router = create_crud_router(
    prefix="/roles",
    tags=["roles"],
    model_name="Role",
    crud=crud,
    create_schema=RoleCreate,
    update_schema=RoleUpdate,
    response_schema=RoleResponse,
    list_response=RoleListResponse,
    search_fields=["name", "description"],
)
