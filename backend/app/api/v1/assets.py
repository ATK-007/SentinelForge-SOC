"""Asset API routes."""

from fastapi import APIRouter

from app.api.router_factory import create_crud_router
from app.crud.base import CRUDBase
from app.models.asset import Asset
from app.schemas.asset import (
    AssetCreate,
    AssetListResponse,
    AssetResponse,
    AssetUpdate,
)

router = APIRouter(prefix="/assets", tags=["assets"])

crud = CRUDBase(Asset)

router = create_crud_router(
    prefix="/assets",
    tags=["assets"],
    model_name="Asset",
    crud=crud,
    create_schema=AssetCreate,
    update_schema=AssetUpdate,
    response_schema=AssetResponse,
    list_response=AssetListResponse,
    search_fields=["hostname", "ip_address", "owner"],
)
