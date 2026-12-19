"""Connector health API routes."""

from fastapi import APIRouter

from app.api.router_factory import create_crud_router
from app.crud.base import CRUDBase
from app.models.connector import ConnectorHealth
from app.schemas.connector import (
    ConnectorHealthCreate,
    ConnectorHealthListResponse,
    ConnectorHealthResponse,
    ConnectorHealthUpdate,
)

router = APIRouter(prefix="/connectors", tags=["connectors"])

crud = CRUDBase(ConnectorHealth)

router = create_crud_router(
    prefix="/connectors",
    tags=["connectors"],
    model_name="ConnectorHealth",
    crud=crud,
    create_schema=ConnectorHealthCreate,
    update_schema=ConnectorHealthUpdate,
    response_schema=ConnectorHealthResponse,
    list_response=ConnectorHealthListResponse,
    search_fields=["connector", "status"],
)
