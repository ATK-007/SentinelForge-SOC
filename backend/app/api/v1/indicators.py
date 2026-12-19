"""Threat intelligence indicator API routes."""

from fastapi import APIRouter

from app.api.router_factory import create_crud_router
from app.crud.base import CRUDBase
from app.models.intelligence import ThreatIndicator
from app.schemas.intelligence import (
    IndicatorCreate,
    IndicatorListResponse,
    IndicatorResponse,
    IndicatorUpdate,
)

router = APIRouter(prefix="/indicators", tags=["indicators"])

crud = CRUDBase(ThreatIndicator)

router = create_crud_router(
    prefix="/indicators",
    tags=["indicators"],
    model_name="Indicator",
    crud=crud,
    create_schema=IndicatorCreate,
    update_schema=IndicatorUpdate,
    response_schema=IndicatorResponse,
    list_response=IndicatorListResponse,
    search_fields=["indicator", "indicator_type", "source"],
)
