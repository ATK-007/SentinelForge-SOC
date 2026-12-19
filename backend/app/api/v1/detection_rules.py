"""Detection rule API routes."""

from fastapi import APIRouter

from app.api.router_factory import create_crud_router
from app.crud.base import CRUDBase
from app.models.detection import DetectionRule
from app.schemas.detection import (
    DetectionRuleCreate,
    DetectionRuleListResponse,
    DetectionRuleResponse,
    DetectionRuleUpdate,
)

router = APIRouter(prefix="/detection-rules", tags=["detection-rules"])

crud = CRUDBase(DetectionRule)

router = create_crud_router(
    prefix="/detection-rules",
    tags=["detection-rules"],
    model_name="DetectionRule",
    crud=crud,
    create_schema=DetectionRuleCreate,
    update_schema=DetectionRuleUpdate,
    response_schema=DetectionRuleResponse,
    list_response=DetectionRuleListResponse,
    search_fields=["rule_id", "name", "description", "severity", "rule_type"],
)
