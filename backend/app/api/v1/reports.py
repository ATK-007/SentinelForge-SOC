"""Report API routes."""

from fastapi import APIRouter

from app.api.router_factory import create_crud_router
from app.crud.base import CRUDBase
from app.models.report import Report
from app.schemas.report import (
    ReportCreate,
    ReportListResponse,
    ReportResponse,
    ReportUpdate,
)

router = APIRouter(prefix="/reports", tags=["reports"])

crud = CRUDBase(Report)

router = create_crud_router(
    prefix="/reports",
    tags=["reports"],
    model_name="Report",
    crud=crud,
    create_schema=ReportCreate,
    update_schema=ReportUpdate,
    response_schema=ReportResponse,
    list_response=ReportListResponse,
    search_fields=["report_type", "title"],
)
