"""Audit log API routes (read-only, auditor/admin only)."""

from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db_session, require_role
from app.crud.base import CRUDBase
from app.models.audit import AuditLog
from app.schemas.audit import AuditLogListResponse, AuditLogResponse

router = APIRouter(prefix="/audit-logs", tags=["audit"])

crud = CRUDBase(AuditLog)


@router.get(
    "",
    response_model=AuditLogListResponse,
    summary="List audit logs (auditor/admin only)",
    dependencies=[Depends(require_role(["Administrator", "Read-only Auditor"]))],
)
async def list_audit_logs(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    sort_by: Optional[str] = Query(None),
    sort_order: str = Query("asc"),
    search: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db_session),
):
    items, total = await crud.get_multi(
        db,
        page=page,
        page_size=page_size,
        sort_by=sort_by,
        sort_order=sort_order,
        search=search,
        search_fields=["action", "resource", "details"],
    )
    pages = (total + page_size - 1) // page_size if page_size else 0
    return AuditLogListResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get(
    "/{item_id}",
    response_model=AuditLogResponse,
    summary="Get audit log by ID",
    dependencies=[Depends(require_role(["Administrator", "Read-only Auditor"]))],
)
async def get_audit_log(item_id: str, db: AsyncSession = Depends(get_db_session)):
    try:
        uid = UUID(item_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid ID format")
    item = await crud.get(db, id=uid)
    if not item:
        raise HTTPException(status_code=404, detail="Audit log not found")
    return item
