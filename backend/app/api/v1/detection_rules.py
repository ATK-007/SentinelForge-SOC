"""Detection rule API routes."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import List, Optional

from app.api.deps import get_db_session
from app.crud.base import CRUDBase
from app.models.detection import DetectionRule, DetectionExecution
from app.schemas.detection import (
    DetectionRuleCreate,
    DetectionRuleListResponse,
    DetectionRuleResponse,
    DetectionRuleUpdate,
)
from app.services.detection_engine import DetectionEngine

router = APIRouter(prefix="/detection-rules", tags=["detection-rules"])

crud = CRUDBase(DetectionRule)
detection_engine = DetectionEngine()


@router.post(
    "",
    response_model=DetectionRuleResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a detection rule",
)
async def create_detection_rule(
    obj_in: DetectionRuleCreate,
    db: AsyncSession = Depends(get_db_session),
):
    return await crud.create(db, obj_in=obj_in)


@router.get(
    "",
    response_model=DetectionRuleListResponse,
    summary="List detection rules",
)
async def list_detection_rules(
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
        search_fields=["rule_id", "name", "description", "severity", "rule_type"],
    )
    pages = (total + page_size - 1) // page_size if page_size else 0
    return DetectionRuleListResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get(
    "/{item_id}",
    response_model=DetectionRuleResponse,
    summary="Get detection rule by ID",
)
async def get_detection_rule(item_id: str, db: AsyncSession = Depends(get_db_session)):
    from uuid import UUID

    try:
        uid = UUID(item_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid ID format")
    item = await crud.get(db, id=uid)
    if not item:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    return item


@router.patch(
    "/{item_id}",
    response_model=DetectionRuleResponse,
    summary="Update detection rule",
)
async def update_detection_rule(
    item_id: str,
    obj_in: DetectionRuleUpdate,
    db: AsyncSession = Depends(get_db_session),
):
    from uuid import UUID

    try:
        uid = UUID(item_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid ID format")
    item = await crud.get(db, id=uid)
    if not item:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    return await crud.update(db, db_obj=item, obj_in=obj_in)


@router.delete(
    "/{item_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete detection rule",
)
async def delete_detection_rule(item_id: str, db: AsyncSession = Depends(get_db_session)):
    from uuid import UUID

    try:
        uid = UUID(item_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid ID format")
    item = await crud.delete(db, id=uid)
    if not item:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    return None


@router.post(
    "/{item_id}/evaluate",
    response_model=dict,
    summary="Evaluate a detection rule against events",
)
async def evaluate_detection_rule(
    item_id: str,
    db: AsyncSession = Depends(get_db_session),
):
    from uuid import UUID
    from app.services.detection_engine import detection_engine

    try:
        uid = UUID(item_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid ID format")

    item = await crud.get(db, id=uid)
    if not item:
        raise HTTPException(status_code=404, detail="Detection rule not found")

    # Get recent events to evaluate against
    from app.models.event import SecurityEvent
    result = await db.execute(
        select(SecurityEvent).limit(100)
    )
    events = result.scalars().all()

    results = []
    for event in events:
        event_dict = {
            "event_id": event.event_id,
            "event_time": event.event_time.isoformat() if event.event_time else None,
            "source": event.source,
            "source_connector": event.source_connector,
            "category": event.category,
            "severity": event.severity,
            "severity_score": event.severity_score,
            "data": event.data or {},
            "raw_reference": event.raw_reference,
            "simulated": event.simulated,
        }
        hits = detection_engine.evaluate_rule(item, event_dict)
        if hits:
            results.append(hits)

    return {
        "rule_id": item.rule_id,
        "rule_name": item.name,
        "total_events_evaluated": len(events),
        "hits": len(results),
        "results": results,
    }