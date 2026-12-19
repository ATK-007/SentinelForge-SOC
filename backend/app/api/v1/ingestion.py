"""Centralized log ingestion API routes.

Endpoints:
- POST /ingestion/events          - Ingest a single event
- POST /ingestion/events/batch    - Ingest a batch of events
- GET  /ingestion/metrics         - Ingestion pipeline metrics
- GET  /ingestion/health          - Ingestion pipeline health
- GET  /ingestion/dead-letters    - List dead letter queue entries
- POST /ingestion/dead-letters/{id}/retry - Retry a dead letter event
"""

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db_session
from app.models.dead_letter import DeadLetterQueue
from app.schemas.ingestion import (
    DeadLetterEntry,
    DeadLetterList,
    IngestionBatchInput,
    IngestionBatchResult,
    IngestionEventInput,
    IngestionEventResult,
    IngestionHealth,
    IngestionMetrics,
)
from app.services.ingestion import ingestion_service

router = APIRouter(prefix="/ingestion", tags=["ingestion"])


@router.post(
    "/events",
    response_model=IngestionEventResult,
    summary="Ingest a single security event",
)
async def ingest_event(
    event: IngestionEventInput,
    db: AsyncSession = Depends(get_db_session),
):
    """Ingest a single normalized security event.

    The event is validated, deduplicated, sensitive data is redacted,
    and it is persisted to PostgreSQL. Failed events go to the dead
    letter queue.
    """
    event_dict = event.model_dump()
    # Convert datetime objects to ISO strings for the service
    if event_dict.get("event_time"):
        event_dict["event_time"] = event_dict["event_time"].isoformat()
    for field in ("actor", "asset", "process", "network", "dns", "file", "email", "cloud"):
        if event_dict.get(field) is not None:
            event_dict[field] = event_dict[field]

    result = await ingestion_service.ingest_event(event_dict, db)
    return IngestionEventResult(**result)


@router.post(
    "/events/batch",
    response_model=IngestionBatchResult,
    summary="Ingest a batch of security events",
)
async def ingest_batch(
    batch: IngestionBatchInput,
    db: AsyncSession = Depends(get_db_session),
):
    """Ingest a batch of security events.

    Each event is validated, deduplicated, and persisted individually.
    Returns summary counts per status.
    """
    events = [e.model_dump() for e in batch.events]
    for e in events:
        if e.get("event_time"):
            e["event_time"] = e["event_time"].isoformat()

    result = await ingestion_service.ingest_batch(events, db)
    return IngestionBatchResult(**result)


@router.get(
    "/metrics",
    response_model=IngestionMetrics,
    summary="Get ingestion pipeline metrics",
)
async def get_metrics():
    """Return ingestion pipeline metrics (ingested, duplicate, malformed,
    dead_letter counts, batch stats)."""
    return IngestionMetrics(**ingestion_service.get_metrics())


@router.get(
    "/health",
    response_model=IngestionHealth,
    summary="Get ingestion pipeline health",
)
async def get_health():
    """Return ingestion pipeline health status."""
    health = ingestion_service.get_health()
    return IngestionHealth(**health)


@router.get(
    "/dead-letters",
    response_model=DeadLetterList,
    summary="List dead letter queue entries",
)
async def list_dead_letters(
    db: AsyncSession = Depends(get_db_session),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    resolved: Optional[bool] = Query(None, description="Filter by resolution status"),
):
    """List dead letter queue entries for review and retry."""
    query = select(DeadLetterQueue)
    if resolved is not None:
        query = query.where(DeadLetterQueue.resolved == resolved)

    # Total count
    count_result = await db.execute(query)
    total = len(count_result.scalars().all())

    # Paginated results
    offset = (page - 1) * page_size
    query = query.offset(offset).limit(page_size)
    result = await db.execute(query)
    items = result.scalars().all()

    return DeadLetterList(
        items=[DeadLetterEntry.model_validate(i) for i in items],
        total=total,
    )


@router.post(
    "/dead-letters/{entry_id}/retry",
    summary="Retry a dead letter event",
)
async def retry_dead_letter(
    entry_id: str,
    db: AsyncSession = Depends(get_db_session),
):
    """Retry a dead letter event by re-ingesting it."""
    from uuid import UUID

    try:
        uid = UUID(entry_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid entry ID format")

    result = await db.execute(select(DeadLetterQueue).where(DeadLetterQueue.id == uid))
    entry = result.scalar_one_or_none()
    if not entry:
        raise HTTPException(status_code=404, detail="Dead letter entry not found")

    # Re-ingest the event
    event_dict = entry.event_data or {}
    event_dict["source"] = entry.source
    result = await ingestion_service.ingest_event(event_dict, db)

    if result["status"] == "ingested":
        entry.resolved = True
        await db.commit()
        return {"status": "retry_success", "event_id": result.get("event_id")}
    else:
        entry.retry_count += 1
        entry.last_retry_at = datetime.now(timezone.utc)
        await db.commit()
        return {"status": "retry_failed", "result": result}
