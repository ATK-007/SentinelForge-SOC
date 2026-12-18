"""Ingestion API endpoints for SentinelForge.

Provides:
- POST /api/v1/ingestion/events — ingest a single event
- POST /api/v1/ingestion/events/batch — ingest a batch of events
- GET /api/v1/ingestion/metrics — ingestion metrics
- GET /api/v1/ingestion/health — ingestion pipeline health
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import async_session_factory, get_db
from app.services.ingestion import ingestion_service

router = APIRouter(prefix="/ingestion", tags=["ingestion"])


@router.post(
    "/events",
    summary="Ingest a single security event",
)
async def ingest_single_event(
    event: dict,
    db: AsyncSession = Depends(get_db),
):
    """Ingest a single security event into the pipeline.

    The event is validated against the common schema, checked for
    duplicates, sensitive data is redacted, and it's stored in the
    database.
    """
    result = await ingestion_service.ingest_event(event, db)
    status = result.get("status", "dead_letter")

    if status == "malformed":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=result,
        )
    if status == "dead_letter":
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=result,
        )

    return result


@router.post(
    "/events/batch",
    summary="Ingest a batch of security events",
)
async def ingest_batch_events(
    events: list[dict],
    db: AsyncSession = Depends(get_db),
):
    """Ingest a batch of security events into the pipeline.

    Each event is validated, deduplicated, and redacted individually.
    Returns a summary with counts per status.
    """
    if not events:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No events provided",
        )

    if len(events) > 10000:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Batch size exceeds maximum of 10000 events",
        )

    result = await ingestion_service.ingest_batch(events, db)
    return result


@router.get(
    "/metrics",
    summary="Get ingestion pipeline metrics",
)
async def get_ingestion_metrics():
    """Return ingestion metrics (events ingested, duplicates, malformed, etc.)."""
    return ingestion_service.get_metrics()


@router.get(
    "/health",
    summary="Get ingestion pipeline health",
)
async def get_ingestion_health():
    """Return ingestion pipeline health status."""
    return ingestion_service.get_health()
