"""Celery worker tasks for SentinelForge ingestion.

Handles asynchronous event ingestion via Celery.
"""

import json
from typing import Optional

from app.core.database import AsyncSessionLocal
from app.services.ingestion import ingestion_service
from app.workers import celery_app


@celery_app.task(name="ingest_event", bind=True, max_retries=3)
def ingest_event_task(self, event_dict: dict) -> dict:
    """Ingest a single security event asynchronously.

    Retries up to 3 times with exponential backoff on failure.
    """
    import asyncio

    try:
        result = asyncio.run(
            ingestion_service.ingest_event(event_dict)
        )
        return result
    except Exception as exc:
        # Retry with exponential backoff
        retry_delay = 2 ** self.request.retries
        raise self.retry(exc=exc, countdown=retry_delay)


@celery_app.task(name="ingest_batch", bind=True, max_retries=3)
def ingest_batch_task(self, events: list) -> dict:
    """Ingest a batch of security events asynchronously.

    Retries up to 3 times with exponential backoff on failure.
    """
    import asyncio

    try:
        result = asyncio.run(
            ingestion_service.ingest_batch(events)
        )
        return result
    except Exception as exc:
        retry_delay = 2 ** self.request.retries
        raise self.retry(exc=exc, countdown=retry_delay)


@celery_app.task(name="ingestion_health", bind=True)
def ingestion_health_task(self) -> dict:
    """Return ingestion pipeline health."""
    return ingestion_service.get_health()


@celery_app.task(name="ingestion_metrics", bind=True)
def ingestion_metrics_task(self) -> dict:
    """Return ingestion pipeline metrics."""
    return ingestion_service.get_metrics()
