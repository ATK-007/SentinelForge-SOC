"""Celery worker for SentinelForge background tasks.

Handles async ingestion, detection execution, SOAR playbooks, and reports.
"""

from celery import Celery
from celery.signals import worker_ready, worker_shutdown

from app.core.config import get_settings, Settings

settings = get_settings()

celery_app = Celery(
    "sentinelforge",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=["app.workers.ingestion_worker"],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_time_limit=300,
    task_soft_time_limit=280,
    worker_max_tasks_per_child=1000,
    worker_max_memory_per_children=200000,  # 200 MB
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    broker_connection_retry_on_startup=True,
    broker_connection_max_retries=10,
)


@worker_ready.connect
def on_worker_ready(sender, **kwargs):
    """Log when worker is ready."""
    print(f"SentinelForge Celery worker ready: {sender.hostname}")


@worker_shutdown.connect
def on_worker_shutdown(sender, **kwargs):
    """Log when worker shuts down."""
    print(f"SentinelForge Celery worker shutting down: {sender.hostname}")
