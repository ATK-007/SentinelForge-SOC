"""Ingestion API schemas for the centralized log ingestion pipeline."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.base import BaseSchema


# ---------------------------------------------------------------------------
# Common event schema (OCSF-inspired)
# ---------------------------------------------------------------------------

class CommonEventBase(BaseSchema):
    """Common event schema (OCSF/ECS-inspired) for normalized security events."""

    event_id: str = Field(..., min_length=1, max_length=255, description="Source-specific event ID")
    event_time: datetime = Field(..., description="Event timestamp (UTC)")
    source: str = Field(..., min_length=1, max_length=50, description="Telemetry source (wazuh, sysmon, suricata, etc.)")
    source_connector: Optional[str] = Field(None, max_length=100, description="Connector that collected the event")
    category: Optional[str] = Field(None, max_length=50, description="Event category (authentication, process, network, etc.)")
    severity: Optional[str] = Field(None, max_length=20, description="Event severity (info, low, medium, high, critical)")
    severity_score: Optional[int] = Field(None, ge=0, le=10, description="Severity score 0-10")
    actor: Optional[Dict[str, Any]] = Field(None, description="Actor/user information")
    asset: Optional[Dict[str, Any]] = Field(None, description="Asset/host information")
    process: Optional[Dict[str, Any]] = Field(None, description="Process information")
    network: Optional[Dict[str, Any]] = Field(None, description="Network connection information")
    dns: Optional[Dict[str, Any]] = Field(None, description="DNS activity information")
    file: Optional[Dict[str, Any]] = Field(None, description="File activity information")
    email: Optional[Dict[str, Any]] = Field(None, description="Email activity information")
    cloud: Optional[Dict[str, Any]] = Field(None, description="Cloud audit information")
    raw_reference: Optional[str] = Field(None, description="Reference to original event")
    simulated: bool = Field(False, description="Whether this is simulated/synthetic data")


class IngestionEventInput(CommonEventBase):
    """Input schema for a single event ingestion request."""
    pass


class IngestionEventResult(BaseSchema):
    """Result of ingesting a single event."""

    status: str = Field(..., description="ingested | duplicate | malformed | dead_letter")
    event_id: Optional[UUID] = Field(None, description="Database event ID if ingested")
    fingerprint: Optional[str] = Field(None, description="Event fingerprint for deduplication")
    error: Optional[str] = Field(None, description="Error message if malformed or dead_letter")


class IngestionBatchInput(BaseSchema):
    """Input schema for batch event ingestion."""

    events: List[CommonEventBase] = Field(..., min_length=1, max_length=10000, description="Events to ingest")


class IngestionBatchResult(BaseSchema):
    """Result of batch ingestion."""

    status: str = Field(..., description="completed | failed")
    total: int = Field(..., description="Total events in batch")
    results: dict = Field(..., description="Counts per status (ingested, duplicate, malformed, dead_letter)")
    errors: Optional[List[str]] = Field(None, description="Error messages if batch failed")


# ---------------------------------------------------------------------------
# Metrics and health
# ---------------------------------------------------------------------------

class IngestionMetrics(BaseSchema):
    """Ingestion pipeline metrics."""

    events_ingested: int = 0
    events_duplicate: int = 0
    events_malformed: int = 0
    events_dead_letter: int = 0
    batches_processed: int = 0
    last_batch_time: Optional[datetime] = None
    avg_batch_size: float = 0.0


class IngestionHealth(BaseSchema):
    """Ingestion pipeline health status."""

    status: str = Field(..., description="ok | degraded | down")
    service: str = "ingestion"
    metrics: IngestionMetrics


# ---------------------------------------------------------------------------
# Dead letter queue
# ---------------------------------------------------------------------------

class DeadLetterEntry(BaseSchema):
    """A dead letter queue entry."""

    id: UUID
    fingerprint: str
    source: str
    error_message: str
    retry_count: int
    resolved: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class DeadLetterList(BaseSchema):
    items: List[DeadLetterEntry]
    total: int
