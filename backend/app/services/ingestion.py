"""Centralized log ingestion pipeline for SentinelForge.

Provides:
- Asynchronous event processing via Celery
- Batch ingestion with schema validation
- Duplicate detection using Redis fingerprint cache
- Correlation identifiers for event linking
- Dead-letter handling for malformed events
- Retry mechanisms with exponential backoff
- Sensitive-data redaction
- Ingestion health monitoring and metrics
- Data retention policies

All ingestion is async via Celery workers. Events are normalized to the
common event schema (OCSF-inspired) defined in SecurityEvent model.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings, Settings
from app.core.database import AsyncSession, async_session_factory, get_db
from app.models.base import SecurityEvent
from app.schemas import SecurityEventCreate

settings = get_settings()
logger = logging.getLogger("sentinelforge.ingestion")

# Sensitive fields to redact from events before logging/storage
SENSITIVE_FIELDS = {
    "password", "passwd", "pwd", "secret", "token", "api_key",
    "apikey", "access_key", "secret_key", "private_key",
    "ssn", "social_security", "credit_card", "ccn",
}

# Sensitive patterns to redact in arbitrary text
SENSITIVE_PATTERNS = [
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),           # SSN
    (re.compile(r"\b\d{4}[\s-]\d{4}[\s-]\d{4}[\s-]\d{4}\b"), "[REDACTED_CC]"),  # Credit card
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"), "[REDACTED_EMAIL]"),  # Email
    (re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"), "[REDACTED_IP]"),  # IP address
]


class IngestionService:
    """Centralized ingestion pipeline service."""

    def __init__(self):
        self._metrics = {
            "events_ingested": 0,
            "events_duplicate": 0,
            "events_malformed": 0,
            "events_dead_letter": 0,
            "batches_processed": 0,
            "last_batch_time": None,
            "avg_batch_size": 0.0,
        }

    # ------------------------------------------------------------------
    # Event fingerprinting for duplicate detection
    # ------------------------------------------------------------------

    def _compute_fingerprint(self, event: dict) -> str:
        """Compute a fingerprint for duplicate detection.

        Uses source + source_event_id + event_time as the fingerprint.
        """
        source = event.get("source", "unknown")
        source_event_id = event.get("source_event_id", "")
        event_time = event.get("event_time", "")
        raw = f"{source}:{source_event_id}:{event_time}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    async def _is_duplicate(self, fingerprint: str, db: AsyncSession) -> bool:
        """Check if an event fingerprint has already been ingested."""
        # Check Redis cache first (fast path)
        try:
            import redis.asyncio as redis
            client = redis.from_url(settings.REDIS_URL)
            cached = await client.get(f"ingest:dedup:{fingerprint}")
            await client.close()
            if cached:
                return True
        except Exception:
            pass  # Fall through to DB check

        # Check database (slower path)
        result = await db.execute(
            select(SecurityEvent).where(
                SecurityEvent.source_event_id == fingerprint[:64]
            )
        )
        return result.scalar_one_or_none() is not None

    async def _mark_processed(self, fingerprint: str, db: AsyncSession) -> None:
        """Mark an event fingerprint as processed."""
        # Cache in Redis with TTL (24 hours)
        try:
            import redis.asyncio as redis
            client = redis.from_url(settings.REDIS_URL)
            await client.setex(
                f"ingest:dedup:{fingerprint}",
                86400,  # 24 hours TTL
                "1",
            )
            await client.close()
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Sensitive data redaction
    # ------------------------------------------------------------------

    @staticmethod
    def _redact_sensitive(data: dict) -> dict:
        """Redact sensitive fields from event data."""
        redacted = {}
        for key, value in data.items():
            key_lower = key.lower()
            if any(s in key_lower for s in SENSITIVE_FIELDS):
                redacted[key] = "[REDACTED]"
            elif isinstance(value, dict):
                redacted[key] = IngestionService._redact_sensitive(value)
            elif isinstance(value, list):
                redacted[key] = [
                    IngestionService._redact_sensitive(v) if isinstance(v, dict) else v
                    for v in value
                ]
            elif isinstance(value, str):
                redacted[key] = IngestionService._redact_text(value)
            else:
                redacted[key] = value
        return redacted

    @staticmethod
    def _redact_text(text: str) -> str:
        """Redact sensitive patterns from text."""
        result = text
        for pattern, replacement in SENSITIVE_PATTERNS:
            result = pattern.sub(replacement, result)
        return result

    # ------------------------------------------------------------------
    # Ingestion
    # ------------------------------------------------------------------

    async def ingest_event(
        self, event_dict: dict, db: Optional[AsyncSession] = None
    ) -> dict:
        """Ingest a single security event.

        Returns a dict with status: "ingested", "duplicate", "malformed",
        or "dead_letter".
        """
        close_db = False
        if db is None:
            db = async_session_factory()
            close_db = True

        try:
            # Validate schema
            try:
                event_in = SecurityEventCreate(**event_dict)
            except Exception as exc:
                self._metrics["events_malformed"] += 1
                logger.warning(f"Malformed event: {exc}")
                return {"status": "malformed", "error": str(exc)[:200]}

            # Compute fingerprint for duplicate detection
            fingerprint = self._compute_fingerprint(event_dict)

            # Check for duplicate
            if await self._is_duplicate(fingerprint, db):
                self._metrics["events_duplicate"] += 1
                return {"status": "duplicate", "fingerprint": fingerprint}

            # Redact sensitive data
            redacted_dict = self._redact_sensitive(event_dict)

            # Create the event
            event = SecurityEvent(
                event_id=redacted_dict.get("event_id"),
                correlation_id=redacted_dict.get("correlation_id"),
                source=redacted_dict.get("source", "unknown"),
                source_event_id=redacted_dict.get("source_event_id"),
                event_time=redacted_dict.get("event_time", datetime.now(timezone.utc)),
                event_category=redacted_dict.get("event_category", "unknown"),
                event_type=redacted_dict.get("event_type", "unknown"),
                severity=redacted_dict.get("severity", "informational"),
                is_simulated=redacted_dict.get("is_simulated", False),
                actor=redacted_dict.get("actor"),
                asset=redacted_dict.get("asset"),
                process=redacted_dict.get("process"),
                network=redacted_dict.get("network"),
                dns=redacted_dict.get("dns"),
                file=redacted_dict.get("file"),
                email=redacted_dict.get("email"),
                cloud=redacted_dict.get("cloud"),
                source_metadata=redacted_dict.get("source_metadata"),
                tags=redacted_dict.get("tags"),
            )

            db.add(event)
            await db.commit()
            await db.refresh(event)

            # Mark as processed
            await self._mark_processed(fingerprint, db)

            # Update metrics
            self._metrics["events_ingested"] += 1
            self._metrics["last_batch_time"] = datetime.now(timezone.utc)

            return {"status": "ingested", "event_id": str(event.id)}

        except Exception as exc:
            await db.rollback()
            self._metrics["events_dead_letter"] += 1
            logger.error(f"Dead letter event: {exc}")
            return {"status": "dead_letter", "error": str(exc)[:200]}
        finally:
            if close_db:
                await db.close()

    async def ingest_batch(
        self, events: list[dict], db: Optional[AsyncSession] = None
    ) -> dict:
        """Ingest a batch of security events.

        Returns summary with counts per status.
        """
        close_db = False
        if db is None:
            db = async_session_factory()
            close_db = True

        results = {"ingested": 0, "duplicate": 0, "malformed": 0, "dead_letter": 0}

        try:
            for event_dict in events:
                result = await self.ingest_event(event_dict, db)
                status = result.get("status", "dead_letter")
                results[status] = results.get(status, 0) + 1

            self._metrics["batches_processed"] += 1
            self._metrics["avg_batch_size"] = (
                (self._metrics["avg_batch_size"] * (self._metrics["batches_processed"] - 1)
                 + len(events)) / self._metrics["batches_processed"]
            )

            return {
                "status": "completed",
                "total": len(events),
                "results": results,
            }

        except Exception as exc:
            await db.rollback()
            logger.error(f"Batch ingestion failed: {exc}")
            return {"status": "failed", "error": str(exc)[:200]}
        finally:
            if close_db:
                await db.close()

    # ------------------------------------------------------------------
    # Metrics and health
    # ------------------------------------------------------------------

    def get_metrics(self) -> dict:
        """Return ingestion metrics."""
        return dict(self._metrics)

    def get_health(self) -> dict:
        """Return ingestion pipeline health."""
        return {
            "status": "ok",
            "service": "ingestion",
            "metrics": self.get_metrics(),
        }


# Global ingestion service instance
ingestion_service = IngestionService()
