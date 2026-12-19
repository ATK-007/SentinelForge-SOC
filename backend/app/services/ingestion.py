"""Centralized log ingestion pipeline for SentinelForge.

Provides:
- Asynchronous event processing via Celery
- Batch ingestion with schema validation
- Duplicate detection using Redis fingerprint cache + database fallback
- Correlation identifiers for event linking
- Dead-letter handling for malformed/failed events
- Retry mechanisms with exponential backoff (Celery)
- Sensitive-data redaction
- Ingestion health monitoring and metrics
- Data retention policies

All ingestion normalizes raw connector events into the common event schema
(OCSF/ECS-inspired) defined in the SecurityEvent model.
"""

import hashlib
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings, Settings
from app.core.database import AsyncSessionLocal
from app.models.dead_letter import DeadLetterQueue
from app.models.event import SecurityEvent
from app.schemas.event import EventCreate

settings = get_settings()
logger = logging.getLogger("sentinelforge.ingestion")

# Sensitive field name patterns to redact from event data before storage/logging
SENSITIVE_FIELDS = {
    "password", "passwd", "pwd", "secret", "token", "api_key",
    "apikey", "access_key", "secret_key", "private_key",
    "ssn", "social_security", "credit_card", "ccn",
    "authorization", "cookie", "session_id",
}

# Sensitive patterns to redact in arbitrary text values
SENSITIVE_PATTERNS = [
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),           # SSN
    (re.compile(r"\b\d{4}[\s-]\d{4}[\s-]\d{4}[\s-]\d{4}\b"), "[REDACTED_CC]"),  # Credit card
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"), "[REDACTED_EMAIL]"),  # Email
    (re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"), "[REDACTED_IP]"),  # IP address
]


class IngestionService:
    """Centralized ingestion pipeline service.

    Normalizes raw connector events into the common event schema,
    validates, deduplicates, redacts sensitive data, and persists to
    PostgreSQL. Failed events are routed to the dead letter queue.
    """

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

        Uses source + event_id + event_time as the fingerprint.
        """
        source = event.get("source", "unknown")
        event_id = event.get("event_id", "") or ""
        event_time = event.get("event_time", "") or ""
        raw = f"{source}:{event_id}:{event_time}"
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
            pass

        # Check security_events table
        result = await db.execute(
            select(SecurityEvent).where(SecurityEvent.fingerprint == fingerprint)
        )
        row = result.scalar_one_or_none()
        if row is not None:
            return True

        # Check dead letter queue
        result = await db.execute(
            select(DeadLetterQueue).where(DeadLetterQueue.fingerprint == fingerprint)
        )
        row = result.scalar_one_or_none()
        if row is not None:
            return True

        return False

    async def _mark_processed(self, fingerprint: str) -> None:
        """Mark an event fingerprint as processed in Redis (24h TTL)."""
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
            pass  # Redis unavailable is not fatal

    # ------------------------------------------------------------------
    # Sensitive data redaction
    # ------------------------------------------------------------------

    @staticmethod
    def _is_sensitive_key(key: str) -> bool:
        """Check if a field name indicates sensitive data."""
        key_lower = key.lower()
        return any(s in key_lower for s in SENSITIVE_FIELDS)

    @staticmethod
    def _redact_text(text: str) -> str:
        """Redact sensitive patterns from text values."""
        result = text
        for pattern, replacement in SENSITIVE_PATTERNS:
            result = pattern.sub(replacement, result)
        return result

    @classmethod
    def redact_sensitive(cls, data: Any) -> Any:
        """Redact sensitive fields from event data (recursive)."""
        if isinstance(data, dict):
            redacted: Dict[str, Any] = {}
            for key, value in data.items():
                if cls._is_sensitive_key(key):
                    redacted[key] = "[REDACTED]"
                elif isinstance(value, dict):
                    redacted[key] = cls.redact_sensitive(value)
                elif isinstance(value, list):
                    redacted[key] = [
                        cls.redact_sensitive(v) if isinstance(v, (dict, list)) else v
                        for v in value
                    ]
                elif isinstance(value, str):
                    redacted[key] = cls._redact_text(value)
                else:
                    redacted[key] = value
            return redacted
        if isinstance(data, list):
            return [
                cls.redact_sensitive(v) if isinstance(v, (dict, list)) else v
                for v in data
            ]
        return data

    # ------------------------------------------------------------------
    # Normalization
    # ------------------------------------------------------------------

    @classmethod
    def normalize_event(cls, raw_event: dict) -> dict:
        """Normalize a raw connector event into the common event schema.

        Applies:
        - UTC timestamp normalization
        - Hostname/IP normalization
        - Severity normalization
        - Source metadata preservation
        """
        normalized: dict = {
            "event_id": raw_event.get("event_id") or raw_event.get("id") or "",
            "source": raw_event.get("source", "unknown"),
            "source_connector": raw_event.get("source_connector", raw_event.get("source", "unknown")),
            "category": raw_event.get("category", "unknown"),
            "severity": raw_event.get("severity", "informational"),
            "severity_score": raw_event.get("severity_score"),
            "simulated": raw_event.get("simulated", False),
            "raw_reference": raw_event.get("raw_reference"),
            "data": {},
        }

        # Normalize timestamp to UTC
        event_time = raw_event.get("event_time")
        if event_time:
            if isinstance(event_time, str):
                try:
                    normalized["event_time"] = datetime.fromisoformat(
                        event_time.replace("Z", "+00:00")
                    )
                except ValueError:
                    normalized["event_time"] = datetime.now(timezone.utc)
            else:
                normalized["event_time"] = event_time
        else:
            normalized["event_time"] = datetime.now(timezone.utc)

        # Build OCSF-inspired nested data from top-level fields and raw data
        nested: Dict[str, Any] = {}
        # Start with any data already provided in the raw event
        raw_data = raw_event.get("data")
        if isinstance(raw_data, dict):
            nested.update(raw_data)
        # Overlay top-level fields if present
        for field in ("actor", "asset", "process", "network", "dns", "file", "email", "cloud"):
            if raw_event.get(field):
                nested[field] = raw_event[field]

        # Flatten any remaining unknown fields into data.metadata
        known_fields = {
            "event_id", "event_time", "source", "source_connector", "category",
            "severity", "severity_score", "simulated", "raw_reference",
            "actor", "asset", "process", "network", "dns", "file", "email", "cloud",
            "data",
        }
        extra: Dict[str, Any] = {}
        for key, value in raw_event.items():
            if key not in known_fields and key not in normalized:
                extra[key] = value
        if extra:
            nested["source_metadata"] = extra

        normalized["data"] = nested
        return normalized

    # ------------------------------------------------------------------
    # Ingestion
    # ------------------------------------------------------------------

    async def ingest_event(
        self,
        event_input: dict,
        db: Optional[AsyncSession] = None,
    ) -> dict:
        """Ingest a single security event.

        Returns a dict with status: "ingested", "duplicate", "malformed",
        or "dead_letter".
        """
        close_db = False
        if db is None:
            db = AsyncSessionLocal()
            close_db = True

        try:
            # Normalize to common schema
            normalized = self.normalize_event(event_input)

            # Validate schema via Pydantic
            try:
                event_in = EventCreate(**normalized)
            except Exception as exc:
                self._metrics["events_malformed"] += 1
                logger.warning(f"Malformed event: {exc}")
                # Route to dead letter queue
                await self._to_dead_letter(
                    db, event_input, str(exc)[:200], fingerprint=None
                )
                return {"status": "malformed", "error": str(exc)[:200]}

            # Compute fingerprint for duplicate detection
            fingerprint = self._compute_fingerprint(normalized)

            # Check for duplicate
            if await self._is_duplicate(fingerprint, db):
                self._metrics["events_duplicate"] += 1
                return {"status": "duplicate", "fingerprint": fingerprint}

            # Redact sensitive data
            redacted_data = self.redact_sensitive(normalized.get("data", {}))
            normalized["data"] = redacted_data

            # Persist to PostgreSQL
            event = SecurityEvent(
                event_id=normalized["event_id"],
                event_time=normalized["event_time"],
                source=normalized["source"],
                source_connector=normalized["source_connector"],
                category=normalized["category"],
                severity=normalized["severity"],
                severity_score=normalized["severity_score"],
                data=normalized["data"],
                raw_reference=normalized.get("raw_reference"),
                simulated=normalized["simulated"],
                fingerprint=fingerprint,
            )

            db.add(event)
            await db.commit()
            await db.refresh(event)
            await self._mark_processed(fingerprint)

            # Mark fingerprint as processed (Redis)
            # await self._mark_processed(fingerprint)

            # Update metrics
            self._metrics["events_ingested"] += 1
            self._metrics["last_batch_time"] = datetime.now(timezone.utc)

            return {"status": "ingested", "event_id": str(event.id), "fingerprint": fingerprint}

        except Exception as exc:
            await db.rollback()
            self._metrics["events_dead_letter"] += 1
            logger.error(f"Dead letter event: {exc}")
            # Try to route to dead letter queue
            try:
                await self._to_dead_letter(db, event_input, str(exc)[:200])
            except Exception:
                pass
            return {"status": "dead_letter", "error": str(exc)[:200]}
        finally:
            if close_db:
                await db.close()

    async def _to_dead_letter(
        self,
        db: AsyncSession,
        event_input: dict,
        error_message: str,
        fingerprint: Optional[str] = None,
    ) -> None:
        """Route a failed event to the dead letter queue."""
        if fingerprint is None:
            fingerprint = hashlib.sha256(
                str(event_input).encode("utf-8")
            ).hexdigest()[:64]

        entry = DeadLetterQueue(
            fingerprint=fingerprint,
            source=event_input.get("source", "unknown"),
            error_message=error_message,
            event_data=event_input,
            retry_count=0,
        )
        db.add(entry)
        await db.commit()

    async def ingest_batch(
        self,
        events: List[dict],
        db: Optional[AsyncSession] = None,
    ) -> dict:
        """Ingest a batch of security events.

        Processes each event individually but within a single transaction
        for efficiency. Returns summary counts per status.
        """
        close_db = False
        if db is None:
            db = AsyncSessionLocal()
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
            return {"status": "failed", "error": str(exc)[:200], "total": len(events)}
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
