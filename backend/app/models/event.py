"""Security event model (normalized OCSF-inspired schema)."""

import uuid
from datetime import datetime
from typing import Any, List, Optional
from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin


class SecurityEvent(Base, TimestampMixin):
    """Normalized security event from any telemetry source."""

    __tablename__ = "security_events"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    event_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)  # source-specific ID
    event_time: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    ingest_time: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    source: Mapped[str] = mapped_column(String(50), nullable=False, index=True)  # wazuh, sysmon, sentinel, simulation, etc.
    source_connector: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    category: Mapped[Optional[str]] = mapped_column(String(50), nullable=True, index=True)
    severity: Mapped[Optional[str]] = mapped_column(String(20), nullable=True, index=True)
    severity_score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    # Normalized payload (OCSF-inspired JSON)
    data: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB, nullable=True)

    # References
    asset_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assets.id"), nullable=True, index=True
    )
    raw_reference: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    simulated: Mapped[bool] = mapped_column(default=False, nullable=False)
    fingerprint: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)

    asset: Mapped[Optional["Asset"]] = relationship("Asset", back_populates="events")  # noqa: F821
    alerts: Mapped[List["SecurityAlert"]] = relationship(  # noqa: F821
        "SecurityAlert", secondary="alert_event_links", back_populates="events"
    )
