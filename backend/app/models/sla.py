"""SLA policy and escalation models."""

import uuid
from datetime import datetime
from typing import Optional
from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin


class SlaPolicy(Base, TimestampMixin):
    """SLA policy per severity level."""

    __tablename__ = "sla_policies"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    severity: Mapped[str] = mapped_column(String(20), unique=True, nullable=False, index=True)
    ack_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    investigation_minutes: Mapped[int] = mapped_column(Integer, nullable=False)


class Escalation(Base, TimestampMixin):
    """SLA escalation record for an incident."""

    __tablename__ = "escalations"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    incident_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("incidents.id"), nullable=False, index=True
    )
    level: Mapped[str] = mapped_column(String(20), nullable=False)  # L1, L2, L3, manager
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    triggered_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    triggered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
