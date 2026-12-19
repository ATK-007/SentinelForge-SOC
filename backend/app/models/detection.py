"""Detection rule and execution models."""

import uuid
from datetime import datetime
from typing import Any, List, Optional
from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin


class DetectionRule(Base, TimestampMixin):
    """A detection rule (Sigma, KQL, YARA, or native)."""

    __tablename__ = "detection_rules"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    rule_id: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    rule_type: Mapped[str] = mapped_column(String(20), nullable=False)  # native, sigma, kql, yara
    content: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    enabled: Mapped[bool] = mapped_column(default=True, nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    required_telemetry: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    mitre_technique_id: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    investigation_guidance: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    false_positive_considerations: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    config: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB, nullable=True)

    executions: Mapped[List["DetectionExecution"]] = relationship(
        "DetectionExecution", back_populates="rule"
    )


class DetectionExecution(Base, TimestampMixin):
    """Record of a detection rule execution."""

    __tablename__ = "detection_executions"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    rule_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("detection_rules.id"), nullable=False, index=True
    )
    event_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    hit_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    rule: Mapped["DetectionRule"] = relationship("DetectionRule", back_populates="executions")
