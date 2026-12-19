"""Threat intelligence indicator model."""

import uuid
from datetime import datetime
from typing import Optional
from sqlalchemy import DateTime, Integer, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin


class ThreatIndicator(Base, TimestampMixin):
    """Threat intelligence indicator (IP, domain, URL, file hash)."""

    __tablename__ = "threat_indicators"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    indicator: Mapped[str] = mapped_column(String(500), nullable=False, index=True)
    indicator_type: Mapped[str] = mapped_column(String(30), nullable=False, index=True)  # ip, domain, url, hash
    source: Mapped[str] = mapped_column(String(100), nullable=False, index=True)  # virustotal, abuseipdb, misp, local
    confidence: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)  # 0-100
    score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)  # 0-100 reputation score
    attribution: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    data: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # raw JSON
