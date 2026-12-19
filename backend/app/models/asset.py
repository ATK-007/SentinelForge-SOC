"""Asset and endpoint models."""

import uuid
from datetime import datetime
from typing import List, Optional
from sqlalchemy import Boolean, DateTime, String
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin


class Asset(Base, TimestampMixin):
    """Monitored asset (workstation, server, network device, etc.)."""

    __tablename__ = "assets"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    os: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    asset_type: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)  # workstation, server, etc.
    criticality: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)  # low, medium, high, critical
    owner: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    last_seen: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    events: Mapped[List["SecurityEvent"]] = relationship("SecurityEvent", back_populates="asset")  # noqa: F821


class Endpoint(Base, TimestampMixin):
    """Endpoint running an agent (Sysmon, Wazuh agent, etc.)."""

    __tablename__ = "endpoints"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    agent_id: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    os: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    agent_version: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    health_status: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)  # healthy, warning, critical, unknown
    last_seen: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
