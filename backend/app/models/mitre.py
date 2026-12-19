"""MITRE ATT&CK technique model."""

import uuid
from typing import Optional

from sqlalchemy import String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin


class MitreTechnique(Base, TimestampMixin):
    """MITRE ATT&CK Enterprise technique (from STIX 2.1 dataset)."""

    __tablename__ = "mitre_techniques"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    technique_id: Mapped[str] = mapped_column(String(50), unique=True, nullable=False, index=True)  # T1059.001
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    tactic: Mapped[Optional[str]] = mapped_column(String(100), nullable=True, index=True)
    technique_url: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    version: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
