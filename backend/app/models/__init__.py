"""Database models package.

Import all models here so SQLAlchemy metadata (and Alembic autogenerate)
discovers every table.
"""

from app.models.alert import SecurityAlert, alert_event_links  # noqa: F401
from app.models.asset import Asset, Endpoint  # noqa: F401
from app.models.audit import AuditLog  # noqa: F401
from app.models.base import Base, TimestampMixin, UUIDMixin, utc_now  # noqa: F401
from app.models.connector import ConnectorHealth  # noqa: F401
from app.models.dead_letter import DeadLetterQueue  # noqa: F401
from app.models.detection import DetectionExecution, DetectionRule  # noqa: F401
from app.models.event import SecurityEvent  # noqa: F401
from app.models.incident import (  # noqa: F401
    AnalystNote,
    EvidenceRecord,
    Incident,
    InvestigationTimeline,
)
from app.models.intelligence import ThreatIndicator  # noqa: F401
from app.models.mitre import MitreTechnique  # noqa: F401
from app.models.report import Report  # noqa: F401
from app.models.sla import Escalation, SlaPolicy  # noqa: F401
from app.models.soar import ApprovalRequest, SoarExecution, SoarPlaybook  # noqa: F401
from app.models.user import Role, User  # noqa: F401
from app.models.user_session import UserSession  # noqa: F401

__all__ = [
    "Base",
    "TimestampMixin",
    "UUIDMixin",
    "utc_now",
    "Role",
    "User",
    "Asset",
    "Endpoint",
    "SecurityEvent",
    "SecurityAlert",
    "alert_event_links",
    "DetectionRule",
    "DetectionExecution",
    "Incident",
    "InvestigationTimeline",
    "AnalystNote",
    "EvidenceRecord",
    "ThreatIndicator",
    "MitreTechnique",
    "SlaPolicy",
    "Escalation",
    "SoarPlaybook",
    "SoarExecution",
    "ApprovalRequest",
    "AuditLog",
    "Report",
    "ConnectorHealth",
    "DeadLetterQueue",
    "UserSession",
]
