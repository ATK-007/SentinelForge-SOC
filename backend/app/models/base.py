"""SQLAlchemy database models for SentinelForge.

All timestamps are stored in UTC. Models use UUID primary keys where
appropriate for distributed identification, and include indexes on
commonly queried fields (source, event_time, severity, status).
"""

import uuid
from datetime import datetime
from typing import Optional, List

from sqlalchemy import (
    String, Text, DateTime, Integer, Boolean, Float, ForeignKey,
    Index, UniqueConstraint, JSON, func
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utc_now() -> datetime:
    """Return current UTC datetime (timezone-aware)."""
    return datetime.now(__import__("timezone").timezone.utc)


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy models."""
    pass


# ---------------------------------------------------------------------------
# Mixins
# ---------------------------------------------------------------------------

class TimestampMixin:
    """Created/updated timestamps on every model."""
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    updated_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=True
    )


class UUIDMixin:
    """UUID primary key."""
    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )


# ---------------------------------------------------------------------------
# Users & Roles
# ---------------------------------------------------------------------------

class Role(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "roles"

    name: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    permissions: Mapped[Optional[list[str]]] = mapped_column(JSONB, default=list)

    users: Mapped[List["User"]] = relationship(
        "User", secondary="user_roles", back_populates="roles"
    )

    __table_args__ = (Index("ix_roles_name", "name"),)


class User(Base, TimestampMixin, UUIDMixin):
    __tablename__ = "users"

    username: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_superuser: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    roles: Mapped[List["Role"]] = relationship(
        "Role", secondary="user_roles", back_populates="users"
    )

    __table_args__ = (Index("ix_users_username", "username"),)


class UserRole(Base, TimestampMixin, UUIDMixin):
    """Many-to-many linking table between users and roles."""
    __tablename__ = "user_roles"

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False, index=True
    )
    role_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("roles.id", ondelete="CASCADE"),
        nullable=False, index=True
    )

    __table_args__ = (
        UniqueConstraint("user_id", "role_id", name="uq_user_role"),
        Index("ix_user_roles_user_id", "user_id"),
        Index("ix_user_roles_role_id", "role_id"),
    )


# ---------------------------------------------------------------------------
# Assets & Endpoints
# ---------------------------------------------------------------------------

class Asset(Base, TimestampMixin, UUIDMixin):
    """Monitored endpoint or asset."""
    __tablename__ = "assets"

    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    os: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    asset_type: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)  # workstation, server, etc.
    criticality: Mapped[str] = mapped_column(String(20), default="medium", nullable=False)  # low, medium, high, critical
    is_monitored: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    agent_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    source_metadata: Mapped[Optional[dict]] = mapped_column(JSONB, default=dict)

    __table_args__ = (
        Index("ix_assets_hostname", "hostname"),
        Index("ix_assets_criticality", "criticality"),
    )


# ---------------------------------------------------------------------------
# Security Events
# ---------------------------------------------------------------------------

class SecurityEvent(Base, TimestampMixin, UUIDMixin):
    """Normalized security event (OCSF-inspired schema)."""
    __tablename__ = "security_events"

    event_id: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    correlation_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    source: Mapped[str] = mapped_column(String(50), nullable=False, index=True)  # wazuh, sysmon, suricata, simulation
    source_event_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    event_time: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    ingestion_time: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    event_category: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    actor: Mapped[Optional[dict]] = mapped_column(JSONB, default=dict)
    asset: Mapped[Optional[dict]] = mapped_column(JSONB, default=dict)
    process: Mapped[Optional[dict]] = mapped_column(JSONB, default=dict)
    network: Mapped[Optional[dict]] = mapped_column(JSONB, default=dict)
    dns: Mapped[Optional[dict]] = mapped_column(JSONB, default=dict)
    file: Mapped[Optional[dict]] = mapped_column(JSONB, default=dict)
    email: Mapped[Optional[dict]] = mapped_column(JSONB, default=dict)
    cloud: Mapped[Optional[dict]] = mapped_column(JSONB, default=dict)
    source_metadata: Mapped[Optional[dict]] = mapped_column(JSONB, default=dict)
    tags: Mapped[Optional[list[str]]] = mapped_column(JSONB, default=list)

    alerts: Mapped[List["SecurityAlert"]] = relationship(
        "SecurityAlert", secondary="alert_events", back_populates="events"
    )

    __table_args__ = (
        Index("ix_security_events_source_time", "source", "event_time"),
        Index("ix_security_events_category_severity", "event_category", "severity"),
        Index("ix_security_events_is_simulated", "is_simulated"),
    )


class AlertEvent(Base, UUIDMixin):
    """Linking table between alerts and events (many-to-many)."""
    __tablename__ = "alert_events"

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    alert_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("security_alerts.id", ondelete="CASCADE"),
        nullable=False, index=True
    )
    event_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("security_events.id", ondelete="CASCADE"),
        nullable=False, index=True
    )

    __table_args__ = (
        UniqueConstraint("alert_id", "event_id", name="uq_alert_event"),
    )


# ---------------------------------------------------------------------------
# Detection Rules
# ---------------------------------------------------------------------------

class DetectionRule(Base, TimestampMixin, UUIDMixin):
    """Detection rule (Sigma, KQL, YARA, or native)."""
    __tablename__ = "detection_rules"

    rule_id: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    rule_type: Mapped[str] = mapped_column(String(20), nullable=False)  # sigma, kql, yara, native
    query: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    mitre_technique_id: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    mitre_tactic: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    required_telemetry: Mapped[Optional[list[str]]] = mapped_column(JSONB, default=list)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    investigation_guidance: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    false_positive_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_validated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    executions: Mapped[List["DetectionExecution"]] = relationship(
        "DetectionExecution", back_populates="rule"
    )
    alerts: Mapped[List["SecurityAlert"]] = relationship(
        "SecurityAlert", back_populates="rule"
    )

    __table_args__ = (
        Index("ix_detection_rules_rule_type", "rule_type"),
        Index("ix_detection_rules_severity", "severity"),
        Index("ix_detection_rules_is_enabled", "is_enabled"),
    )


class DetectionExecution(Base, TimestampMixin, UUIDMixin):
    """History of detection rule executions."""
    __tablename__ = "detection_executions"

    rule_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("detection_rules.id", ondelete="CASCADE"),
        nullable=False, index=True
    )
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    events_matched: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    alerts_generated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="completed", nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    rule: Mapped["DetectionRule"] = relationship("DetectionRule", back_populates="executions")

    __table_args__ = (
        Index("ix_detection_executions_rule_time", "rule_id", "executed_at"),
    )


# ---------------------------------------------------------------------------
# Security Alerts
# ---------------------------------------------------------------------------

class SecurityAlert(Base, TimestampMixin, UUIDMixin):
    """Security alert generated by a detection rule."""
    __tablename__ = "security_alerts"

    alert_id: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    rule_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("detection_rules.id", ondelete="SET NULL"),
        nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="new", nullable=False, index=True)
    is_false_positive: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    mitre_techniques: Mapped[Optional[list[str]]] = mapped_column(JSONB, default=list)
    risk_explanation: Mapped[Optional[dict]] = mapped_column(JSONB, default=dict)

    rule: Mapped[Optional["DetectionRule"]] = relationship(
        "DetectionRule", back_populates="alerts"
    )
    events: Mapped[List["SecurityEvent"]] = relationship(
        "SecurityEvent", secondary="alert_events", back_populates="alerts"
    )
    incident_links: Mapped[List["IncidentAlert"]] = relationship(
        "IncidentAlert", back_populates="alert"
    )

    __table_args__ = (
        Index("ix_security_alerts_severity_status", "severity", "status"),
        Index("ix_security_alerts_is_simulated", "is_simulated"),
    )


# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------

class Incident(Base, TimestampMixin, UUIDMixin):
    """SOC incident."""
    __tablename__ = "incidents"

    incident_id: Mapped[str] = mapped_column(String(50), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    status: Mapped[str] = mapped_column(
        String(30), default="new", nullable=False, index=True
    )  # new, assigned, under_investigation, escalated, contained, remediated, resolved, closed
    assigned_to_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True, index=True
    )
    assigned_by_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True
    )
    sla_policy_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("sla_policies.id", ondelete="SET NULL"),
        nullable=True, index=True
    )
    root_cause: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_false_positive: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_reopened: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    mitre_techniques: Mapped[Optional[list[str]]] = mapped_column(JSONB, default=list)

    assigned_to: Mapped[Optional["User"]] = relationship(
        "User", foreign_keys=[assigned_to_id], back_populates="incidents_assigned"
    )
    assigned_by: Mapped[Optional["User"]] = relationship(
        "User", foreign_keys=[assigned_by_id], back_populates="incidents_created"
    )
    sla_policy: Mapped[Optional["SLAPolicy"]] = relationship(
        "SLAPolicy", back_populates="incidents"
    )
    alerts: Mapped[List["IncidentAlert"]] = relationship(
        "IncidentAlert", back_populates="incident"
    )
    timelines: Mapped[List["InvestigationTimeline"]] = relationship(
        "InvestigationTimeline", back_populates="incident"
    )
    notes: Mapped[List["AnalystNote"]] = relationship(
        "AnalystNote", back_populates="incident"
    )
    evidence: Mapped[List["EvidenceRecord"]] = relationship(
        "EvidenceRecord", back_populates="incident"
    )
    escalations: Mapped[List["Escalation"]] = relationship(
        "Escalation", back_populates="incident"
    )

    __table_args__ = (
        Index("ix_incidents_status_severity", "status", "severity"),
        Index("ix_incidents_assigned_to", "assigned_to_id"),
    )


class IncidentAlert(Base, UUIDMixin):
    """Linking table between incidents and alerts."""
    __tablename__ = "incident_alerts"

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    incident_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False, index=True
    )
    alert_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("security_alerts.id", ondelete="CASCADE"),
        nullable=False, index=True
    )

    incident: Mapped["Incident"] = relationship(
        "Incident", back_populates="alerts"
    )
    alert: Mapped["SecurityAlert"] = relationship(
        "SecurityAlert", back_populates="incident_links"
    )

    __table_args__ = (
        UniqueConstraint("incident_id", "alert_id", name="uq_incident_alert"),
    )


# ---------------------------------------------------------------------------
# Investigation Timelines
# ---------------------------------------------------------------------------

class InvestigationTimeline(Base, TimestampMixin, UUIDMixin):
    """Timeline event within an incident investigation."""
    __tablename__ = "investigation_timelines"

    incident_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False, index=True
    )
    event_time: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    event_type: Mapped[str] = mapped_column(String(50), nullable=False)
    source: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    incident: Mapped["Incident"] = relationship("Incident", back_populates="timelines")

    __table_args__ = (
        Index("ix_investigation_timelines_incident_time", "incident_id", "event_time"),
    )


# ---------------------------------------------------------------------------
# Analyst Notes
# ---------------------------------------------------------------------------

class AnalystNote(Base, TimestampMixin, UUIDMixin):
    """Analyst investigation note."""
    __tablename__ = "analyst_notes"

    incident_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False, index=True
    )
    author_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False, index=True
    )
    content: Mapped[str] = mapped_column(Text, nullable=False)
    is_private: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    incident: Mapped["Incident"] = relationship("Incident", back_populates="notes")
    author: Mapped["User"] = relationship("User")

    __table_args__ = (
        Index("ix_analyst_notes_incident_created", "incident_id", "created_at"),
    )


# ---------------------------------------------------------------------------
# Evidence Records
# ---------------------------------------------------------------------------

class EvidenceRecord(Base, TimestampMixin, UUIDMixin):
    """Evidence attached to an incident."""
    __tablename__ = "evidence_records"

    incident_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    file_path: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    file_hash_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    collected_by_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False, index=True
    )
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    integrity_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    incident: Mapped["Incident"] = relationship("Incident", back_populates="evidence")

    __table_args__ = (
        Index("ix_evidence_records_incident", "incident_id"),
    )


# ---------------------------------------------------------------------------
# Threat Intelligence
# ---------------------------------------------------------------------------

class ThreatIndicator(Base, TimestampMixin, UUIDMixin):
    """Threat intelligence indicator (IOC)."""
    __tablename__ = "threat_indicators"

    indicator_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)  # ip, domain, url, hash
    value: Mapped[str] = mapped_column(String(500), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(100), nullable=False)  # virustotal, abuseipdb, misp, local
    confidence: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)  # 0-100
    reputation: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    source_metadata: Mapped[Optional[dict]] = mapped_column(JSONB, default=dict)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    __table_args__ = (
        Index("ix_threat_indicators_type_value", "indicator_type", "value"),
        Index("ix_threat_indicators_expires", "expires_at"),
    )


# ---------------------------------------------------------------------------
# MITRE ATT&CK
# ---------------------------------------------------------------------------

class MITRETechnique(Base, TimestampMixin, UUIDMixin):
    """MITRE ATT&CK technique or sub-technique."""
    __tablename__ = "mitre_techniques"

    technique_id: Mapped[str] = mapped_column(String(20), unique=True, nullable=False, index=True)  # T1059, T1059.001
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    tactic: Mapped[str] = mapped_column(String(50), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    version: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)

    __table_args__ = (
        Index("ix_mitre_techniques_tactic", "tactic"),
    )


# ---------------------------------------------------------------------------
# SLA
# ---------------------------------------------------------------------------

class SLAPolicy(Base, TimestampMixin, UUIDMixin):
    """SLA policy per severity."""
    __tablename__ = "sla_policies"

    severity: Mapped[str] = mapped_column(String(20), unique=True, nullable=False, index=True)
    acknowledgment_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    investigation_target_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    incidents: Mapped[List["Incident"]] = relationship("Incident", back_populates="sla_policy")
    escalations: Mapped[List["Escalation"]] = relationship("Escalation", back_populates="sla_policy")


class Escalation(Base, TimestampMixin, UUIDMixin):
    """SLA escalation record."""
    __tablename__ = "escalations"

    incident_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False, index=True
    )
    sla_policy_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("sla_policies.id", ondelete="CASCADE"),
        nullable=False, index=True
    )
    escalation_level: Mapped[int] = mapped_column(Integer, nullable=False)  # 1=L1, 2=L2, 3=L3, 4=manager
    escalated_to_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True, index=True
    )
    reason: Mapped[str] = mapped_column(String(255), nullable=False)
    escalated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    incident: Mapped["Incident"] = relationship("Incident", back_populates="escalations")
    sla_policy: Mapped["SLAPolicy"] = relationship("SLAPolicy", back_populates="escalations")


# ---------------------------------------------------------------------------
# SOAR
# ---------------------------------------------------------------------------

class SOARPlaybook(Base, TimestampMixin, UUIDMixin):
    """SOAR playbook definition."""
    __tablename__ = "soar_playbooks"

    playbook_id: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    definition: Mapped[dict] = mapped_column(JSONB, default=dict)  # steps, conditions, etc.
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    executions: Mapped[List["SOARExecution"]] = relationship(
        "SOARExecution", back_populates="playbook"
    )


class SOARExecution(Base, TimestampMixin, UUIDMixin):
    """SOAR playbook execution history."""
    __tablename__ = "soar_executions"

    playbook_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("soar_playbooks.id", ondelete="CASCADE"),
        nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(20), nullable=False, index=True)  # running, completed, failed, cancelled
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    result: Mapped[Optional[dict]] = mapped_column(JSONB, default=dict)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    playbook: Mapped["SOARPlaybook"] = relationship("SOARPlaybook", back_populates="executions")


# ---------------------------------------------------------------------------
# Approval Requests
# ---------------------------------------------------------------------------

class ApprovalRequest(Base, TimestampMixin, UUIDMixin):
    """Human approval request for disruptive SOAR actions."""
    __tablename__ = "approval_requests"

    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    action_type: Mapped[str] = mapped_column(String(100), nullable=False)  # isolate_endpoint, disable_account, block_ip
    target: Mapped[str] = mapped_column(String(255), nullable=False)
    requested_by_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False, index=True
    )
    approved_by_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True, index=True
    )
    status: Mapped[str] = mapped_column(
        String(20), default="pending", nullable=False, index=True
    )  # pending, approved, rejected, expired
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    requested_by: Mapped["User"] = relationship(
        "User", foreign_keys=[requested_by_id], back_populates="approval_requests_requested"
    )
    approved_by: Mapped[Optional["User"]] = relationship(
        "User", foreign_keys=[approved_by_id], back_populates="approval_requests_approved"
    )


# ---------------------------------------------------------------------------
# Audit Logs
# ---------------------------------------------------------------------------

class AuditLog(Base, TimestampMixin, UUIDMixin):
    """Immutable audit trail entry."""
    __tablename__ = "audit_logs"

    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True, index=True
    )
    action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(100), nullable=False)
    resource_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    details: Mapped[Optional[dict]] = mapped_column(JSONB, default=dict)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)

    __table_args__ = (
        Index("ix_audit_logs_user_action", "user_id", "action"),
        Index("ix_audit_logs_created_at", "created_at"),
    )


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

class Report(Base, TimestampMixin, UUIDMixin):
    """Generated report metadata."""
    __tablename__ = "reports"

    title: Mapped[str] = mapped_column(String(255), nullable=False)
    report_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)  # incident, daily, weekly, executive, etc.
    generated_by_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False, index=True
    )
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    file_path: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    format: Mapped[str] = mapped_column(String(20), default="pdf", nullable=False)
    parameters: Mapped[Optional[dict]] = mapped_column(JSONB, default=dict)

    __table_args__ = (
        Index("ix_reports_type_generated", "report_type", "generated_at"),
    )


# ---------------------------------------------------------------------------
# Connector Health
# ---------------------------------------------------------------------------

class ConnectorHealth(Base, TimestampMixin, UUIDMixin):
    """Connector health status."""
    __tablename__ = "connector_health"

    connector_name: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, index=True)  # live, simulated, disabled, disconnected
    last_sync_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    details: Mapped[Optional[dict]] = mapped_column(JSONB, default=dict)

    __table_args__ = (
        Index("ix_connector_health_name_status", "connector_name", "status"),
    )


# Backward-reference population (User relationships)
User.incidents_assigned = relationship(
    "Incident", foreign_keys=[Incident.assigned_to_id], back_populates="assigned_to"
)
User.incidents_created = relationship(
    "Incident", foreign_keys=[Incident.assigned_by_id], back_populates="assigned_by"
)
User.approval_requests_requested = relationship(
    "ApprovalRequest", foreign_keys=[ApprovalRequest.requested_by_id],
    back_populates="requested_by"
)
User.approval_requests_approved = relationship(
    "ApprovalRequest", foreign_keys=[ApprovalRequest.approved_by_id],
    back_populates="approved_by"
)
