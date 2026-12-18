"""Pydantic request/response schemas for SentinelForge.

Shared base classes and reusable pagination/sorting helpers.
"""

from datetime import datetime
from typing import Any, Generic, List, Optional, TypeVar
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


# ---------------------------------------------------------------------------
# Base schema
# ---------------------------------------------------------------------------

class BaseSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------------------------------------------------------------------------
# Pagination
# ---------------------------------------------------------------------------

T = TypeVar("T")


class PaginationParams(BaseModel):
    page: int = Field(default=1, ge=1, description="Page number (1-based)")
    page_size: int = Field(default=50, ge=1, le=1000, description="Items per page")


class SortParams(BaseModel):
    sort_by: Optional[str] = Field(default=None, description="Field to sort by")
    sort_order: str = Field(default="asc", pattern="^(asc|desc)$")


class PaginatedResponse(BaseSchema, Generic[T]):
    items: List[T]
    total: int
    page: int
    page_size: int
    pages: int


def paginate(query, page: int, page_size: int):
    """Apply pagination to a SQLAlchemy select query."""
    from sqlalchemy import select, func
    from app.core.database import AsyncSession

    offset = (page - 1) * page_size
    return query.offset(offset).limit(page_size)


# ---------------------------------------------------------------------------
# Standard API envelope
# ---------------------------------------------------------------------------

class APIResponse(BaseSchema, Generic[T]):
    success: bool = True
    data: Optional[T] = None
    error: Optional[dict] = None
    meta: Optional[dict] = None


class ErrorDetail(BaseSchema):
    code: str
    message: str
    details: Optional[dict] = None


# ---------------------------------------------------------------------------
# Roles
# ---------------------------------------------------------------------------

class RoleBase(BaseSchema):
    name: str
    description: Optional[str] = None
    permissions: List[str] = Field(default_factory=list)


class RoleCreate(RoleBase):
    pass


class RoleUpdate(BaseSchema):
    name: Optional[str] = None
    description: Optional[str] = None
    permissions: Optional[List[str]] = None


class RoleResponse(RoleBase):
    id: UUID
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------

class UserBase(BaseSchema):
    username: str
    email: str
    is_active: bool = True
    is_superuser: bool = False


class UserCreate(UserBase):
    password: str = Field(..., min_length=8)


class UserUpdate(BaseSchema):
    email: Optional[str] = None
    is_active: Optional[bool] = None
    is_superuser: Optional[bool] = None


class UserResponse(UserBase):
    id: UUID
    last_login_at: Optional[datetime] = None
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Assets
# ---------------------------------------------------------------------------

class AssetBase(BaseSchema):
    hostname: str
    ip_address: Optional[str] = None
    os: Optional[str] = None
    asset_type: Optional[str] = None
    criticality: str = "medium"
    is_monitored: bool = True
    source_metadata: Optional[dict] = None


class AssetCreate(AssetBase):
    pass


class AssetUpdate(BaseSchema):
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    os: Optional[str] = None
    asset_type: Optional[str] = None
    criticality: Optional[str] = None
    is_monitored: Optional[bool] = None
    source_metadata: Optional[dict] = None


class AssetResponse(AssetBase):
    id: UUID
    last_seen_at: Optional[datetime] = None
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Security Events
# ---------------------------------------------------------------------------

class SecurityEventBase(BaseSchema):
    event_id: str
    correlation_id: Optional[str] = None
    source: str
    source_event_id: Optional[str] = None
    event_time: datetime
    event_category: str
    event_type: str
    severity: str
    is_simulated: bool = False
    actor: Optional[dict] = None
    asset: Optional[dict] = None
    process: Optional[dict] = None
    network: Optional[dict] = None
    dns: Optional[dict] = None
    file: Optional[dict] = None
    email: Optional[dict] = None
    cloud: Optional[dict] = None
    source_metadata: Optional[dict] = None
    tags: Optional[List[str]] = None


class SecurityEventCreate(SecurityEventBase):
    pass


class SecurityEventUpdate(BaseSchema):
    event_id: Optional[str] = None
    correlation_id: Optional[str] = None
    source: Optional[str] = None
    source_event_id: Optional[str] = None
    event_time: Optional[datetime] = None
    event_category: Optional[str] = None
    event_type: Optional[str] = None
    severity: Optional[str] = None
    is_simulated: Optional[bool] = None
    actor: Optional[dict] = None
    asset: Optional[dict] = None
    process: Optional[dict] = None
    network: Optional[dict] = None
    dns: Optional[dict] = None
    file: Optional[dict] = None
    email: Optional[dict] = None
    cloud: Optional[dict] = None
    source_metadata: Optional[dict] = None
    tags: Optional[List[str]] = None


class SecurityEventResponse(SecurityEventBase):
    id: UUID
    ingestion_time: datetime
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Detection Rules
# ---------------------------------------------------------------------------

class DetectionRuleBase(BaseSchema):
    rule_id: str
    name: str
    description: Optional[str] = None
    rule_type: str
    query: str
    severity: str
    mitre_technique_id: Optional[str] = None
    mitre_tactic: Optional[str] = None
    required_telemetry: Optional[List[str]] = None
    is_enabled: bool = True
    version: int = 1
    investigation_guidance: Optional[str] = None
    false_positive_notes: Optional[str] = None
    is_validated: bool = False


class DetectionRuleCreate(DetectionRuleBase):
    pass


class DetectionRuleUpdate(BaseSchema):
    name: Optional[str] = None
    description: Optional[str] = None
    query: Optional[str] = None
    severity: Optional[str] = None
    is_enabled: Optional[bool] = None
    is_validated: Optional[bool] = None


class DetectionRuleResponse(DetectionRuleBase):
    id: UUID
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Security Alerts
# ---------------------------------------------------------------------------

class SecurityAlertBase(BaseSchema):
    alert_id: str
    rule_id: Optional[UUID] = None
    title: str
    description: Optional[str] = None
    severity: str
    risk_score: float = 0.0
    status: str = "new"
    is_false_positive: bool = False
    is_simulated: bool = False
    mitre_techniques: Optional[List[str]] = None
    risk_explanation: Optional[dict] = None


class SecurityAlertCreate(SecurityAlertBase):
    pass


class SecurityAlertUpdate(BaseSchema):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    is_false_positive: Optional[bool] = None
    risk_score: Optional[float] = None


class SecurityAlertResponse(SecurityAlertBase):
    id: UUID
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------

class IncidentBase(BaseSchema):
    incident_id: str
    title: str
    description: Optional[str] = None
    severity: str
    status: str = "new"
    assigned_to_id: Optional[UUID] = None
    sla_policy_id: Optional[UUID] = None
    root_cause: Optional[str] = None
    is_false_positive: bool = False
    mitre_techniques: Optional[List[str]] = None


class IncidentCreate(IncidentBase):
    pass


class IncidentUpdate(BaseSchema):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    assigned_to_id: Optional[UUID] = None
    sla_policy_id: Optional[UUID] = None
    root_cause: Optional[str] = None
    is_false_positive: Optional[bool] = None


class IncidentResponse(IncidentBase):
    id: UUID
    assigned_by_id: Optional[UUID] = None
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Investigation Timeline
# ---------------------------------------------------------------------------

class InvestigationTimelineBase(BaseSchema):
    event_time: datetime
    title: str
    description: Optional[str] = None
    event_type: str
    source: Optional[str] = None


class InvestigationTimelineCreate(InvestigationTimelineBase):
    pass


class InvestigationTimelineUpdate(BaseSchema):
    event_time: Optional[datetime] = None
    title: Optional[str] = None
    description: Optional[str] = None
    event_type: Optional[str] = None
    source: Optional[str] = None


class InvestigationTimelineResponse(InvestigationTimelineBase):
    id: UUID
    incident_id: UUID
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Analyst Notes
# ---------------------------------------------------------------------------

class AnalystNoteBase(BaseSchema):
    content: str
    is_private: bool = False


class AnalystNoteCreate(AnalystNoteBase):
    pass


class AnalystNoteUpdate(BaseSchema):
    content: Optional[str] = None
    is_private: Optional[bool] = None


class AnalystNoteResponse(AnalystNoteBase):
    id: UUID
    incident_id: UUID
    author_id: UUID
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Evidence Records
# ---------------------------------------------------------------------------

class EvidenceRecordBase(BaseSchema):
    title: str
    description: Optional[str] = None
    file_path: Optional[str] = None
    file_hash_sha256: Optional[str] = None
    integrity_verified: bool = False


class EvidenceRecordCreate(EvidenceRecordBase):
    pass


class EvidenceRecordUpdate(BaseSchema):
    title: Optional[str] = None
    description: Optional[str] = None
    file_path: Optional[str] = None
    file_hash_sha256: Optional[str] = None
    integrity_verified: Optional[bool] = None


class EvidenceRecordResponse(EvidenceRecordBase):
    id: UUID
    incident_id: UUID
    collected_by_id: UUID
    collected_at: datetime
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Threat Indicators
# ---------------------------------------------------------------------------

class ThreatIndicatorBase(BaseSchema):
    indicator_type: str
    value: str
    source: str
    confidence: Optional[int] = None
    reputation: Optional[str] = None
    expires_at: Optional[datetime] = None
    source_metadata: Optional[dict] = None
    is_simulated: bool = False


class ThreatIndicatorCreate(ThreatIndicatorBase):
    pass


class ThreatIndicatorUpdate(BaseSchema):
    indicator_type: Optional[str] = None
    value: Optional[str] = None
    source: Optional[str] = None
    confidence: Optional[int] = None
    reputation: Optional[str] = None
    expires_at: Optional[datetime] = None
    source_metadata: Optional[dict] = None
    is_simulated: Optional[bool] = None


class ThreatIndicatorResponse(ThreatIndicatorBase):
    id: UUID
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# MITRE Techniques
# ---------------------------------------------------------------------------

class MITRETechniqueBase(BaseSchema):
    technique_id: str
    name: str
    tactic: str
    description: Optional[str] = None
    version: Optional[str] = None


class MITRETechniqueCreate(MITRETechniqueBase):
    pass


class MITRETechniqueUpdate(BaseSchema):
    technique_id: Optional[str] = None
    name: Optional[str] = None
    tactic: Optional[str] = None
    description: Optional[str] = None
    version: Optional[str] = None


class MITRETechniqueResponse(MITRETechniqueBase):
    id: UUID
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# SLA Policies
# ---------------------------------------------------------------------------

class SLAPolicyBase(BaseSchema):
    severity: str
    acknowledgment_minutes: int
    investigation_target_minutes: int
    is_active: bool = True


class SLAPolicyCreate(SLAPolicyBase):
    pass


class SLAPolicyUpdate(BaseSchema):
    acknowledgment_minutes: Optional[int] = None
    investigation_target_minutes: Optional[int] = None
    is_active: Optional[bool] = None


class SLAPolicyResponse(SLAPolicyBase):
    id: UUID
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Escalations
# ---------------------------------------------------------------------------

class EscalationBase(BaseSchema):
    incident_id: UUID
    sla_policy_id: UUID
    escalation_level: int
    escalated_to_id: Optional[UUID] = None
    reason: str


class EscalationCreate(EscalationBase):
    pass


class EscalationUpdate(BaseSchema):
    incident_id: Optional[UUID] = None
    sla_policy_id: Optional[UUID] = None
    escalation_level: Optional[int] = None
    escalated_to_id: Optional[UUID] = None
    reason: Optional[str] = None


class EscalationResponse(EscalationBase):
    id: UUID
    escalated_at: datetime
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# SOAR Playbooks
# ---------------------------------------------------------------------------

class SOARPlaybookBase(BaseSchema):
    playbook_id: str
    name: str
    description: Optional[str] = None
    definition: Optional[dict] = None
    is_enabled: bool = True
    requires_approval: bool = False


class SOARPlaybookCreate(SOARPlaybookBase):
    pass


class SOARPlaybookUpdate(BaseSchema):
    name: Optional[str] = None
    description: Optional[str] = None
    definition: Optional[dict] = None
    is_enabled: Optional[bool] = None
    requires_approval: Optional[bool] = None


class SOARPlaybookResponse(SOARPlaybookBase):
    id: UUID
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# SOAR Executions
# ---------------------------------------------------------------------------

class SOARExecutionBase(BaseSchema):
    playbook_id: UUID
    status: str
    result: Optional[dict] = None
    error_message: Optional[str] = None


class SOARExecutionCreate(SOARExecutionBase):
    pass


class SOARExecutionUpdate(BaseSchema):
    playbook_id: Optional[UUID] = None
    status: Optional[str] = None
    result: Optional[dict] = None
    error_message: Optional[str] = None


class SOARExecutionResponse(SOARExecutionBase):
    id: UUID
    started_at: datetime
    completed_at: Optional[datetime] = None
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Approval Requests
# ---------------------------------------------------------------------------

class ApprovalRequestBase(BaseSchema):
    title: str
    description: Optional[str] = None
    action_type: str
    target: str


class ApprovalRequestCreate(ApprovalRequestBase):
    pass


class ApprovalRequestUpdate(BaseSchema):
    status: str  # approved, rejected


class ApprovalRequestResponse(ApprovalRequestBase):
    id: UUID
    requested_by_id: UUID
    approved_by_id: Optional[UUID] = None
    status: str
    decided_at: Optional[datetime] = None
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Audit Logs
# ---------------------------------------------------------------------------

class AuditLogBase(BaseSchema):
    user_id: Optional[UUID] = None
    action: str
    resource_type: str
    resource_id: Optional[str] = None
    details: Optional[dict] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None


class AuditLogCreate(AuditLogBase):
    pass


class AuditLogUpdate(BaseSchema):
    action: Optional[str] = None
    resource_type: Optional[str] = None
    resource_id: Optional[str] = None
    details: Optional[dict] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None


class AuditLogResponse(AuditLogBase):
    id: UUID
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

class ReportBase(BaseSchema):
    title: str
    report_type: str
    format: str = "pdf"
    parameters: Optional[dict] = None


class ReportCreate(ReportBase):
    pass


class ReportUpdate(BaseSchema):
    title: Optional[str] = None
    report_type: Optional[str] = None
    format: Optional[str] = None
    parameters: Optional[dict] = None


class ReportResponse(ReportBase):
    id: UUID
    generated_by_id: UUID
    generated_at: datetime
    file_path: Optional[str] = None
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Connector Health
# ---------------------------------------------------------------------------

class ConnectorHealthBase(BaseSchema):
    connector_name: str
    status: str  # live, simulated, disabled, disconnected
    last_sync_at: Optional[datetime] = None
    error_message: Optional[str] = None
    details: Optional[dict] = None


class ConnectorHealthCreate(ConnectorHealthBase):
    pass


class ConnectorHealthUpdate(BaseSchema):
    status: Optional[str] = None
    last_sync_at: Optional[datetime] = None
    error_message: Optional[str] = None
    details: Optional[dict] = None


class ConnectorHealthResponse(ConnectorHealthBase):
    id: UUID
    created_at: datetime
    updated_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Detection Rule Execution
# ---------------------------------------------------------------------------

class DetectionExecutionBase(BaseSchema):
    rule_id: UUID
    events_matched: int = 0
    alerts_generated: int = 0
    status: str = "completed"
    error_message: Optional[str] = None


class DetectionExecutionResponse(DetectionExecutionBase):
    id: UUID
    executed_at: datetime
    created_at: datetime
    updated_at: Optional[datetime] = None

