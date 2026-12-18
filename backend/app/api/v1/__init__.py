"""API v1 router — aggregates all domain routers.

Each domain router provides standard CRUD (list/get/create/update/delete)
with pagination, filtering, sorting, and search. Custom business logic
(endpoints for auth, incidents, SOAR, AI, etc.) is added as phases progress.
"""

from fastapi import APIRouter

from app.api.router_factory import make_crud_router
from app.services.crud import CRUDBase
from app.models.base import (
    Role, User, Asset, SecurityEvent, DetectionRule, SecurityAlert,
    Incident, InvestigationTimeline, AnalystNote, EvidenceRecord,
    ThreatIndicator, MITRETechnique, SLAPolicy, Escalation,
    SOARPlaybook, SOARExecution, ApprovalRequest, AuditLog,
    Report, ConnectorHealth,
)
from app.schemas import (
    RoleCreate, RoleUpdate, RoleResponse,
    UserCreate, UserUpdate, UserResponse,
    AssetCreate, AssetUpdate, AssetResponse,
    SecurityEventCreate, SecurityEventUpdate, SecurityEventResponse,
    DetectionRuleCreate, DetectionRuleUpdate, DetectionRuleResponse,
    SecurityAlertCreate, SecurityAlertUpdate, SecurityAlertResponse,
    IncidentCreate, IncidentUpdate, IncidentResponse,
    InvestigationTimelineCreate, InvestigationTimelineUpdate, InvestigationTimelineResponse,
    AnalystNoteCreate, AnalystNoteUpdate, AnalystNoteResponse,
    EvidenceRecordCreate, EvidenceRecordUpdate, EvidenceRecordResponse,
    ThreatIndicatorCreate, ThreatIndicatorUpdate, ThreatIndicatorResponse,
    MITRETechniqueCreate, MITRETechniqueUpdate, MITRETechniqueResponse,
    SLAPolicyCreate, SLAPolicyUpdate, SLAPolicyResponse,
    EscalationCreate, EscalationUpdate, EscalationResponse,
    SOARPlaybookCreate, SOARPlaybookUpdate, SOARPlaybookResponse,
    SOARExecutionCreate, SOARExecutionUpdate, SOARExecutionResponse,
    ApprovalRequestCreate, ApprovalRequestUpdate, ApprovalRequestResponse,
    AuditLogCreate, AuditLogUpdate, AuditLogResponse,
    ReportCreate, ReportUpdate, ReportResponse,
    ConnectorHealthCreate, ConnectorHealthUpdate, ConnectorHealthResponse,
)

api_router = APIRouter()

# ---------------------------------------------------------------------------
# Roles
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/roles",
        tags=["roles"],
        crud=CRUDBase(Role),
        create_schema=RoleCreate,
        update_schema=RoleUpdate,
        response_schema=RoleResponse,
        search_fields=["name", "description"],
        filter_fields=["name"],
        allow_delete=False,
    )
)

# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/users",
        tags=["users"],
        crud=CRUDBase(User),
        create_schema=UserCreate,
        update_schema=UserUpdate,
        response_schema=UserResponse,
        search_fields=["username", "email"],
        filter_fields=["is_active", "is_superuser"],
        allow_delete=False,
    )
)

# ---------------------------------------------------------------------------
# Assets
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/assets",
        tags=["assets"],
        crud=CRUDBase(Asset),
        create_schema=AssetCreate,
        update_schema=AssetUpdate,
        response_schema=AssetResponse,
        search_fields=["hostname", "ip_address", "os"],
        filter_fields=["criticality", "is_monitored", "asset_type"],
    )
)

# ---------------------------------------------------------------------------
# Security Events
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/events",
        tags=["events"],
        crud=CRUDBase(SecurityEvent),
        create_schema=SecurityEventCreate,
        update_schema=SecurityEventUpdate,
        response_schema=SecurityEventResponse,
        search_fields=["event_id", "event_type"],
        filter_fields=["source", "event_category", "severity", "is_simulated"],
    )
)

# ---------------------------------------------------------------------------
# Detection Rules
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/detections",
        tags=["detections"],
        crud=CRUDBase(DetectionRule),
        create_schema=DetectionRuleCreate,
        update_schema=DetectionRuleUpdate,
        response_schema=DetectionRuleResponse,
        search_fields=["rule_id", "name", "description"],
        filter_fields=["rule_type", "severity", "is_enabled", "is_validated"],
    )
)

# ---------------------------------------------------------------------------
# Security Alerts
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/alerts",
        tags=["alerts"],
        crud=CRUDBase(SecurityAlert),
        create_schema=SecurityAlertCreate,
        update_schema=SecurityAlertUpdate,
        response_schema=SecurityAlertResponse,
        search_fields=["alert_id", "title", "description"],
        filter_fields=["severity", "status", "is_false_positive", "is_simulated"],
    )
)

# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/incidents",
        tags=["incidents"],
        crud=CRUDBase(Incident),
        create_schema=IncidentCreate,
        update_schema=IncidentUpdate,
        response_schema=IncidentResponse,
        search_fields=["incident_id", "title", "description"],
        filter_fields=["severity", "status", "assigned_to_id", "is_false_positive"],
    )
)

# ---------------------------------------------------------------------------
# Investigation Timelines
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/timelines",
        tags=["timelines"],
        crud=CRUDBase(InvestigationTimeline),
        create_schema=InvestigationTimelineCreate,
        update_schema=InvestigationTimelineUpdate,
        response_schema=InvestigationTimelineResponse,
        search_fields=["title", "description"],
        filter_fields=["incident_id", "event_type"],
    )
)

# ---------------------------------------------------------------------------
# Analyst Notes
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/notes",
        tags=["notes"],
        crud=CRUDBase(AnalystNote),
        create_schema=AnalystNoteCreate,
        update_schema=AnalystNoteUpdate,
        response_schema=AnalystNoteResponse,
        search_fields=["content"],
        filter_fields=["incident_id", "is_private"],
    )
)

# ---------------------------------------------------------------------------
# Evidence Records
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/evidence",
        tags=["evidence"],
        crud=CRUDBase(EvidenceRecord),
        create_schema=EvidenceRecordCreate,
        update_schema=EvidenceRecordUpdate,
        response_schema=EvidenceRecordResponse,
        search_fields=["title", "description"],
        filter_fields=["incident_id", "integrity_verified"],
    )
)

# ---------------------------------------------------------------------------
# Threat Indicators
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/indicators",
        tags=["indicators"],
        crud=CRUDBase(ThreatIndicator),
        create_schema=ThreatIndicatorCreate,
        update_schema=ThreatIndicatorUpdate,
        response_schema=ThreatIndicatorResponse,
        search_fields=["value"],
        filter_fields=["indicator_type", "source", "is_simulated"],
    )
)

# ---------------------------------------------------------------------------
# MITRE ATT&CK (handled by custom mitre_router below)
# ---------------------------------------------------------------------------
# Note: CRUD router for MITRE techniques is NOT registered here to avoid
# route conflicts with the custom mitre_router which has more specific paths
# like /api/v1/mitre/techniques and /api/v1/mitre/techniques/{technique_id}

# ---------------------------------------------------------------------------
# SLA Policies
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/sla",
        tags=["sla"],
        crud=CRUDBase(SLAPolicy),
        create_schema=SLAPolicyCreate,
        update_schema=SLAPolicyUpdate,
        response_schema=SLAPolicyResponse,
        search_fields=["severity"],
        filter_fields=["severity", "is_active"],
    )
)

# ---------------------------------------------------------------------------
# Escalations
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/escalations",
        tags=["escalations"],
        crud=CRUDBase(Escalation),
        create_schema=EscalationCreate,
        update_schema=EscalationUpdate,
        response_schema=EscalationResponse,
        search_fields=["reason"],
        filter_fields=["incident_id", "escalation_level"],
    )
)

# ---------------------------------------------------------------------------
# SOAR Playbooks
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/soar/playbooks",
        tags=["soar"],
        crud=CRUDBase(SOARPlaybook),
        create_schema=SOARPlaybookCreate,
        update_schema=SOARPlaybookUpdate,
        response_schema=SOARPlaybookResponse,
        search_fields=["playbook_id", "name", "description"],
        filter_fields=["is_enabled", "requires_approval"],
    )
)

# ---------------------------------------------------------------------------
# SOAR Executions
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/soar/executions",
        tags=["soar"],
        crud=CRUDBase(SOARExecution),
        create_schema=SOARExecutionCreate,
        update_schema=SOARExecutionUpdate,
        response_schema=SOARExecutionResponse,
        search_fields=["status"],
        filter_fields=["playbook_id", "status"],
    )
)

# ---------------------------------------------------------------------------
# Approval Requests
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/approvals",
        tags=["approvals"],
        crud=CRUDBase(ApprovalRequest),
        create_schema=ApprovalRequestCreate,
        update_schema=ApprovalRequestUpdate,
        response_schema=ApprovalRequestResponse,
        search_fields=["title", "action_type"],
        filter_fields=["status", "action_type"],
    )
)

# ---------------------------------------------------------------------------
# Audit Logs (read-only: no create/update/delete via API)
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/audit",
        tags=["audit"],
        crud=CRUDBase(AuditLog),
        create_schema=AuditLogCreate,
        update_schema=AuditLogUpdate,
        response_schema=AuditLogResponse,
        search_fields=["action", "resource_type"],
        filter_fields=["user_id", "action", "resource_type"],
        allow_delete=False,
    )
)

# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/reports",
        tags=["reports"],
        crud=CRUDBase(Report),
        create_schema=ReportCreate,
        update_schema=ReportUpdate,
        response_schema=ReportResponse,
        search_fields=["title"],
        filter_fields=["report_type", "format"],
    )
)

# ---------------------------------------------------------------------------
# Connector Health
# ---------------------------------------------------------------------------
api_router.include_router(
    make_crud_router(
        prefix="/connectors",
        tags=["connectors"],
        crud=CRUDBase(ConnectorHealth),
        create_schema=ConnectorHealthCreate,
        update_schema=ConnectorHealthUpdate,
        response_schema=ConnectorHealthResponse,
        search_fields=["connector_name"],
        filter_fields=["status"],
    )
)

# ---------------------------------------------------------------------------
# Connector operations (connect/disconnect/health/fetch)
# ---------------------------------------------------------------------------
from app.api.v1.connector_ops import router as connector_ops_router

api_router.include_router(connector_ops_router)

# ---------------------------------------------------------------------------
# Simulation (synthetic telemetry generator)
# ---------------------------------------------------------------------------
from app.api.v1.simulation import router as simulation_router

api_router.include_router(simulation_router)

# ---------------------------------------------------------------------------
# Detection engineering
# ---------------------------------------------------------------------------
from app.api.v1.detection import router as detection_router

api_router.include_router(detection_router)

# ---------------------------------------------------------------------------
# Centralized log ingestion
# ---------------------------------------------------------------------------
from app.api.v1.ingestion import router as ingestion_router

api_router.include_router(ingestion_router)

# ---------------------------------------------------------------------------
# Threat intelligence
# ---------------------------------------------------------------------------
from app.api.v1.intelligence import router as intelligence_router

api_router.include_router(intelligence_router)

# ---------------------------------------------------------------------------
# MITRE ATT&CK
# ---------------------------------------------------------------------------
from app.api.v1.mitre import router as mitre_router

api_router.include_router(mitre_router)

# ---------------------------------------------------------------------------
# Risk scoring and correlation
# ---------------------------------------------------------------------------
from app.api.v1.risk_scoring import router as risk_scoring_router

api_router.include_router(risk_scoring_router)

# ---------------------------------------------------------------------------
# SLA tracking and escalation
# ---------------------------------------------------------------------------
from app.api.v1.sla import router as sla_router

api_router.include_router(sla_router)

# ---------------------------------------------------------------------------
# Incident management
# ---------------------------------------------------------------------------
from app.api.v1.incidents import router as incidents_router

api_router.include_router(incidents_router)

# ---------------------------------------------------------------------------
# User and Entity Behavior Analytics (UEBA)
# ---------------------------------------------------------------------------
from app.api.v1.ueba import router as ueba_router

api_router.include_router(ueba_router)
