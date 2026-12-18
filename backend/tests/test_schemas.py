"""Unit tests for SentinelForge models and schemas.

These tests do not require a live database — they validate model
construction, schema validation, and Pydantic serialization.
"""

from datetime import datetime, timezone
from uuid import uuid4

import pytest

from app.schemas import (
    RoleCreate, RoleResponse,
    UserCreate, UserResponse,
    AssetCreate, AssetResponse,
    SecurityEventCreate, SecurityEventResponse,
    DetectionRuleCreate, DetectionRuleResponse,
    SecurityAlertCreate, SecurityAlertResponse,
    IncidentCreate, IncidentResponse,
    SLAPolicyCreate, SLAPolicyResponse,
    ConnectorHealthCreate, ConnectorHealthResponse,
    APIResponse,
)


# ---------------------------------------------------------------------------
# Role schemas
# ---------------------------------------------------------------------------

def test_role_create_valid():
    role = RoleCreate(name="SOC Analyst L1", permissions=["view_incidents"])
    assert role.name == "SOC Analyst L1"
    assert role.permissions == ["view_incidents"]


def test_role_response_from_attributes():
    role = RoleResponse(
        id=uuid4(),
        name="Auditor",
        description="Read-only",
        permissions=["view_audit"],
        created_at=datetime.now(timezone.utc),
        updated_at=None,
    )
    assert role.name == "Auditor"


# ---------------------------------------------------------------------------
# User schemas
# ---------------------------------------------------------------------------

def test_user_create_requires_password():
    user = UserCreate(username="analyst1", email="a@example.com", password="securepass123")
    assert user.username == "analyst1"
    assert user.password == "securepass123"


def test_user_create_password_too_short():
    with pytest.raises(Exception):
        UserCreate(username="x", email="x@example.com", password="short")


# ---------------------------------------------------------------------------
# Asset schemas
# ---------------------------------------------------------------------------

def test_asset_create_defaults():
    asset = AssetCreate(hostname="ws-01", criticality="high")
    assert asset.hostname == "ws-01"
    assert asset.criticality == "high"
    assert asset.is_monitored is True


# ---------------------------------------------------------------------------
# Security event schemas
# ---------------------------------------------------------------------------

def test_security_event_create_simulated_flag():
    event = SecurityEventCreate(
        event_id="evt-001",
        source="simulation",
        event_time=datetime.now(timezone.utc),
        event_category="authentication",
        event_type="failed_login",
        severity="medium",
        is_simulated=True,
    )
    assert event.is_simulated is True
    assert event.source == "simulation"


# ---------------------------------------------------------------------------
# Detection rule schemas
# ---------------------------------------------------------------------------

def test_detection_rule_create():
    rule = DetectionRuleCreate(
        rule_id="DR-001",
        name="Brute force detection",
        rule_type="native",
        query="count(failed_login) > 5",
        severity="high",
        mitre_technique_id="T1110",
        is_validated=True,
    )
    assert rule.rule_id == "DR-001"
    assert rule.is_validated is True


# ---------------------------------------------------------------------------
# Security alert schemas
# ---------------------------------------------------------------------------

def test_security_alert_create():
    alert = SecurityAlertCreate(
        alert_id="ALT-001",
        title="Suspicious PowerShell",
        severity="high",
        risk_score=78.5,
    )
    assert alert.risk_score == 78.5
    assert alert.status == "new"


# ---------------------------------------------------------------------------
# Incident schemas
# ---------------------------------------------------------------------------

def test_incident_create():
    incident = IncidentCreate(
        incident_id="INC-001",
        title="Malware outbreak",
        severity="critical",
        status="new",
    )
    assert incident.severity == "critical"
    assert incident.status == "new"


# ---------------------------------------------------------------------------
# SLA policy schemas
# ---------------------------------------------------------------------------

def test_sla_policy_create():
    policy = SLAPolicyCreate(
        severity="P1 Critical",
        acknowledgment_minutes=5,
        investigation_target_minutes=30,
    )
    assert policy.acknowledgment_minutes == 5
    assert policy.investigation_target_minutes == 30


# ---------------------------------------------------------------------------
# Connector health schemas
# ---------------------------------------------------------------------------

def test_connector_health_simulated():
    ch = ConnectorHealthCreate(
        connector_name="wazuh",
        status="simulated",
    )
    assert ch.status == "simulated"


# ---------------------------------------------------------------------------
# API envelope
# ---------------------------------------------------------------------------

def test_api_response_envelope():
    resp = APIResponse(data={"ok": True}, meta={"page": 1})
    assert resp.success is True
    assert resp.data == {"ok": True}
    assert resp.meta == {"page": 1}


def test_api_response_error():
    resp = APIResponse(success=False, error={"code": "AUTH_FAILED", "message": "Invalid credentials"})
    assert resp.success is False
    assert resp.error["code"] == "AUTH_FAILED"
