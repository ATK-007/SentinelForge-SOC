"""Tests for SLA tracking and escalation engine.

Tests validate:
- SLA policy creation and management
- SLA tracking start, acknowledgment, investigation
- SLA deadline calculation and overdue detection
- Connector status reporting
- API route registration
"""

import pytest
from datetime import datetime, timedelta, timezone

from app.sla.engine import (
    SLAEngine,
    SLAPolicy,
    SLAStatus,
    sla_policy_manager,
    sla_engine,
    DEFAULT_SLA_POLICIES,
    SLA_SEVERITIES,
)


# ============================================================================
# SLA Policy tests
# ============================================================================

def test_sla_policy_creation():
    """Test creating an SLA policy."""
    policy = SLAPolicy(
        severity="P1 Critical",
        acknowledgment_minutes=5,
        investigation_target_minutes=30,
    )
    assert policy.severity == "P1 Critical"
    assert policy.acknowledgment_minutes == 5
    assert policy.investigation_target_minutes == 30
    assert policy.is_active is True


def test_sla_policy_manager():
    """Test SLA policy manager."""
    manager = SLAPolicyManager()
    
    # Default policies should be loaded
    policies = manager.get_all_policies()
    assert len(policies) == 4
    
    severities = [p.severity for p in policies]
    assert "P1 Critical" in severities
    assert "P2 High" in severities
    assert "P3 Medium" in severities
    assert "P4 Low" in severities

    # Get specific policy
    p1 = manager.get_policy("P1 Critical")
    assert p1 is not None
    assert p1.acknowledgment_minutes == 5
    assert p1.investigation_target_minutes == 30

    # Non-existent policy
    assert manager.get_policy("P99 Critical") is None


def test_sla_policy_create_update():
    """Test creating and updating SLA policies."""
    manager = SLAPolicyManager()
    
    # Create new policy
    policy = manager.create_or_update_policy(
        severity="P1 Critical",
        acknowledgment_minutes=10,
        investigation_target_minutes=60,
    )
    assert policy.acknowledgment_minutes == 10
    assert policy.investigation_target_minutes == 60

    # Update existing policy
    updated = manager.create_or_update_policy(
        severity="P1 Critical",
        acknowledgment_minutes=15,
        investigation_target_minutes=120,
    )
    assert updated.acknowledgment_minutes == 15
    assert updated.investigation_target_minutes == 120

    # Delete policy
    assert manager.delete_policy("P1 Critical") is True
    assert manager.get_policy("P1 Critical") is None
    assert manager.delete_policy("P99") is False


def test_default_sla_policies():
    """Test default SLA policy values."""
    assert DEFAULT_SLA_POLICIES["P1 Critical"]["acknowledgment_minutes"] == 5
    assert DEFAULT_SLA_POLICIES["P1 Critical"]["investigation_target_minutes"] == 30
    assert DEFAULT_SLA_POLICIES["P2 High"]["acknowledgment_minutes"] == 15
    assert DEFAULT_SLA_POLICIES["P2 High"]["investigation_target_minutes"] == 60
    assert DEFAULT_SLA_POLICIES["P3 Medium"]["acknowledgment_minutes"] == 30
    assert DEFAULT_SLA_POLICIES["P3 Medium"]["investigation_target_minutes"] == 240
    assert DEFAULT_SLA_POLICIES["P4 Low"]["acknowledgment_minutes"] == 60
    assert DEFAULT_SLA_POLICIES["P4 Low"]["investigation_target_minutes"] == 1440


# ============================================================================
# SLA Engine tests
# ============================================================================

def test_sla_engine_start_tracking():
    """Test starting SLA tracking for an incident."""
    engine = SLAEngine(sla_policy_manager)
    
    now = datetime.now(timezone.utc)
    status = engine.start_sla_tracking(
        incident_id="INC-001",
        severity="P1 Critical",
        created_at=now,
    )
    
    assert status.incident_id == "INC-001"
    assert status.severity == "P1 Critical"
    assert status.status == "pending"
    assert status.acknowledgment_deadline is not None
    assert status.investigation_deadline is not None
    
    # Check deadlines
    expected_ack = now + timedelta(minutes=5)
    expected_inv = now + timedelta(minutes=30)
    assert abs((status.acknowledgment_deadline - expected_ack).total_seconds()) < 1
    assert abs((status.investigation_deadline - expected_inv).total_seconds()) < 1


def test_sla_acknowledge_incident():
    """Test acknowledging an incident."""
    engine = SLAEngine(sla_policy_manager)
    
    now = datetime.now(timezone.utc)
    engine.start_sla_tracking(
        incident_id="INC-001",
        severity="P1 Critical",
        created_at=now,
    )
    
    status = engine.acknowledge_incident(
        incident_id="INC-001",
        acknowledged_by="analyst-1",
    )
    
    assert status is not None
    assert status.acknowledged_at is not None
    assert status.acknowledged_by == "analyst-1"
    assert status.acknowledgment_met is True
    assert status.time_to_acknowledge is not None
    assert status.time_to_acknowledge >= 0


def test_sla_start_investigation():
    """Test starting investigation for an incident."""
    engine = SLAEngine(sla_policy_manager)
    
    now = datetime.now(timezone.utc)
    engine.start_sla_tracking(
        incident_id="INC-001",
        severity="P1 Critical",
        created_at=now,
    )
    
    # Acknowledge first
    engine.acknowledge_incident(incident_id="INC-001", acknowledged_by="analyst-1")
    
    # Start investigation
    status = engine.start_investigation(
        incident_id="INC-001",
        started_by="analyst-1",
    )
    
    assert status is not None
    assert status.investigation_started_at is not None
    assert status.investigation_started_by == "analyst-1"
    assert status.time_to_investigate is not None
    assert status.time_to_investigate >= 0


def test_sla_overdue_detection():
    """Test SLA overdue detection."""
    engine = SLAEngine(sla_policy_manager)
    
    # Create incident with acknowledgment already overdue
    now = datetime.now(timezone.utc)
    past = now - timedelta(minutes=10)  # 10 minutes ago
    
    status = engine.start_sla_tracking(
        incident_id="INC-001",
        severity="P1 Critical",
        created_at=past,
    )
    
    # Update status to check overdue
    updated = engine.get_status("INC-001")
    assert updated is not None
    assert updated.acknowledgment_overdue is True  # 10 min > 5 min SLA
    assert status.acknowledgment_overdue is True


def test_sla_get_overdue_incidents():
    """Test getting all overdue incidents."""
    engine = SLAEngine(sla_policy_manager)
    
    # Create overdue incident
    past = datetime.now(timezone.utc) - timedelta(minutes=10)
    engine.start_sla_tracking(
        incident_id="INC-001",
        severity="P1 Critical",
        created_at=past,
    )
    
    # Create non-overdue incident
    now = datetime.now(timezone.utc)
    engine.start_sla_tracking(
        incident_id="INC-002",
        severity="P1 Critical",
        created_at=now,
    )
    
    overdue = engine.get_overdue_incidents()
    assert len(overdue) == 1
    assert overdue[0].incident_id == "INC-001"


def test_sla_get_all_statuses():
    """Test getting all SLA statuses."""
    engine = SLAEngine(sla_policy_manager)
    
    engine.start_sla_tracking(
        incident_id="INC-001",
        severity="P1 Critical",
        created_at=datetime.now(timezone.utc),
    )
    engine.start_sla_tracking(
        incident_id="INC-002",
        severity="P2 High",
        created_at=datetime.now(timezone.utc),
    )
    
    statuses = engine.get_all_statuses()
    assert len(statuses) == 2


# ============================================================================
# API route registration tests
# ============================================================================

def test_sla_routes_registered():
    """Test that SLA routes are registered."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    resp = client.get("/api/v1/sla/policies", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "policies" in data
    assert len(data["policies"]) == 4

    resp = client.get("/api/v1/sla/default-policies", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "policies" in data
    assert "severities" in data


def test_sla_policy_crud_endpoints():
    """Test SLA policy CRUD via API."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    # Create policy
    resp = client.post(
        "/api/v1/sla/policies",
        params={
            "severity": "P1 Critical",
            "acknowledgment_minutes": 10,
            "investigation_target_minutes": 60,
        },
        headers=headers,
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["severity"] == "P1 Critical"
    assert data["acknowledgment_minutes"] == 10

    # Get policy
    resp = client.get("/api/v1/sla/policies/P1 Critical", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["severity"] == "P1 Critical"

    # List policies
    resp = client.get("/api/v1/sla/policies", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "policies" in data
    assert data["total"] >= 1


def test_sla_incident_endpoints():
    """Test SLA incident tracking endpoints."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    # Start SLA tracking
    resp = client.post(
        "/api/v1/sla/incidents/INC-SLA-1/start",
        params={
            "incident_id": "INC-SLA-1",
            "severity": "P1 Critical",
        },
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["incident_id"] == "INC-SLA-1"
    assert data["severity"] == "P1 Critical"

    # Get SLA status
    resp = client.get("/api/v1/sla/incidents/INC-SLA-1", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["incident_id"] == "INC-SLA-1"

    # Acknowledge incident
    resp = client.post(
        "/api/v1/sla/incidents/INC-SLA-1/acknowledge",
        params={
            "incident_id": "INC-SLA-1",
            "acknowledged_by": "analyst-1",
        },
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["acknowledgment_met"] is True

    # Start investigation
    resp = client.post(
        "/api/v1/sla/incidents/INC-SLA-1/investigate",
        params={
            "incident_id": "INC-SLA-1",
            "started_by": "analyst-1",
        },
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["investigation_started_at"] is not None


def test_sla_overdue_endpoint():
    """Test overdue incidents endpoint."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    resp = client.get("/api/v1/sla/overdue", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "total" in data
    assert "overdue" in data


def test_sla_default_policies_endpoint():
    """Test default SLA policies endpoint."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    resp = client.get("/api/v1/sla/default-policies", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "policies" in data
    assert "severities" in data
    assert "P1 Critical" in data["severities"]