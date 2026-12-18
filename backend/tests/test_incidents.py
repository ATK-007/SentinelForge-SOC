"""Tests for Incident Management system.

Tests validate:
- Incident creation, retrieval, update, deletion
- Incident lifecycle state transitions
- Incident assignment and escalation
- Investigation timeline entries
- Analyst notes
- Incident statistics
- API route registration
"""

import pytest
from datetime import datetime, timezone

from app.incidents.engine import (
    IncidentManager,
    Incident,
    InvestigationTimelineEntry,
    AnalystNote,
    EscalationRecord,
    INCIDENT_STATUSES,
    INCIDENT_SEVERITIES,
    incident_manager,
)


# ============================================================================
# Incident model tests
# ============================================================================

def test_incident_creation():
    """Test creating an incident."""
    incident = Incident(
        incident_id="INC-001",
        title="Test Incident",
        description="Test description",
        severity="high",
        status="new",
    )
    assert incident.incident_id == "INC-001"
    assert incident.title == "Test Incident"
    assert incident.severity == "high"
    assert incident.status == "new"
    assert incident.is_false_positive is False
    assert incident.is_reopened is False


def test_incident_state_transitions():
    """Test valid incident state transitions."""
    incident = Incident(
        incident_id="INC-002",
        title="Test",
        description="Test",
        severity="medium",
        status="new",
    )

    # New -> Assigned
    assert incident.transition_to("assigned") is True
    assert incident.status == "assigned"

    # Assigned -> Under Investigation
    assert incident.transition_to("under_investigation") is True
    assert incident.status == "under_investigation"

    # Under Investigation -> Escalated
    assert incident.transition_to("escalated") is True
    assert incident.status == "escalated"

    # Escalated -> Contained
    assert incident.transition_to("contained") is True
    assert incident.status == "contained"

    # Contained -> Remediated
    assert incident.transition_to("remediated") is True
    assert incident.status == "remediated"

    # Remediated -> Resolved
    assert incident.transition_to("resolved") is True
    assert incident.status == "resolved"

    # Resolved -> Closed
    assert incident.transition_to("closed") is True
    assert incident.status == "closed"


def test_invalid_transition():
    """Test that invalid transitions are rejected."""
    incident = Incident(
        incident_id="INC-003",
        title="Test",
        description="Test",
        severity="medium",
        status="new",
    )

    # New -> Contained is not valid
    assert incident.transition_to("contained") is False
    assert incident.status == "new"


def test_incident_to_dict():
    """Test incident to_dict serialization."""
    incident = Incident(
        incident_id="INC-004",
        title="Test",
        description="Test desc",
        severity="high",
        status="new",
    )
    d = incident.to_dict()
    assert d["incident_id"] == "INC-004"
    assert d["title"] == "Test"
    assert d["severity"] == "high"
    assert d["status"] == "new"


# ============================================================================
# Incident Manager tests
# ============================================================================

def test_incident_manager_create_and_get():
    """Test creating and retrieving incidents."""
    im = IncidentManager()
    incident = im.create_incident(
        incident_id="INC-100",
        title="Test Incident",
        description="Test description",
        severity="high",
    )
    assert incident.incident_id == "INC-100"
    assert incident.status == "new"

    retrieved = im.get_incident("INC-100")
    assert retrieved is not None
    assert retrieved.incident_id == "INC-100"

    assert im.get_incident("NONEXISTENT") is None


def test_incident_list_filtering():
    """Test listing incidents with filters."""
    im = IncidentManager()

    im.create_incident("INC-1", "Inc 1", "Desc 1", "high", "new")
    im.create_incident("INC-2", "Inc 2", "Desc 2", "medium", "assigned")
    im.create_incident("INC-3", "Inc 3", "Desc 3", "critical", "new")

    all_incidents = im.list_incidents()
    assert len(all_incidents) == 3

    high_incidents = im.list_incidents(severity="high")
    assert len(high_incidents) == 1
    assert high_incidents[0].incident_id == "INC-1"

    new_incidents = im.list_incidents(status="new")
    assert len(new_incidents) == 2


def test_incident_timeline():
    """Test adding timeline entries to an incident."""
    im = IncidentManager()
    im.create_incident(
        incident_id="INC-TL",
        title="Test Incident",
        description="Test",
        severity="medium",
    )

    entry = im.add_timeline_entry(
        incident_id="INC-TL",
        event_time=datetime.now(timezone.utc),
        title="Initial detection",
        description="First detection of suspicious activity",
        event_type="detection",
        source="suricata",
        created_by_id="analyst-1",
    )
    assert entry is not None
    assert entry.incident_id == "INC-TL"
    assert entry.title == "Initial detection"

    timeline = im.get_timeline("INC-TL")
    assert len(timeline) == 1
    assert timeline[0].title == "Initial detection"


def test_incident_analyst_notes():
    """Test adding analyst notes to incident."""
    im = IncidentManager()
    im.create_incident(
        incident_id="INC-NOTES",
        title="Test",
        description="Test",
        severity="medium",
    )

    note = im.add_analyst_note(
        incident_id="INC-NOTES",
        author_id="analyst-1",
        author_name="John Doe",
        content="Initial investigation notes",
        is_private=False,
    )
    assert note is not None
    assert note.author_id == "analyst-1"
    assert note.content == "Initial investigation notes"

    notes = im.get_notes("INC-NOTES")
    assert len(notes) == 1
    assert notes[0].content == "Initial investigation notes"


def test_incident_escalation():
    """Test adding escalations to incident."""
    im = IncidentManager()
    im.create_incident(
        incident_id="INC-ESC",
        title="Test",
        description="Test",
        severity="high",
    )

    esc = im.add_escalation(
        incident_id="INC-ESC",
        sla_policy_id="sla-1",
        escalation_level=2,
        escalated_to_id="manager-1",
        escalated_to_name="Manager One",
        reason="SLA breach",
    )
    assert esc is not None
    assert esc.escalation_level == 2
    assert esc.escalated_to_id == "manager-1"

    escalations = im.get_escalations("INC-ESC")
    assert len(escalations) == 1
    assert escalations[0].escalation_level == 2


# ============================================================================
# API route registration tests
# ============================================================================

def test_incident_routes_registered():
    """Test that incident routes are registered."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    resp = client.get("/api/v1/incidents", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "incidents" in data
    assert "total" in data

    resp = client.get("/api/v1/incidents/stats", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "total_incidents" in data

    resp = client.get("/api/v1/incidents/statuses", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "statuses" in data

    resp = client.get("/api/v1/incidents/severities", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "severities" in data


def test_incident_crud_endpoints():
    """Test incident CRUD via API."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    # Create incident
    resp = client.post(
        "/api/v1/incidents",
        params={
            "incident_id": "INC-API-1",
            "title": "API Test Incident",
            "description": "Test via API",
            "severity": "high",
        },
        headers=headers,
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["incident_id"] == "INC-API-1"
    assert data["title"] == "API Test Incident"

    # Get incident
    resp = client.get("/api/v1/incidents/INC-API-1", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["incident_id"] == "INC-API-1"

    # List incidents
    resp = client.get("/api/v1/incidents", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "incidents" in data
    assert data["total"] >= 1


def test_incident_transition_endpoint():
    """Test incident state transition via API."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    # Create incident
    client.post(
        "/api/v1/incidents",
        params={
            "incident_id": "INC-TRANS",
            "title": "Transition Test",
            "description": "Test",
            "severity": "medium",
        },
        headers=headers,
    )

    # Transition to assigned
    resp = client.post(
        "/api/v1/incidents/INC-TRANS/transition",
        params={
            "new_status": "assigned",
        },
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "assigned"


def test_incident_timeline_endpoint():
    """Test incident timeline API endpoint."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    # Create incident
    client.post(
        "/api/v1/incidents",
        params={
            "incident_id": "INC-TIMELINE",
            "title": "Timeline Test",
            "description": "Test",
            "severity": "medium",
        },
        headers=headers,
    )

    # Add timeline entry
    resp = client.post(
        "/api/v1/incidents/INC-TIMELINE/timeline",
        params={
            "event_time": datetime.now(timezone.utc).isoformat(),
            "title": "First detection",
            "description": "Initial detection",
            "event_type": "detection",
            "source": "suricata",
        },
        headers=headers,
    )
    assert resp.status_code == 200

    # Get timeline
    resp = client.get(
        "/api/v1/incidents/INC-TIMELINE/timeline", headers=headers
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["incident_id"] == "INC-TIMELINE"
    assert data["total"] >= 1


def test_incident_analyst_notes_endpoint():
    """Test analyst notes API endpoint."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    # Create incident
    client.post(
        "/api/v1/incidents",
        params={
            "incident_id": "INC-NOTES-API",
            "title": "Notes Test",
            "description": "Test",
            "severity": "medium",
        },
        headers=headers,
    )

    # Add analyst note
    resp = client.post(
        "/api/v1/incidents/INC-NOTES-API/notes",
        params={
            "author_id": "analyst-1",
            "author_name": "John Doe",
            "content": "Initial investigation notes",
        },
        headers=headers,
    )
    assert resp.status_code == 200

    # Get notes
    resp = client.get(
        "/api/v1/incidents/INC-NOTES-API/notes", headers=headers
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["incident_id"] == "INC-NOTES-API"
    assert len(data["notes"]) >= 1


def test_incident_escalation_endpoint():
    """Test SOAR escalation API endpoint."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    # Create incident
    client.post(
        "/api/v1/incidents",
        params={
            "incident_id": "INC-ESC-API",
            "title": "Escalation Test",
            "description": "Test",
            "severity": "high",
        },
        headers=headers,
    )

    # Add escalation
    resp = client.post(
        "/api/v1/incidents/INC-ESC-API/escalations",
        params={
            "sla_policy_id": "sla-1",
            "escalation_level": 2,
            "escalated_to_id": "manager-1",
            "escalated_to_name": "Manager One",
            "reason": "SLA breach",
        },
        headers=headers,
    )
    assert resp.status_code == 200

    # Get escalations
    resp = client.get(
        "/api/v1/incidents/INC-ESC-API/escalations", headers=headers
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["incident_id"] == "INC-ESC-API"
    assert len(data["escalations"]) >= 1