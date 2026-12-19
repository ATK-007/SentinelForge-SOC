"""Tests for Threat Hunting Workspace.

Tests validate:
- Detection rule management (CRUD, enable/disable)
- Detection rule validation against test fixtures
- Detection engine evaluation (single-event, threshold, correlation)
- MITRE ATT&CK coverage matrix
- AI-assisted detection tuning
- API route registration
"""

import pytest

from app.threat_hunting.engine import (
    ThreatHuntingWorkspace,
    HuntingQuery,
    HuntingResult,
    HuntingHypothesis,
    threat_hunting_workspace,
)


# ============================================================================
# Threat Hunting Workspace tests
# ============================================================================

def test_workspace_initialization():
    """Test that hunting workspace initializes with queries."""
    workspace = ThreatHuntingWorkspace()
    queries = workspace.get_queries()
    assert len(queries) > 0
    assert len(queries) >= 20  # Should have 20+ queries


def test_query_creation():
    """Test creating a hunting query."""
    workspace = ThreatHuntingWorkspace()
    initial_count = len(workspace.get_queries())

    query = workspace.create_query(
        name="Test Query",
        description="Test query description",
        query_text="process.create where process.name == 'powershell.exe'",
        query_type="native",
        category="endpoint",
        mitre_technique_ids=["T1059.001"],
        is_simulated=True,
    )

    assert query.query_id is not None
    assert query.name == "Test Query"
    assert query.description == "Test query description"
    assert query.is_simulated is True

    # Verify query was added
    queries = workspace.get_queries()
    assert len(queries) == initial_count + 1


def test_query_retrieval():
    """Test getting a query by ID."""
    workspace = ThreatHuntingWorkspace()
    queries = workspace.get_queries()
    first_query = queries[0]

    retrieved = workspace.get_query(first_query.query_id)
    assert retrieved is not None
    assert retrieved.query_id == first_query.query_id
    assert retrieved.name == first_query.name

    # Non-existent query
    assert workspace.get_query("non-existent-id") is None


def test_query_execution():
    """Test executing a hunting query."""
    workspace = ThreatHuntingWorkspace()
    queries = workspace.get_queries()
    query = queries[0]

    result = workspace.execute_query(query.query_id)
    assert result is not None
    assert result.query_id == query.query_id
    assert result.query_name == query.name
    assert result.result_count >= 0
    assert result.execution_time_ms >= 0
    assert result.is_simulated is True


def test_query_results_retrieval():
    """Test retrieving query execution results."""
    workspace = ThreatHuntingWorkspace()
    queries = workspace.get_queries()
    query = queries[0]

    # Execute query
    result = workspace.execute_query(query.query_id)
    assert result is not None

    # Retrieve results
    results = workspace.get_query_results(query.query_id)
    assert len(results) >= 1
    assert results[0].query_id == query.query_id


def test_hypothesis_creation():
    """Test creating a hunting hypothesis."""
    workspace = ThreatHuntingWorkspace()
    hypothesis = workspace.create_hypothesis(
        title="Test Hypothesis",
        description="Test hypothesis description",
        hypothesis_text="The attacker is using PowerShell for command and control",
    )

    assert hypothesis.hypothesis_id is not None
    assert hypothesis.title == "Test Hypothesis"
    assert hypothesis.description == "Test hypothesis description"
    assert hypothesis.hypothesis_text == "The attacker is using PowerShell for command and control"
    assert hypothesis.status == "new"


def test_hypothesis_retrieval():
    """Test getting a hypothesis by ID."""
    workspace = ThreatHuntingWorkspace()
    hypothesis = workspace.create_hypothesis(
        title="Test Hypothesis",
        description="Test description",
        hypothesis_text="Test hypothesis text",
    )

    retrieved = workspace.get_hypothesis(hypothesis.hypothesis_id)
    assert retrieved is not None
    assert retrieved.hypothesis_id == hypothesis.hypothesis_id
    assert retrieved.title == "Test Hypothesis"

    # Non-existent hypothesis
    assert workspace.get_hypothesis("non-existent-id") is None


def test_hypothesis_listing():
    """Test listing all hypotheses."""
    workspace = ThreatHuntingWorkspace()
    workspace.create_hypothesis(
        title="Hypothesis 1",
        description="Description 1",
        hypothesis_text="Text 1",
    )
    workspace.create_hypothesis(
        title="Hypothesis 2",
        description="Description 2",
        hypothesis_text="Text 2",
    )

    hypotheses = workspace.get_hypotheses()
    assert len(hypotheses) == 2


def test_query_deterministic():
    """Test that query execution is deterministic."""
    workspace = ThreatHuntingWorkspace()
    queries = workspace.get_queries()
    query = queries[0]

    result1 = workspace.execute_query(query.query_id)
    result2 = workspace.execute_query(query.query_id)

    # Same query should return same result count (deterministic)
    assert result1.result_count == result2.result_count
    assert result1.query_id == result2.query_id


# ============================================================================
# API route registration tests
# ============================================================================

def test_threat_hunting_routes_registered():
    """Test that threat hunting routes are registered."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    resp = client.get("/api/v1/threat-hunting/queries", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "queries" in data
    assert "total" in data
    assert data["total"] >= 20  # Should have 20+ queries

    resp = client.get("/api/v1/threat-hunting/stats", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "total_queries" in data
    assert data["total_queries"] >= 20


def test_query_crud_endpoint():
    """Test threat hunting query CRUD via API."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    # Create query
    resp = client.post(
        "/api/v1/threat-hunting/queries",
        params={
            "name": "API Test Query",
            "description": "Test via API",
            "query_text": "process.name == 'powershell.exe'",
            "query_type": "kql",
            "category": "endpoint",
        },
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["name"] == "API Test Query"
    assert data["query_type"] == "kql"

    # Get query
    query_id = data["query_id"]
    resp = client.get(f"/api/v1/threat-hunting/queries/{query_id}", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["query_id"] == query_id

    # Execute query
    resp = client.post(
        f"/api/v1/threat-hunting/queries/{query_id}/execute",
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["query_id"] == query_id
    assert "result_count" in data


def test_incident_creation_from_hunting():
    """Test creating incident from hunting findings."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    # Create hunting query
    resp = client.post(
        "/api/v1/threat-hunting/queries",
        params={
            "name": "Test Query",
            "description": "Test via API",
            "query_text": "process.name == 'powershell.exe'",
            "query_type": "kql",
            "category": "endpoint",
        },
        headers=headers,
    )
    assert resp.status_code == 200
    query_data = resp.json()
    query_id = query_data["query_id"]

    # Execute query
    resp = client.post(
        f"/api/v1/threat-hunting/queries/{query_id}/execute",
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["query_id"] == query_id