"""Tests for API route registration and OpenAPI schema."""

from fastapi.testclient import TestClient

from app.main import app


def test_all_api_routes_registered():
    """Verify all expected API v1 routes are mounted."""
    client = TestClient(app)
    # OpenAPI should be available
    resp = client.get("/api/v1/openapi.json")
    assert resp.status_code == 200
    schema = resp.json()
    paths = schema.get("paths", {})
    assert len(paths) > 0

    # Key endpoint groups exist
    expected_prefixes = [
        "/api/v1/roles",
        "/api/v1/users",
        "/api/v1/assets",
        "/api/v1/events",
        "/api/v1/detections",
        "/api/v1/alerts",
        "/api/v1/incidents",
        "/api/v1/timelines",
        "/api/v1/notes",
        "/api/v1/evidence",
        "/api/v1/indicators",
        "/api/v1/mitre",
        "/api/v1/sla",
        "/api/v1/escalations",
        "/api/v1/soar/playbooks",
        "/api/v1/soar/executions",
        "/api/v1/approvals",
        "/api/v1/audit",
        "/api/v1/reports",
        "/api/v1/connectors",
    ]
    for prefix in expected_prefixes:
        assert any(p.startswith(prefix) for p in paths), f"Missing routes for {prefix}"


def test_health_endpoints():
    client = TestClient(app)
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["service"] == "SentinelForge"

    resp = client.get("/health/ready")
    assert resp.status_code == 200

    resp = client.get("/health/ingestion")
    assert resp.status_code == 200
    assert data.get("mode") or resp.json().get("mode") == "simulation"


def test_docs_available():
    client = TestClient(app)
    resp = client.get("/docs")
    assert resp.status_code == 200

    resp = client.get("/redoc")
    assert resp.status_code == 200


def test_models_metadata_loaded():
    """Verify SQLAlchemy metadata has all expected tables."""
    from app.models import Base
    expected = {
        "roles", "users", "user_roles", "assets", "security_events",
        "alert_events", "detection_rules", "detection_executions",
        "security_alerts", "incidents", "incident_alerts",
        "investigation_timelines", "analyst_notes", "evidence_records",
        "threat_indicators", "mitre_techniques", "sla_policies",
        "escalations", "soar_playbooks", "soar_executions",
        "approval_requests", "audit_logs", "reports", "connector_health",
    }
    actual = set(Base.metadata.tables.keys())
    assert expected.issubset(actual), f"Missing tables: {expected - actual}"
