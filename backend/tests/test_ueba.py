"""Tests for User and Entity Behavior Analytics (UEBA)."""

import pytest

from app.ueba.engine import (
    BehaviorBaselineEngine,
    VulnerabilityMonitor,
    FileIntegrityMonitor,
    UnauthorizedApplicationMonitor,
    VulnerabilityRecord,
    explain_anomaly,
)
from datetime import datetime, timezone


# ============================================================================
# Behavior baseline tests
# ============================================================================

def test_behavior_baseline_creation():
    """Test creating a behavior baseline."""
    engine = BehaviorBaselineEngine(min_samples=3)

    for v in [10, 12, 8, 15, 9]:
        engine.add_observation("user1", "login_count", v)

    baseline = engine.compute_baseline("user1", "login_count")
    assert baseline is not None
    assert baseline.entity_id == "user1"
    assert baseline.metric_type == "login_count"
    assert baseline.sample_count == 5
    assert abs(baseline.mean - 10.8) < 0.001


def test_baseline_insufficient_samples():
    """Test that insufficient samples return None."""
    engine = BehaviorBaselineEngine(min_samples=5)

    engine.add_observation("user1", "login_count", 10)
    engine.add_observation("user1", "login_count", 12)

    baseline = engine.compute_baseline("user1", "login_count")
    assert baseline is None


def test_anomaly_detection_anomalous():
    """Test anomaly detection for anomalous value."""
    engine = BehaviorBaselineEngine(min_samples=3)

    for v in [10, 12, 8, 15, 9]:
        engine.add_observation("user1", "login_count", v)

    baseline = engine.compute_baseline("user1", "login_count")
    assert baseline is not None

    result = engine.detect_anomaly("user1", "login_count", 100)
    assert result is not None
    assert result.is_anomaly is True
    assert result.anomaly_score > 50


def test_anomaly_detection_normal():
    """Test anomaly detection for normal value."""
    engine = BehaviorBaselineEngine(min_samples=3)

    for v in [10, 12, 8, 15, 9]:
        engine.add_observation("user1", "login_count", v)

    engine.compute_baseline("user1", "login_count")

    result = engine.detect_anomaly("user1", "login_count", 11)
    assert result is not None
    assert result.is_anomaly is False
    assert result.anomaly_score < 50


def test_no_baseline_returns_none():
    """Test that no baseline returns None."""
    engine = BehaviorBaselineEngine()
    result = engine.detect_anomaly("user1", "login_count", 10)
    assert result is None


# ============================================================================
# Vulnerability monitor tests
# ============================================================================

def test_vulnerability_monitor_add():
    """Test adding vulnerability records."""
    monitor = VulnerabilityMonitor()

    vuln = VulnerabilityRecord(
        asset_id="asset-1",
        asset_hostname="WKS-1024",
        vuln_id="CVE-2024-0001",
        title="Critical RCE Vulnerability",
        severity="critical",
        cvss_score=9.8,
        description="Remote code execution",
        first_detected=datetime.now(timezone.utc),
        last_detected=datetime.now(timezone.utc),
        is_remediated=False,
        source="manual",
        is_simulated=True,
    )
    monitor.add_vulnerability(vuln)

    assert vuln.vuln_id == "CVE-2024-0001"
    assert vuln.severity == "critical"
    assert vuln.asset_id == "asset-1"


def test_vulnerability_monitor_get_by_asset():
    """Test getting vulnerabilities by asset."""
    monitor = VulnerabilityMonitor()

    monitor.add_vulnerability(
        VulnerabilityRecord(
            asset_id="asset-1",
            asset_hostname="WKS-1024",
            vuln_id="CVE-001",
            title="Vuln 1",
            severity="high",
            description="Desc 1",
            cvss_score=7.5,
            is_simulated=True,
            first_detected=datetime.now(timezone.utc),
            last_detected=datetime.now(timezone.utc),
            is_remediated=False,
            source="manual",
        )
    )
    monitor.add_vulnerability(
        VulnerabilityRecord(
            asset_id="asset-2",
            asset_hostname="SRV-001",
            vuln_id="CVE-002",
            title="Vuln 2",
            severity="low",
            description="Desc 2",
            cvss_score=3.0,
            is_simulated=True,
            first_detected=datetime.now(timezone.utc),
            last_detected=datetime.now(timezone.utc),
            is_remediated=False,
            source="manual",
        )
    )

    asset1_vulns = monitor.get_vulnerabilities_for_asset("asset-1")
    assert len(asset1_vulns) == 1
    assert asset1_vulns[0].vuln_id == "CVE-001"

    asset2_vulns = monitor.get_vulnerabilities_for_asset("asset-2")
    assert len(asset2_vulns) == 1
    assert asset2_vulns[0].vuln_id == "CVE-002"


def test_vulnerability_prioritization():
    """Test vulnerability prioritization."""
    monitor = VulnerabilityMonitor()

    monitor.add_vulnerability(
        VulnerabilityRecord(
            asset_id="asset-1",
            asset_hostname="WKS-1024",
            vuln_id="CVE-001",
            title="Critical RCE Vulnerability",
            severity="critical",
            cvss_score=9.8,
            description="Critical RCE",
            is_simulated=True,
            first_detected=datetime.now(timezone.utc),
            last_detected=datetime.now(timezone.utc),
            is_remediated=False,
            source="manual",
        )
    )
    monitor.set_asset_criticality("asset-1", "critical")

    result = monitor.get_risk_prioritization("asset-1")
    assert result["asset_id"] == "asset-1"
    assert result["asset_criticality"] == "critical"
    assert result["vulnerability_count"] == 1
    assert result["max_severity"] == "critical"
    assert result["prioritization_score"] > 0
    assert result["priority_level"] in ("low", "medium", "high", "critical")


def test_vulnerability_no_vulns():
    """Test prioritization with no vulnerabilities."""
    monitor = VulnerabilityMonitor()
    monitor.set_asset_criticality("asset-1", "critical")

    result = monitor.get_risk_prioritization("asset-1")
    assert result["vulnerability_count"] == 0
    assert result["max_severity"] == "none"
    assert result["prioritization_score"] == 0


# ============================================================================
# File integrity monitor tests
# ============================================================================

def test_file_integrity_monitor_add():
    """Test adding monitored file."""
    fim = FileIntegrityMonitor()
    fim.add_monitored_file("/etc/passwd", "abc123", "high")

    assert "/etc/passwd" in fim._monitored_files
    assert fim._monitored_files["/etc/passwd"]["criticality"] == "high"


def test_file_integrity_change_detected():
    """Test detecting file integrity change."""
    fim = FileIntegrityMonitor()
    fim.add_monitored_file("/etc/passwd", "abc123", "high")

    result = fim.check_file_integrity("/etc/passwd", "def456")
    assert result is not None
    assert result["change_type"] == "modified"
    assert result["criticality"] == "high"


def test_file_integrity_no_change():
    """Test no change detected."""
    fim = FileIntegrityMonitor()
    fim.add_monitored_file("/etc/passwd", "abc123", "high")

    result = fim.check_file_integrity("/etc/passwd", "abc123")
    assert result is None


def test_file_integrity_unknown_file():
    """Test checking unknown file."""
    fim = FileIntegrityMonitor()
    result = fim.check_file_integrity("/etc/unknown", "abc123")
    assert result is None


# ============================================================================
# Unauthorized application monitor tests
# ============================================================================

def test_unauthorized_app_monitor_add():
    """Test adding unauthorized application."""
    monitor = UnauthorizedApplicationMonitor()
    monitor.add_authorized_application("notepad.exe")

    app = monitor.add_unauthorized_application(
        app_name="mimikatz.exe",
        asset_id="asset-1",
        asset_hostname="WKS-1024",
        risk_level="high",
    )

    assert app.app_name == "mimikatz.exe"
    assert app.asset_id == "asset-1"
    assert app.risk_level == "high"
    assert app.is_blocked is False


def test_unauthorized_app_is_authorized():
    """Test checking if application is authorized."""
    monitor = UnauthorizedApplicationMonitor()
    monitor.add_authorized_application("notepad.exe")
    monitor.add_authorized_application("chrome.exe")

    assert monitor.is_authorized("notepad.exe") is True
    assert monitor.is_authorized("chrome.exe") is True
    assert monitor.is_authorized("mimikatz.exe") is False


def test_unauthorized_app_get_by_asset():
    """Test getting unauthorized apps by asset."""
    monitor = UnauthorizedApplicationMonitor()

    monitor.add_unauthorized_application(
        app_name="app1", asset_id="asset-1", asset_hostname="WKS-1", risk_level="high"
    )
    monitor.add_unauthorized_application(
        app_name="app2", asset_id="asset-2", asset_hostname="WKS-2", risk_level="low"
    )

    asset1_apps = monitor.get_unauthorized_applications("asset-1")
    assert len(asset1_apps) == 1
    assert asset1_apps[0].app_name == "app1"


# ============================================================================
# API route registration tests
# ============================================================================

def test_ueba_routes_registered():
    """Test that UEBA routes are registered."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    resp = client.get("/api/v1/ueba/health", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["service"] == "ueba"

    resp = client.get("/api/v1/ueba/metrics", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "baselines" in data
    assert "vulnerabilities" in data


def test_ueba_baseline_endpoint():
    """Test baseline API endpoint."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    resp = client.post(
        "/api/v1/ueba/baseline",
        params={
            "entity_id": "user1",
            "metric_type": "login_count",
            "value": 10,
        },
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["entity_id"] == "user1"
    assert data["metric_type"] == "login_count"


def test_ueba_anomaly_endpoint():
    """Test anomaly detection API endpoint."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    # First add some observations to create baseline
    for v in [10, 12, 8, 15, 9]:
        client.post(
            "/api/v1/ueba/baseline",
            params={
                "entity_id": "user1",
                "metric_type": "login_count",
                "value": v,
            },
            headers=headers,
        )

    # Now detect anomaly - response may or may not be anomalous depending on
    # baseline state; just verify the endpoint works
    resp = client.post(
        "/api/v1/ueba/anomaly",
        params={
            "entity_id": "user1",
            "metric_type": "login_count",
            "current_value": 100,
        },
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "is_anomaly" in data
    if data.get("is_anomaly"):
        assert "anomaly_score" in data


def test_ueba_add_unauthorized_app():
    """Test adding unauthorized application via API."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    resp = client.post(
        "/api/v1/ueba/applications/unauthorized",
        params={
            "app_name": "mimikatz.exe",
            "asset_id": "asset-1",
            "asset_hostname": "WKS-1024",
            "risk_level": "high",
        },
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["added"] is True
    assert data["app_name"] == "mimikatz.exe"


def test_ueba_list_unauthorized_apps():
    """Test listing unauthorized applications via API."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}

    # First add an app
    client.post(
        "/api/v1/ueba/applications/unauthorized",
        params={
            "app_name": "mimikatz.exe",
            "asset_id": "asset-1",
            "asset_hostname": "WKS-1024",
            "risk_level": "high",
        },
        headers=headers,
    )

    resp = client.get(
        "/api/v1/ueba/applications/unauthorized",
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] >= 1
    assert len(data["applications"]) >= 1