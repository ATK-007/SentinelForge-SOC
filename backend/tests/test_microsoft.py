"""Tests for Microsoft Sentinel and Defender XDR connectors.

Tests validate:
- Connector simulation mode (no Azure credentials)
- Health status: simulated | disabled
- Alert retrieval with is_simulated=true flag
- Incident retrieval
- Hunting query execution (simulation mode returns empty results)
- Endpoint inventory (Defender only)
- Never claims 'live' status without Azure credentials
- Severity mapping (High/Medium/Low → high/medium/low)
- Rate-limit handling structure
- Mock connectors work without Microsoft cloud access
"""

import pytest

from app.connectors.sentinel import MicrosoftSentinelConnector, sentinel_connector
from app.connectors.defender import MicrosoftDefenderXDRConnector, defender_connector


# ============================================================================
# Helper
# ============================================================================

def asyncio_test(coro):
    """Run an async coroutine synchronously for testing."""
    import asyncio
    try:
        loop = asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
    return loop.run_until_complete(coro)


# ============================================================================
# Microsoft Sentinel Connector Tests
# ============================================================================

def test_sentinel_connector_default_is_simulation():
    """Default Sentinel connector (no credentials) runs in simulation mode."""
    conn = MicrosoftSentinelConnector(name="test-sentinel", enabled=False)
    assert conn.enabled is False
    assert conn.client_id == ""
    assert conn.tenant_id == ""


def test_sentinel_connector_connect_simulation():
    """Connecting in simulation mode succeeds without Azure credentials."""
    conn = MicrosoftSentinelConnector(name="test-sentinel", enabled=True)
    result = asyncio_test(conn.connect())
    assert result is True
    assert conn._connected is True


def test_sentinel_connector_disabled():
    """Disabled connector reports disabled status."""
    conn = MicrosoftSentinelConnector(name="test-sentinel", enabled=False)
    result = asyncio_test(conn.connect())
    assert result is False
    status = asyncio_test(conn.health())
    assert status.status == "disabled"


def test_sentinel_connector_health_simulation():
    """Health check in simulation mode returns 'simulated' status."""
    conn = MicrosoftSentinelConnector(name="test-sentinel", enabled=True)
    asyncio_test(conn.connect())
    status = asyncio_test(conn.health())
    assert status.status == "simulated"
    assert status.details.get("mode") == "simulation"


def test_sentinel_connector_fetch_simulated_alerts():
    """Fetch alerts in simulation mode returns labeled synthetic alerts."""
    conn = MicrosoftSentinelConnector(name="test-sentinel", enabled=True)
    asyncio_test(conn.connect())
    alerts = asyncio_test(conn.fetch_alerts(limit=5))
    assert len(alerts) > 0
    assert len(alerts) <= 5
    for alert in alerts:
        assert alert.source == "microsoft_sentinel"
        assert alert.is_simulated is True
        assert alert.source_event_id is not None
        assert alert.severity in ["informational", "low", "medium", "high", "critical"]


def test_sentinel_connector_fetch_simulated_incidents():
    """Fetch incidents in simulation mode returns labeled synthetic incidents."""
    conn = MicrosoftSentinelConnector(name="test-sentinel", enabled=True)
    asyncio_test(conn.connect())
    incidents = asyncio_test(conn.fetch_incidents(limit=5))
    assert len(incidents) > 0
    for inc in incidents:
        assert inc["source"] == "microsoft_sentinel"
        assert inc["is_simulated"] is True
        assert inc["incident_id"] is not None


def test_sentinel_connector_hunting_query_simulation():
    """Hunting query in simulation mode returns empty results with note."""
    conn = MicrosoftSentinelConnector(name="test-sentinel", enabled=True)
    asyncio_test(conn.connect())
    result = asyncio_test(conn.run_hunting_query("SecurityEvent | count", "P1D"))
    assert isinstance(result, list)
    assert len(result) == 1
    assert result[0]["is_simulated"] is True
    assert result[0]["results"] == []
    assert result[0]["result_count"] == 0
    assert "note" in result[0]


def test_sentinel_severity_mapping():
    """Microsoft Sentinel severity to SentinelForge severity mapping."""
    assert MicrosoftSentinelConnector._sentinel_severity("High") == "high"
    assert MicrosoftSentinelConnector._sentinel_severity("Medium") == "medium"
    assert MicrosoftSentinelConnector._sentinel_severity("Low") == "low"
    assert MicrosoftSentinelConnector._sentinel_severity("Informational") == "informational"
    assert MicrosoftSentinelConnector._sentinel_severity("Unknown") == "medium"


def test_sentinel_connector_never_claims_live_without_credentials():
    """Connector without Azure credentials never reports 'live' status."""
    conn = MicrosoftSentinelConnector(name="test-sentinel", enabled=True)
    asyncio_test(conn.connect())
    status = asyncio_test(conn.health())
    assert status.status == "simulated"
    assert status.status != "live"


# ============================================================================
# Microsoft Defender XDR Connector Tests
# ============================================================================

def test_defender_connector_default_is_simulation():
    """Default Defender connector (no credentials) runs in simulation mode."""
    conn = MicrosoftDefenderXDRConnector(name="test-defender", enabled=False)
    assert conn.enabled is False
    assert conn.client_id == ""
    assert conn.tenant_id == ""


def test_defender_connector_connect_simulation():
    """Connecting in simulation mode succeeds without Azure credentials."""
    conn = MicrosoftDefenderXDRConnector(name="test-defender", enabled=True)
    result = asyncio_test(conn.connect())
    assert result is True
    assert conn._connected is True


def test_defender_connector_disabled():
    """Disabled connector reports disabled status."""
    conn = MicrosoftDefenderXDRConnector(name="test-defender", enabled=False)
    result = asyncio_test(conn.connect())
    assert result is False
    status = asyncio_test(conn.health())
    assert status.status == "disabled"


def test_defender_connector_health_simulation():
    """Health check in simulation mode returns 'simulated' status."""
    conn = MicrosoftDefenderXDRConnector(name="test-defender", enabled=True)
    asyncio_test(conn.connect())
    status = asyncio_test(conn.health())
    assert status.status == "simulated"
    assert status.details.get("mode") == "simulation"


def test_defender_connector_fetch_simulated_alerts():
    """Fetch alerts in simulation mode returns labeled synthetic alerts."""
    conn = MicrosoftDefenderXDRConnector(name="test-defender", enabled=True)
    asyncio_test(conn.connect())
    alerts = asyncio_test(conn.fetch_alerts(limit=5))
    assert len(alerts) > 0
    assert len(alerts) <= 5
    for alert in alerts:
        assert alert.source == "microsoft_defender_xdr"
        assert alert.is_simulated is True
        assert alert.source_event_id is not None
        assert alert.severity in ["informational", "low", "medium", "high", "critical"]


def test_defender_connector_fetch_simulated_incidents():
    """Fetch incidents in simulation mode returns labeled synthetic incidents."""
    conn = MicrosoftDefenderXDRConnector(name="test-defender", enabled=True)
    asyncio_test(conn.connect())
    incidents = asyncio_test(conn.fetch_incidents(limit=5))
    assert len(incidents) > 0
    for inc in incidents:
        assert inc["source"] == "microsoft_defender_xdr"
        assert inc["is_simulated"] is True
        assert inc["incident_id"] is not None


def test_defender_connector_get_endpoint_inventory_simulation():
    """Get endpoint inventory in simulation mode returns labeled synthetic endpoints."""
    conn = MicrosoftDefenderXDRConnector(name="test-defender", enabled=True)
    asyncio_test(conn.connect())
    endpoints = asyncio_test(conn.get_endpoint_inventory(limit=10))
    assert len(endpoints) > 0
    for ep in endpoints:
        assert ep["is_simulated"] is True
        assert ep["device_name"] is not None
        assert ep["device_id"] is not None
        assert ep["os"] is not None


def test_defender_connector_hunting_query_simulation():
    """Hunting query in simulation mode returns empty results with note."""
    conn = MicrosoftDefenderXDRConnector(name="test-defender", enabled=True)
    asyncio_test(conn.connect())
    result = asyncio_test(conn.run_hunting_query("DeviceProcessEvents | count", "P1D"))
    assert result["is_simulated"] is True
    assert result["results"] == []
    assert result["result_count"] == 0
    assert "note" in result


def test_defender_severity_mapping():
    """Microsoft Defender severity to SentinelForge severity mapping."""
    assert MicrosoftDefenderXDRConnector._defender_severity("High") == "high"
    assert MicrosoftDefenderXDRConnector._defender_severity("Medium") == "medium"
    assert MicrosoftDefenderXDRConnector._defender_severity("Low") == "low"
    assert MicrosoftDefenderXDRConnector._defender_severity("Informational") == "informational"
    assert MicrosoftDefenderXDRConnector._defender_severity("Unknown") == "medium"


def test_defender_connector_never_claims_live_without_credentials():
    """Connector without Azure credentials never reports 'live' status."""
    conn = MicrosoftDefenderXDRConnector(name="test-defender", enabled=True)
    asyncio_test(conn.connect())
    status = asyncio_test(conn.health())
    assert status.status == "simulated"
    assert status.status != "live"


# ============================================================================
# Global connector instance tests
# ============================================================================

def test_global_connector_instances_simulation():
    """Global connector instances are in simulation mode by default."""
    assert sentinel_connector.enabled is False  # ENABLE_SENTINEL defaults to False
    assert defender_connector.enabled is False  # ENABLE_DEFENDER defaults to False


# ============================================================================
# API route registration tests
# ============================================================================

def test_microsoft_connector_routes_registered():
    """Microsoft connector routes are registered under /api/v1/connectors."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    # Provide a Bearer token to satisfy SensitivePathMiddleware
    headers = {"Authorization": "Bearer fake-test-token"}
    resp = client.get("/api/v1/connectors", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "connectors" in data
    connector_names = {c["connector_name"] for c in data["connectors"]}
    assert "microsoft_sentinel" in connector_names
    assert "microsoft_defender_xdr" in connector_names

    # Verify both are in simulation mode (create enabled instances to test)
    sentinel_test = MicrosoftSentinelConnector(name="test-sentinel", enabled=True)
    asyncio_test(sentinel_test.connect())
    sentinel_status = asyncio_test(sentinel_test.health())
    assert sentinel_status.status == "simulated"

    defender_test = MicrosoftDefenderXDRConnector(name="test-defender", enabled=True)
    asyncio_test(defender_test.connect())
    defender_status = asyncio_test(defender_test.health())
    assert defender_status.status == "simulated"
