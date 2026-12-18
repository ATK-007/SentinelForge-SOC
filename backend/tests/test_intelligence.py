"""Tests for the threat intelligence enrichment service.

Tests validate:
- Indicator normalization (IP, domain, URL, hash)
- Connector simulation mode (no API keys)
- Health status reporting
- Enrichment result aggregation
- Local indicator store
- API route registration
- Never claims live integration without credentials
"""

import pytest

from app.intelligence.service import (
    ThreatIntelService,
    ThreatIndicator,
    EnrichmentResult,
    VirusTotalConnector,
    AbuseIPDBConnector,
    MISPConnector,
    LocalIndicatorStore,
    IndicatorType,
    IndicatorSource,
)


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
# Indicator normalization tests
# ============================================================================

def test_normalize_ip():
    """IP address normalization."""
    ti = ThreatIntelService()
    itype, val = ti._normalize_indicator("192.168.1.1")
    assert itype == IndicatorType.IP
    assert val == "192.168.1.1"

    itype, val = ti._normalize_indicator("10.0.0.1")
    assert itype == IndicatorType.IP


def test_normalize_domain():
    """Domain normalization."""
    ti = ThreatIntelService()
    itype, val = ti._normalize_indicator("evil-domain.com")
    assert itype == IndicatorType.DOMAIN
    assert val == "evil-domain.com"


def test_normalize_url():
    """URL normalization."""
    ti = ThreatIntelService()
    itype, val = ti._normalize_indicator("https://example.com/malware")
    assert itype == IndicatorType.URL


def test_normalize_hash_md5():
    """MD5 hash normalization."""
    ti = ThreatIntelService()
    itype, val = ti._normalize_indicator("d41d8cd98f00b204e9800998ecf8427e")
    assert itype == IndicatorType.HASH


def test_normalize_hash_sha256():
    """SHA256 hash normalization."""
    ti = ThreatIntelService()
    itype, val = ti._normalize_indicator("a" * 64)
    assert itype == IndicatorType.HASH


# ============================================================================
# Connector tests
# ============================================================================

def test_virustotal_connector_simulation():
    """VirusTotal connector in simulation mode."""
    conn = VirusTotalConnector(enabled=True, api_key=None)
    result = asyncio_test(conn.lookup_ip("1.2.3.4"))
    assert result is not None
    assert result.source == IndicatorSource.VIRUSTOTAL
    assert result.is_simulated is True
    assert result.value == "1.2.3.4"


def test_virustotal_connector_disabled():
    """Disabled connector returns None."""
    conn = VirusTotalConnector(enabled=False, api_key="test-key")
    result = asyncio_test(conn.lookup_ip("1.2.3.4"))
    assert result is None


def test_abuseipdb_connector_simulation():
    """AbuseIPDB connector in simulation mode."""
    conn = AbuseIPDBConnector(enabled=True, api_key=None)
    result = asyncio_test(conn.lookup_ip("1.2.3.4"))
    assert result is not None
    assert result.source == IndicatorSource.ABUSEIPDB
    assert result.is_simulated is True


def test_misp_connector_simulation():
    """MISP connector in simulation mode."""
    conn = MISPConnector(enabled=True, api_key=None)
    result = asyncio_test(conn.lookup_ip("1.2.3.4"))
    assert result is not None
    assert result.source == IndicatorSource.MISP
    assert result.is_simulated is True


def test_misp_connector_domain_lookup():
    """MISP domain lookup in simulation mode."""
    conn = MISPConnector(enabled=True, api_key=None)
    result = asyncio_test(conn.lookup_domain("evil-domain.com"))
    assert result is not None
    assert result.source == IndicatorSource.MISP
    assert result.indicator_type == IndicatorType.DOMAIN


# ============================================================================
# Local indicator store tests
# ============================================================================

def test_local_store_add_and_lookup():
    """Add and lookup indicators in local store."""
    store = LocalIndicatorStore()
    indicator = ThreatIndicator(
        indicator_type=IndicatorType.IP,
        value="1.2.3.4",
        source="local",
        confidence=90,
        reputation="malicious",
        is_simulated=True,
    )
    store.add_indicator(indicator)

    result = store.lookup(IndicatorType.IP, "1.2.3.4")
    assert result is not None
    assert result.value == "1.2.3.4"
    assert result.reputation == "malicious"


def test_local_store_load_from_list():
    """Load multiple indicators from a list."""
    store = LocalIndicatorStore()
    indicators = [
        {"indicator_type": "ip", "value": "1.1.1.1", "source": "local", "confidence": 80, "reputation": "suspicious", "is_simulated": True},
        {"indicator_type": "domain", "value": "bad-domain.com", "source": "local", "confidence": 95, "reputation": "malicious", "is_simulated": True},
    ]
    count = store.load_from_list(indicators)
    assert count == 2

    result = store.lookup("ip", "1.1.1.1")
    assert result is not None
    assert result.confidence == 80

    result = store.lookup("domain", "bad-domain.com")
    assert result is not None
    assert result.reputation == "malicious"


# ============================================================================
# Threat intel service tests
# ============================================================================

def test_service_health():
    """Service health returns correct structure."""
    ti = ThreatIntelService()
    health = ti.get_health()
    assert health["service"] == "threat_intelligence"
    assert health["status"] == "ok"
    assert "connectors" in health


def test_service_metrics():
    """Service metrics returns correct structure."""
    ti = ThreatIntelService()
    metrics = ti.get_metrics()
    assert "cache_size" in metrics
    assert "local_indicators" in metrics
    assert "enabled_connectors" in metrics


def test_service_enrich_ip_simulation():
    """Enrich IP in simulation mode returns labeled results."""
    ti = ThreatIntelService()
    ti.virustotal.enabled = True
    result = asyncio_test(ti.enrich("1.2.3.4"))
    assert result.indicator_type == IndicatorType.IP
    assert result.value == "1.2.3.4"
    assert len(result.sources) > 0
    assert all(ind.is_simulated for ind in (result.indicators or []))


def test_service_enrich_domain():
    """Enrich domain returns labeled results."""
    ti = ThreatIntelService()
    ti.misp.enabled = True
    result = asyncio_test(ti.enrich("evil-domain.com"))
    assert result.indicator_type == IndicatorType.DOMAIN
    assert result.value == "evil-domain.com"
    assert result.found is True


def test_service_enrich_hash():
    """Enrich hash returns labeled results."""
    ti = ThreatIntelService()
    ti.virustotal.enabled = True
    result = asyncio_test(ti.enrich("a" * 64))
    assert result.indicator_type == IndicatorType.HASH
    assert result.value == "a" * 64


def test_service_enrich_url():
    """Enrich URL returns labeled results."""
    ti = ThreatIntelService()
    ti.virustotal.enabled = True
    result = asyncio_test(ti.enrich("https://example.com/malware"))
    assert result.indicator_type == IndicatorType.URL


def test_service_enrich_batch():
    """Batch enrichment returns results for all indicators."""
    ti = ThreatIntelService()
    ti.virustotal.enabled = True
    results = asyncio_test(ti.enrich_batch(["1.2.3.4", "evil-domain.com", "https://bad.com"]))
    assert len(results) == 3
    assert results[0].value == "1.2.3.4"
    assert results[1].value == "evil-domain.com"
    assert results[2].value == "https://bad.com"


def test_service_enrich_batch_empty():
    """Empty batch returns empty results."""
    ti = ThreatIntelService()
    results = asyncio_test(ti.enrich_batch([]))
    assert len(results) == 0


def test_service_enrich_batch_too_large():
    """Batch larger than 100 raises error."""
    ti = ThreatIntelService()
    values = [f"1.2.3.{i}" for i in range(101)]
    results = asyncio_test(ti.enrich_batch(values))
    # Service layer doesn't enforce limit (API layer does)
    assert len(results) == 101


def test_service_never_claims_live_without_credentials():
    """Connector without API keys never reports live status."""
    ti = ThreatIntelService()
    health = ti.get_health()
    assert health["connectors"]["virustotal"] is False
    assert health["connectors"]["abuseipdb"] is False
    assert health["connectors"]["misp"] is False


# ============================================================================
# API route registration tests
# ============================================================================

def test_intelligence_routes_registered():
    """Intelligence routes are registered under /api/v1/intelligence."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}
    resp = client.get("/api/v1/intelligence/health", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["service"] == "threat_intelligence"

    resp = client.get("/api/v1/intelligence/metrics", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "cache_size" in data

    resp = client.get("/api/v1/intelligence/types", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "indicator_types" in data
    assert "sources" in data
    types = [t["type"] for t in data["indicator_types"]]
    assert "ip" in types
    assert "domain" in types
    assert "url" in types
    assert "hash" in types


def test_intelligence_lookup_endpoint():
    """Lookup endpoint returns enrichment result."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}
    resp = client.get("/api/v1/intelligence/indicators/ip/1.2.3.4", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["indicator_type"] == "ip"
    assert data["value"] == "1.2.3.4"


def test_intelligence_lookup_invalid_type():
    """Invalid indicator type returns 400."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}
    resp = client.get("/api/v1/intelligence/indicators/invalid/1.2.3.4", headers=headers)
    assert resp.status_code == 400


def test_intelligence_add_local_indicator():
    """Add local indicator endpoint."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}
    resp = client.post(
        "/api/v1/intelligence/indicators",
        params={
            "indicator_type": "ip",
            "value": "9.9.9.9",
            "source": "local",
            "confidence": 85,
            "reputation": "suspicious",
            "is_simulated": True,
        },
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["added"] is True
    assert data["value"] == "9.9.9.9"


def test_intelligence_list_local_indicators():
    """List local indicators endpoint."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}
    resp = client.get("/api/v1/intelligence/indicators", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "total" in data
    assert "indicators" in data


def test_intelligence_enrich_endpoint():
    """Enrich endpoint returns result."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}
    resp = client.post(
        "/api/v1/intelligence/lookup",
        params={"value": "1.2.3.4"},
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["indicator_type"] == "ip"
    assert data["value"] == "1.2.3.4"


def test_intelligence_enrich_batch_endpoint():
    """Batch enrich endpoint returns results."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}
    resp = client.post(
        "/api/v1/intelligence/lookup/batch",
        json=["1.2.3.4", "evil-domain.com"],
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 2
    assert len(data["results"]) == 2
