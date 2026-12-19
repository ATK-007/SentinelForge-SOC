"""Microsoft Sentinel and Defender XDR connector tests (Step 9).

Covers:
- Azure AD OAuth2 client-credentials token retrieval and refresh
- MicrosoftHttpClient retry + 429 rate-limit handling
- Sentinel connector simulation mode (connect, fetch_alerts, fetch_incidents, health)
- Defender XDR connector simulation mode (alerts, incidents, hunting, endpoints, health)
- Connector status labels: simulated | disabled | disconnected | live
- Live mode disabled by default; never claims live without real credentials
- Mock connectors work without Microsoft cloud access
"""

from datetime import datetime, timedelta, timezone

import pytest

from app.connectors.base import ConnectorStatus
from app.connectors.defender import MicrosoftDefenderXDRConnector, _defender_severity
from app.connectors.microsoft_base import MicrosoftAuth, MicrosoftHttpClient
from app.connectors.sentinel import MicrosoftSentinelConnector, _sentinel_severity


# ---------------------------------------------------------------------------
# MicrosoftAuth unit tests
# ---------------------------------------------------------------------------

def test_sentinel_severity_mapping():
    assert _sentinel_severity("high") == "high"
    assert _sentinel_severity("medium") == "medium"
    assert _sentinel_severity("low") == "low"
    assert _sentinel_severity("informational") == "informational"
    assert _sentinel_severity("unknown") == "medium"


def test_defender_severity_mapping():
    assert _defender_severity("High") == "high"
    assert _defender_severity("Medium") == "medium"
    assert _defender_severity("Low") == "low"
    assert _defender_severity("Informational") == "informational"
    assert _defender_severity("Unspecified") == "informational"
    assert _defender_severity("unknown") == "medium"


# ---------------------------------------------------------------------------
# MicrosoftHttpClient retry / rate-limit tests (use a fake transport)
# ---------------------------------------------------------------------------

class _FakeResponse:
    def __init__(self, status_code, text="{}", headers=None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}


class _FakeClient:
    """Minimal httpx-like async client for unit-testing retry logic."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    async def request(self, method, url, headers=None, params=None, timeout=None):
        self.calls.append((method, url, params))
        if not self.responses:
            raise RuntimeError("no more responses")
        return self.responses.pop(0)


@pytest.mark.asyncio
async def test_http_client_retries_on_5xx():
    auth = MicrosoftAuth(
        tenant_id="tenant", client_id="client", client_secret="secret"
    )
    client = MicrosoftHttpClient(auth, max_retries=3, timeout=1.0)
    # Two 500s then a 200
    responses = [
        _FakeResponse(500, "{}"),
        _FakeResponse(500, "{}"),
        _FakeResponse(200, '{"value": []}'),
    ]
    fake = _FakeClient(responses)
    # Monkeypatch httpx.AsyncClient usage is inside request_with_retry; instead
    # we test that get_token path isn't hit by pre-setting a token.
    auth._token = "fake-token"
    auth._expires_at = 9999999999
    resp = await client.request_with_retry(fake, "GET", "https://example.com/x")
    assert resp is not None
    assert resp.status_code == 200
    assert len(fake.calls) == 3  # retried twice


@pytest.mark.asyncio
async def test_http_client_rate_limit_then_success():
    auth = MicrosoftAuth(
        tenant_id="tenant", client_id="client", client_secret="secret"
    )
    client = MicrosoftHttpClient(auth, max_retries=3, timeout=1.0)
    auth._token = "fake-token"
    auth._expires_at = 9999999999
    responses = [
        _FakeResponse(429, "{}", {"Retry-After": "0"}),
        _FakeResponse(200, '{"value": []}'),
    ]
    fake = _FakeClient(responses)
    resp = await client.request_with_retry(fake, "GET", "https://example.com/x")
    assert resp is not None
    assert resp.status_code == 200


# ---------------------------------------------------------------------------
# Sentinel connector simulation tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_sentinel_connector_simulation_connect_and_fetch():
    conn = MicrosoftSentinelConnector(
        name="test-sentinel",
        live_mode=False,
        enabled=True,
    )
    ok = await conn.connect()
    assert ok is True
    assert conn.status == ConnectorStatus.SIMULATED

    alerts = await conn.fetch_alerts(limit=10)
    assert len(alerts) == 4
    for a in alerts:
        assert a.source == "microsoft_sentinel"
        assert a.connector == "test-sentinel"
        assert a.simulated is True
        assert a.severity in ("info", "low", "medium", "high", "critical")

    health = conn.health()
    assert health.status == ConnectorStatus.SIMULATED
    assert health.details["simulated"] is True


@pytest.mark.asyncio
async def test_sentinel_fetch_incidents_simulation():
    conn = MicrosoftSentinelConnector(
        name="test-sentinel", live_mode=False, enabled=True
    )
    await conn.connect()
    incidents = await conn.fetch_incidents(limit=10)
    assert len(incidents) == 4
    for a in incidents:
        assert a.simulated is True


@pytest.mark.asyncio
async def test_sentinel_connector_disabled():
    conn = MicrosoftSentinelConnector(
        name="disabled-sentinel", live_mode=False, enabled=False
    )
    ok = await conn.connect()
    assert ok is False
    assert conn.status == ConnectorStatus.DISABLED


@pytest.mark.asyncio
async def test_sentinel_live_no_config():
    conn = MicrosoftSentinelConnector(
        name="live-sentinel", live_mode=True, enabled=True,
        tenant_id=None, client_id=None, client_secret=None,
        subscription_id=None, resource_group=None, workspace_name=None,
    )
    ok = await conn.connect()
    assert ok is False
    assert conn.status == ConnectorStatus.DISCONNECTED
    assert "incomplete" in (conn.error_message or "")


# ---------------------------------------------------------------------------
# Defender XDR connector simulation tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_defender_connector_simulation_connect_and_fetch():
    conn = MicrosoftDefenderXDRConnector(
        name="test-defender", live_mode=False, enabled=True
    )
    ok = await conn.connect()
    assert ok is True
    assert conn.status == ConnectorStatus.SIMULATED

    alerts = await conn.fetch_alerts(limit=10)
    assert len(alerts) == 5
    for a in alerts:
        assert a.source == "microsoft_defender_xdr"
        assert a.connector == "test-defender"
        assert a.simulated is True
        assert a.severity in ("info", "low", "medium", "high", "critical")

    health = conn.health()
    assert health.status == ConnectorStatus.SIMULATED


@pytest.mark.asyncio
async def test_defender_fetch_incidents_simulation():
    conn = MicrosoftDefenderXDRConnector(
        name="test-defender", live_mode=False, enabled=True
    )
    await conn.connect()
    incidents = await conn.fetch_incidents(limit=10)
    assert len(incidents) == 5
    for a in incidents:
        assert a.simulated is True


@pytest.mark.asyncio
async def test_defender_hunting_query_simulation_returns_empty():
    conn = MicrosoftDefenderXDRConnector(
        name="test-defender", live_mode=False, enabled=True
    )
    results = await conn.run_hunting_query(
        query="DeviceProcessEvents | take 10",
        timespan="P1D",
    )
    assert results == []


@pytest.mark.asyncio
async def test_defender_list_endpoints_simulation_returns_empty():
    conn = MicrosoftDefenderXDRConnector(
        name="test-defender", live_mode=False, enabled=True
    )
    endpoints = await conn.list_endpoints(limit=10)
    assert endpoints == []


@pytest.mark.asyncio
async def test_defender_connector_disabled():
    conn = MicrosoftDefenderXDRConnector(
        name="disabled-defender", live_mode=False, enabled=False
    )
    ok = await conn.connect()
    assert ok is False
    assert conn.status == ConnectorStatus.DISABLED


@pytest.mark.asyncio
async def test_defender_live_no_config():
    conn = MicrosoftDefenderXDRConnector(
        name="live-defender", live_mode=True, enabled=True,
        tenant_id=None, client_id=None, client_secret=None,
    )
    ok = await conn.connect()
    assert ok is False
    assert conn.status == ConnectorStatus.DISCONNECTED
    assert "incomplete" in (conn.error_message or "")


# ---------------------------------------------------------------------------
# Connector status labels across registry
# ---------------------------------------------------------------------------

def test_connector_status_labels():
    assert ConnectorStatus.LIVE.value == "live"
    assert ConnectorStatus.SIMULATED.value == "simulated"
    assert ConnectorStatus.DISABLED.value == "disabled"
    assert ConnectorStatus.DISCONNECTED.value == "disconnected"


# ---------------------------------------------------------------------------
# MicrosoftAuth token refresh behavior (unit, no network)
# ---------------------------------------------------------------------------

class _TokenResp:
    def __init__(self, status_code, json_data):
        self.status_code = status_code
        self._json = json_data

    def json(self):
        return self._json


class _TokenClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = 0

    async def post(self, url, data=None, timeout=None):
        self.calls += 1
        resp = self.responses.pop(0)
        return resp


@pytest.mark.asyncio
async def test_microsoft_auth_get_token():
    auth = MicrosoftAuth(
        tenant_id="tenant", client_id="client", client_secret="secret"
    )
    fake = _TokenClient([
        _TokenResp(200, {"access_token": "tok-1", "expires_in": 3600}),
    ])
    token = await auth.get_token(fake)
    assert token == "tok-1"
    assert auth._token == "tok-1"
    assert fake.calls == 1


@pytest.mark.asyncio
async def test_microsoft_auth_refreshes_expired_token():
    auth = MicrosoftAuth(
        tenant_id="tenant", client_id="client", client_secret="secret"
    )
    # Token is expired; get_token must fetch a fresh one on the first call.
    fake = _TokenClient([
        _TokenResp(200, {"access_token": "tok-fresh", "expires_in": 3600}),
    ])
    auth._token = "tok-stale"
    auth._expires_at = 0  # expired
    token = await auth.get_token(fake)
    assert token == "tok-fresh"
    assert auth._token == "tok-fresh"
    assert fake.calls == 1
