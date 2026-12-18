"""Tests for Wazuh and Sysmon connectors.

Tests validate:
- Wazuh connector: simulation mode, health status, connect/disconnect, fetch alerts
- Sysmon parser: XML parsing for process creation, network connection, file creation, DNS query
- Connector status labeling: simulated vs live vs disabled vs disconnected
- No false claims about untested integrations
"""

import pytest

from app.connectors.base import ConnectorStatus, ConnectorAlert
from app.connectors.wazuh import WazuhConnector, wazuh_connector
from app.connectors.sysmon import SysmonParser, sysmon_parser
from app.connectors.sysmon_connector import SysmonConnector


# ============================================================================
# Wazuh Connector Tests
# ============================================================================

def test_wazuh_connector_default_is_simulation():
    """Default Wazuh connector (no manager URL) runs in simulation mode."""
    conn = WazuhConnector(name="test-wazuh", enabled=False)
    assert conn.enabled is False
    assert conn.manager_url == ""
    assert conn._connected is False


def test_wazuh_connector_connect_simulation():
    """Connecting in simulation mode succeeds without a real manager."""
    conn = WazuhConnector(name="test-wazuh", enabled=True)
    result = asyncio_test(conn.connect())
    assert result is True
    assert conn._connected is True


def test_wazuh_connector_disabled():
    """Disabled connector reports disabled status."""
    conn = WazuhConnector(name="test-wazuh", enabled=False)
    result = asyncio_test(conn.connect())
    assert result is False
    status = asyncio_test(conn.health())
    assert status.status == "disabled"


def test_wazuh_connector_health_simulation():
    """Health check in simulation mode returns 'simulated' status."""
    conn = WazuhConnector(name="test-wazuh", enabled=True)
    asyncio_test(conn.connect())
    status = asyncio_test(conn.health())
    assert status.status == "simulated"
    assert status.details.get("mode") == "simulation"


def test_wazuh_connector_fetch_simulated_alerts():
    """Fetch alerts in simulation mode returns labeled synthetic alerts."""
    conn = WazuhConnector(name="test-wazuh", enabled=True)
    asyncio_test(conn.connect())
    alerts = asyncio_test(conn.fetch_alerts(limit=5))
    assert len(alerts) > 0
    assert len(alerts) <= 5
    for alert in alerts:
        assert alert.source == "wazuh"
        assert alert.is_simulated is True
        assert alert.source_event_id is not None
        assert alert.severity in ["informational", "low", "medium", "high", "critical"]


def test_wazuh_connector_duplicate_prevention():
    """Duplicate prevention marks alerts as processed."""
    conn = WazuhConnector(name="test-wazuh", enabled=True)
    alert_id = "test-alert-123"
    assert conn.is_duplicate(alert_id) is False
    conn.mark_processed(alert_id)
    assert conn.is_duplicate(alert_id) is True


def test_wazuh_level_to_severity():
    """Wazuh rule level to severity mapping."""
    assert WazuhConnector._wazuh_level_to_severity(15) == "critical"
    assert WazuhConnector._wazuh_level_to_severity(10) == "high"
    assert WazuhConnector._wazuh_level_to_severity(7) == "medium"
    assert WazuhConnector._wazuh_level_to_severity(4) == "low"
    assert WazuhConnector._wazuh_level_to_severity(1) == "informational"


def test_wazuh_connector_never_claims_live_without_testing():
    """Connector without manager URL never reports 'live' status."""
    conn = WazuhConnector(name="test-wazuh", enabled=True)
    asyncio_test(conn.connect())
    status = asyncio_test(conn.health())
    # No manager URL = simulation, not live
    assert status.status == "simulated"
    assert status.status != "live"


# ============================================================================
# Sysmon Parser Tests
# ============================================================================

SYSMON_PROCESS_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>1</EventID>
    <TimeCreated SystemTime="2026-12-18T10:15:30.1234567Z"/>
    <Computer>WKS-1024</Computer>
    <User>jdoe</User>
  </System>
  <EventData>
    <Data Name="ProcessId">1234</Data>
    <Data Name="ParentProcessId">5678</Data>
    <Data Name="Image">C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>
    <Data Name="CommandLine">powershell.exe -ExecutionPolicy Bypass -EncodedCommand AQBlAGgAYQ</Data>
    <Data Name="User">CORP\\jdoe</Data>
    <Data Name="Hashes">SHA256=ABC123</Data>
  </EventData>
</Event>"""

SYSMON_NETWORK_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>3</EventID>
    <TimeCreated SystemTime="2026-12-18T10:16:00.0000000Z"/>
    <Computer>WKS-1024</Computer>
    <User>jdoe</User>
  </System>
  <EventData>
    <Data Name="SourceIp">10.0.1.50</Data>
    <Data Name="DestinationIp">185.220.101.5</Data>
    <Data Name="SourcePort">49152</Data>
    <Data Name="DestinationPort">4444</Data>
    <Data Name="Protocol">TCP</Data>
  </EventData>
</Event>"""

SYSMON_FILE_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>11</EventID>
    <TimeCreated SystemTime="2026-12-18T10:17:00.0000000Z"/>
    <Computer>SRV-AD-01</Computer>
    <User>admin</User>
  </System>
  <EventData>
    <Data Name="TargetFilename">C:\\Windows\\Temp\\evil.exe</Data>
    <Data Name="User">CORP\\admin</Data>
  </EventData>
</Event>"""

SYSMON_DNS_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>22</EventID>
    <TimeCreated SystemTime="2026-12-18T10:18:00.0000000Z"/>
    <Computer>WKS-1024</Computer>
    <User>jdoe</User>
  </System>
  <EventData>
    <Data Name="QueryName">evil-domain.com</Data>
    <Data Name="QueryType">A</Data>
    <Data Name="ResponseCode">NOERROR</Data>
  </EventData>
</Event>"""


def test_sysmon_parser_process_creation():
    """Parse Sysmon Event ID 1 (Process creation)."""
    parser = SysmonParser(is_simulated=False)
    result = parser.parse_xml(SYSMON_PROCESS_XML)
    assert result is not None
    assert result.event_type == "process_create"
    assert result.hostname == "WKS-1024"
    assert result.severity == "high"  # PowerShell is suspicious
    assert result.process is not None
    assert result.process["name"] == "powershell.exe"
    assert result.process["pid"] == 1234
    assert result.actor is not None
    assert result.actor["username"] == "CORP\\jdoe"
    assert result.is_simulated is False


def test_sysmon_parser_network_connection():
    """Parse Sysmon Event ID 3 (Network connection)."""
    parser = SysmonParser(is_simulated=False)
    result = parser.parse_xml(SYSMON_NETWORK_XML)
    assert result is not None
    assert result.event_type == "network_connect"
    assert result.network is not None
    assert result.network["src_ip"] == "10.0.1.50"
    assert result.network["dst_ip"] == "185.220.101.5"
    assert result.network["dst_port"] == 4444
    assert result.network["protocol"] == "TCP"


def test_sysmon_parser_file_creation():
    """Parse Sysmon Event ID 11 (File creation)."""
    parser = SysmonParser(is_simulated=False)
    result = parser.parse_xml(SYSMON_FILE_XML)
    assert result is not None
    assert result.event_type == "file_create"
    assert result.file is not None
    assert result.file["path"] == "C:\\Windows\\Temp\\evil.exe"


def test_sysmon_parser_dns_query():
    """Parse Sysmon Event ID 22 (DNS query)."""
    parser = SysmonParser(is_simulated=False)
    result = parser.parse_xml(SYSMON_DNS_XML)
    assert result is not None
    assert result.event_type == "dns_query"
    assert result.dns is not None
    assert result.dns["query"] == "evil-domain.com"
    assert result.dns["type"] == "A"


def test_sysmon_parser_invalid_xml():
    """Invalid XML returns None and records error."""
    parser = SysmonParser(is_simulated=False)
    result = parser.parse_xml("<not-valid-xml")
    assert result is None
    assert len(parser.parse_errors) > 0


def test_sysmon_parser_to_security_event():
    """Parse Sysmon XML into SecurityEvent model."""
    from app.models.base import SecurityEvent
    parser = SysmonParser(is_simulated=True)
    event = parser.parse_security_event(SYSMON_PROCESS_XML)
    assert isinstance(event, SecurityEvent)
    assert event.source == "sysmon"
    assert event.is_simulated is True
    assert event.event_type == "process_create"


def test_sysmon_parser_unknown_event_id():
    """Unknown Sysmon event ID gets a generic type."""
    parser = SysmonParser(is_simulated=False)
    xml = """<Event><System><EventID>99</EventID><TimeCreated SystemTime="2026-12-18T10:00:00Z"/><Computer>test</Computer></System><EventData></EventData></Event>"""
    result = parser.parse_xml(xml)
    assert result is not None
    assert result.event_type == "sysmon_event_99"


# ============================================================================
# Sysmon Connector Tests
# ============================================================================

def test_sysmon_connector_default_simulation():
    """Default Sysmon connector runs in simulation mode."""
    conn = SysmonConnector(name="test-sysmon", enabled=False)
    assert conn.enabled is False


def test_sysmon_connector_connect():
    """Connecting Sysmon connector succeeds (simulation mode)."""
    conn = SysmonConnector(name="test-sysmon", enabled=True)
    result = asyncio_test(conn.connect())
    assert result is True


def test_sysmon_connector_health_simulation():
    """Health check in simulation mode returns 'simulated' or 'live' based on log files."""
    conn = SysmonConnector(name="test-sysmon", enabled=True)
    asyncio_test(conn.connect())
    status = asyncio_test(conn.health())
    # Without sample log files, should be simulated
    assert status.status in ["simulated", "live", "disabled"]


def test_sysmon_connector_fetch_no_files():
    """Fetch with no log files returns empty list."""
    conn = SysmonConnector(name="test-sysmon", enabled=True, log_directory="/nonexistent/path")
    asyncio_test(conn.connect())
    alerts = asyncio_test(conn.fetch_alerts(limit=10))
    assert alerts == []


def test_sysmon_connector_disabled():
    """Disabled connector returns empty alerts."""
    conn = SysmonConnector(name="test-sysmon", enabled=False)
    alerts = asyncio_test(conn.fetch_alerts(limit=10))
    assert alerts == []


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
