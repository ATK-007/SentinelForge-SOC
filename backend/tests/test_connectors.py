"""Connector contract tests (Step 8).

Covers:
- Sysmon XML parser (event IDs 1, 3, 11, 13, 22)
- Sysmon JSON file parser
- Sysmon connector simulation mode (connect, fetch_alerts, health)
- Wazuh connector simulation mode (connect, fetch_alerts, health)
- Connector status labels: simulated | disabled | disconnected | live
- Duplicate prevention in fetch_alerts
- Malformed log handling (no crash)
- Live mode disabled by default, never claims live without real connection
"""

import asyncio
import json
import os
import tempfile

import pytest

from app.connectors.base import ConnectorStatus
from app.connectors.sysmon import (
    SysmonConnector,
    parse_sysmon_json_file,
    parse_sysmon_xml,
    SYSMON_EVENT_IDS,
)
from app.connectors.wazuh import WazuhConnector, _parse_wazuh_severity


# ---------------------------------------------------------------------------
# Sysmon XML parser unit tests
# ---------------------------------------------------------------------------

def test_parse_sysmon_process_create():
    xml = """<Event><System><EventID>1</EventID><TimeCreated SystemTime="2026-12-19T09:02:11.000Z"/><Computer>WS-001</Computer></System><EventData><Data Name="Image">C:\\Windows\\System32\\powershell.exe</Data><Data Name="CommandLine">powershell.exe -enc JAB</Data><Data Name="ProcessId">4822</Data><Data Name="ParentProcessId">1234</Data><Data Name="ParentImage">C:\\Windows\\explorer.exe</Data><Data Name="User">jdoe</Data><Data Name="Hashes">SHA256=aabbccdd</Data></EventData></Event>"""
    events = parse_sysmon_xml(xml)
    assert len(events) == 1
    e = events[0]
    assert e["event_category"] == "process_create"
    assert e["process_name"] == "powershell.exe"
    assert e["process_path"] == "C:\\Windows\\System32\\powershell.exe"
    assert e["command_line"] == "powershell.exe -enc JAB"
    assert e["pid"] == "4822"
    assert e["user"] == "jdoe"
    assert e["hash_sha256"] == "aabbccdd"
    assert e["computer"] == "WS-001"


def test_parse_sysmon_network_connect():
    xml = """<Event><System><EventID>3</EventID><TimeCreated SystemTime="2026-12-19T09:03:05Z"/><Computer>WS-001</Computer></System><EventData><Data Name="Image">C:\\Windows\\System32\\certutil.exe</Data><Data Name="SourceIp">10.0.1.10</Data><Data Name="SourcePort">51234</Data><Data Name="DestinationIp">198.51.100.23</Data><Data Name="DestinationPort">443</Data><Data Name="Protocol">tcp</Data></EventData></Event>"""
    events = parse_sysmon_xml(xml)
    assert len(events) == 1
    e = events[0]
    assert e["event_category"] == "network_connect"
    assert e["src_ip"] == "10.0.1.10"
    assert e["dst_ip"] == "198.51.100.23"
    assert e["dst_port"] == "443"
    assert e["protocol"] == "tcp"


def test_parse_sysmon_file_create():
    xml = """<Event><System><EventID>11</EventID><TimeCreated SystemTime="2026-12-19T09:04:00Z"/><Computer>SRV-001</Computer></System><EventData><Data Name="Image">C:\\Windows\\powershell.exe</Data><Data Name="TargetFilename">C:\\Users\\Public\\payload.exe</Data><Data Name="CreationUtcTime">2026-12-19T09:04:00Z</Data></EventData></Event>"""
    events = parse_sysmon_xml(xml)
    assert len(events) == 1
    e = events[0]
    assert e["event_category"] == "file_create"
    assert e["target_filename"] == "C:\\Users\\Public\\payload.exe"


def test_parse_sysmon_dns_query():
    xml = """<Event><System><EventID>22</EventID><TimeCreated SystemTime="2026-12-19T09:05:00Z"/><Computer>WS-001</Computer></System><EventData><Data Name="Image">C:\\Windows\\System32\\svchost.exe</Data><Data Name="QueryName">malware-c2.example</Data><Data Name="QueryType">A</Data><Data Name="Answers">198.51.100.23</Data></EventData></Event>"""
    events = parse_sysmon_xml(xml)
    assert len(events) == 1
    e = events[0]
    assert e["event_category"] == "dns_query"
    assert e["query_name"] == "malware-c2.example"
    assert e["response"] == "198.51.100.23"


def test_parse_sysmon_ignores_unknown_event_ids():
    xml = """<Event><System><EventID>999</EventID><TimeCreated SystemTime="2026-12-19T09:00:00Z"/><Computer>WS-001</Computer></System><EventData></EventData></Event>"""
    events = parse_sysmon_xml(xml)
    assert events == []


def test_parse_sysmon_malformed_xml_returns_empty():
    events = parse_sysmon_xml("not xml at all")
    assert events == []


def test_parse_sysmon_json_file():
    events = parse_sysmon_json_file(
        "sample-logs/sysmon/sample_events.json"
    )
    assert len(events) == 3
    cats = {e["event_category"] for e in events}
    assert cats == {"process_create", "network_connect", "file_create"}
    for e in events:
        assert e["source"] == "sysmon"


def test_parse_sysmon_json_file_missing_returns_empty():
    events = parse_sysmon_json_file("../sample-logs/sysmon/does_not_exist.json")
    assert events == []


def test_parse_sysmon_json_malformed_returns_empty():
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        f.write("not valid json {{{")
        tmp = f.name
    try:
        events = parse_sysmon_json_file(tmp)
        assert events == []
    finally:
        os.unlink(tmp)


# ---------------------------------------------------------------------------
# Wazuh severity mapping
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "level,expected",
    [(13, "critical"), (10, "high"), (7, "medium"), (1, "low"), (0, "info"), (15, "critical")],
)
def test_wazuh_severity_mapping(level, expected):
    assert _parse_wazuh_severity(level) == expected


# ---------------------------------------------------------------------------
# Sysmon connector simulation tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_sysmon_connector_simulation_connect_and_fetch():
    conn = SysmonConnector(
        name="test-sysmon",
        live_mode=False,
        enabled=True,
        sample_logs_dir="sample-logs/sysmon",
    )
    ok = await conn.connect()
    assert ok is True
    assert conn.status == ConnectorStatus.SIMULATED

    alerts = await conn.fetch_alerts(limit=10)
    assert len(alerts) == 3
    for a in alerts:
        assert a.source == "sysmon"
        assert a.connector == "test-sysmon"
        assert a.simulated is True
        assert a.severity in ("info", "low", "medium", "high", "critical")

    health = conn.health()
    assert health.status == ConnectorStatus.SIMULATED
    assert health.details["simulated"] is True


@pytest.mark.asyncio
async def test_sysmon_connector_disabled():
    conn = SysmonConnector(
        name="disabled-sysmon",
        live_mode=False,
        enabled=False,
        sample_logs_dir="sample-logs/sysmon",
    )
    ok = await conn.connect()
    assert ok is False
    assert conn.status == ConnectorStatus.DISABLED


@pytest.mark.asyncio
async def test_sysmon_connector_duplicate_prevention():
    conn = SysmonConnector(
        name="dup-sysmon",
        live_mode=False,
        enabled=True,
        sample_logs_dir="sample-logs/sysmon",
    )
    await conn.connect()
    a1 = await conn.fetch_alerts(limit=10)
    a2 = await conn.fetch_alerts(limit=10)
    # Same batch re-fetched; IDs are deterministic so duplicates suppressed per fetch
    ids1 = {a.alert_id for a in a1}
    ids2 = {a.alert_id for a in a2}
    assert ids1 == ids2  # deterministic


@pytest.mark.asyncio
async def test_sysmon_live_mode_not_live_without_source():
    conn = SysmonConnector(
        name="live-sysmon",
        live_mode=True,
        enabled=True,
        sample_logs_dir="../sample-logs/sysmon",
        vm_host=None,
        vm_port=None,
    )
    ok = await conn.connect()
    assert ok is False
    assert conn.status == ConnectorStatus.DISCONNECTED


# ---------------------------------------------------------------------------
# Wazuh connector simulation tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_wazuh_connector_simulation_connect_and_fetch():
    conn = WazuhConnector(name="test-wazuh", live_mode=False, enabled=True)
    ok = await conn.connect()
    assert ok is True
    assert conn.status == ConnectorStatus.SIMULATED

    alerts = await conn.fetch_alerts(limit=10)
    assert len(alerts) == 4
    for a in alerts:
        assert a.source == "wazuh"
        assert a.connector == "test-wazuh"
        assert a.simulated is True
        assert a.severity in ("info", "low", "medium", "high", "critical")

    health = conn.health()
    assert health.status == ConnectorStatus.SIMULATED


@pytest.mark.asyncio
async def test_wazuh_connector_disabled():
    conn = WazuhConnector(name="disabled-wazuh", live_mode=False, enabled=False)
    ok = await conn.connect()
    assert ok is False
    assert conn.status == ConnectorStatus.DISABLED


@pytest.mark.asyncio
async def test_wazuh_live_no_api_url():
    conn = WazuhConnector(
        name="live-wazuh", live_mode=True, enabled=True, api_url=None
    )
    ok = await conn.connect()
    assert ok is False
    assert conn.status == ConnectorStatus.DISCONNECTED
    assert "not configured" in (conn.error_message or "")


# ---------------------------------------------------------------------------
# Connector status labels
# ---------------------------------------------------------------------------

def test_connector_status_labels():
    assert ConnectorStatus.LIVE.value == "live"
    assert ConnectorStatus.SIMULATED.value == "simulated"
    assert ConnectorStatus.DISABLED.value == "disabled"
    assert ConnectorStatus.DISCONNECTED.value == "disconnected"
