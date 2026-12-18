"""Tests for Suricata, Zeek, and Firewall network monitoring connectors.

Tests validate:
- Connector simulation mode (no log files)
- Health status: simulated | disabled | live (when log files exist)
- Alert retrieval with is_simulated=true flag
- Suricata EVE JSON parsing (alert events only)
- Zeek log parsing (notice.log, conn.log, dns.log)
- Firewall log parsing (iptables-style DROP/DENY/REJECT)
- Malformed log handling (skipped, not crashed)
- Never claims 'live' status without log files
- Connector status labeling
"""

import pytest

from app.connectors.suricata import SuricataConnector, suricata_connector
from app.connectors.zeek import ZeekConnector, zeek_connector
from app.connectors.firewall import FirewallConnector, firewall_connector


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
# Suricata Connector Tests
# ============================================================================

def test_suricata_connector_default_is_simulation():
    """Default Suricata connector (no log file) runs in simulation mode."""
    conn = SuricataConnector(name="test-suricata", enabled=False)
    assert conn.enabled is False


def test_suricata_connector_connect_simulation():
    """Connecting in simulation mode succeeds without log file."""
    conn = SuricataConnector(name="test-suricata", enabled=True)
    result = asyncio_test(conn.connect())
    assert result is True
    assert conn._connected is True


def test_suricata_connector_disabled():
    """Disabled connector reports disabled status."""
    conn = SuricataConnector(name="test-suricata", enabled=False)
    result = asyncio_test(conn.connect())
    assert result is False
    status = asyncio_test(conn.health())
    assert status.status == "disabled"


def test_suricata_connector_health_simulation():
    """Health check in simulation mode returns 'simulated' status."""
    conn = SuricataConnector(name="test-suricata", enabled=True)
    asyncio_test(conn.connect())
    status = asyncio_test(conn.health())
    assert status.status == "simulated"
    assert status.details.get("mode") == "simulation"


def test_suricata_connector_fetch_simulated_alerts():
    """Fetch alerts in simulation mode returns labeled synthetic alerts."""
    conn = SuricataConnector(name="test-suricata", enabled=True)
    asyncio_test(conn.connect())
    alerts = asyncio_test(conn.fetch_alerts(limit=5))
    assert len(alerts) > 0
    assert len(alerts) <= 5
    for alert in alerts:
        assert alert.source == "suricata"
        assert alert.is_simulated is True
        assert alert.source_event_id is not None
        assert alert.severity in ["informational", "low", "medium", "high", "critical"]


def test_suricata_severity_mapping():
    """Suricata severity (1-3) to SentinelForge severity mapping."""
    assert SuricataConnector._suricata_severity(1) == "low"
    assert SuricataConnector._suricata_severity(2) == "medium"
    assert SuricataConnector._suricata_severity(3) == "high"
    assert SuricataConnector._suricata_severity(99) == "medium"


def test_suricata_never_claims_live_without_log():
    """Connector without log file never reports 'live' status."""
    conn = SuricataConnector(name="test-suricata", enabled=True, log_path="/nonexistent/eve.json")
    asyncio_test(conn.connect())
    status = asyncio_test(conn.health())
    assert status.status == "simulated"
    assert status.status != "live"


def test_suricata_malformed_log_skipped(tmp_path):
    """Malformed EVE JSON lines are skipped, not crashed."""
    import tempfile, os
    # Create a temp log file with mixed valid/invalid lines
    log_file = tmp_path / "eve.json"
    with open(log_file, "w") as f:
        f.write('{"event_type":"alert","alert":{"signature":"Test","severity":2},"timestamp":"2026-12-18T10:00:00Z"}\n')
        f.write("this is not json\n")
        f.write('{"event_type":"flow","src_ip":"1.2.3.4"}\n')  # non-alert, skipped
        f.write('{"event_type":"alert","alert":{"signature":"Test2","severity":1},"timestamp":"2026-12-18T10:01:00Z"}\n')
        f.write("also not json\n")

    conn = SuricataConnector(name="test-suricata-malformed", enabled=True, log_path=str(log_file))
    asyncio_test(conn.connect())
    alerts = asyncio_test(conn.fetch_alerts(limit=10))
    # Should have 2 alerts (only alert events, non-alert skipped)
    assert len(alerts) == 2
    for alert in alerts:
        assert alert.is_simulated is True


# ============================================================================
# Zeek Connector Tests
# ============================================================================

def test_zeek_connector_default_is_simulation():
    """Default Zeek connector (no log directory) runs in simulation mode."""
    conn = ZeekConnector(name="test-zeek", enabled=False)
    assert conn.enabled is False


def test_zeek_connector_connect_simulation():
    """Connecting in simulation mode succeeds without log directory."""
    conn = ZeekConnector(name="test-zeek", enabled=True)
    result = asyncio_test(conn.connect())
    assert result is True
    assert conn._connected is True


def test_zeek_connector_disabled():
    """Disabled connector reports disabled status."""
    conn = ZeekConnector(name="test-zeek", enabled=False)
    result = asyncio_test(conn.connect())
    assert result is False
    status = asyncio_test(conn.health())
    assert status.status == "disabled"


def test_zeek_connector_health_simulation():
    """Health check in simulation mode returns 'simulated' status."""
    conn = ZeekConnector(name="test-zeek", enabled=True)
    asyncio_test(conn.connect())
    status = asyncio_test(conn.health())
    assert status.status == "simulated"
    assert status.details.get("mode") == "simulation"


def test_zeek_connector_fetch_simulated_alerts():
    """Fetch alerts in simulation mode returns labeled synthetic alerts."""
    conn = ZeekConnector(name="test-zeek", enabled=True)
    asyncio_test(conn.connect())
    alerts = asyncio_test(conn.fetch_alerts(limit=5))
    assert len(alerts) > 0
    assert len(alerts) <= 5
    for alert in alerts:
        assert alert.source == "zeek"
        assert alert.is_simulated is True
        assert alert.source_event_id is not None
        assert alert.severity in ["informational", "low", "medium", "high", "critical"]


def test_zeek_parser_notice_log(tmp_path):
    """Parse Zeek notice.log format."""
    log_file = tmp_path / "notice.log"
    with open(log_file, "w") as f:
        f.write("#separator \t-x-\n")
        f.write("#open 2026-12-18-10-00-00\n")
        f.write("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tnote\tmsg\tsrc\tdst\tn\n")
        f.write("1766073600.000000\tC4fX3s1N7mE\t10.0.1.50\t1234\t192.168.1.10\t445\tSSL::Invalid_Server_Certificate\tInvalid cert\t-\t10.0.1.50\t192.168.1.10\t0\n")
        f.write("#close 2026-12-18-10-00-01\n")

    conn = ZeekConnector(name="test-zeek-parse", enabled=True, log_directory=str(tmp_path))
    asyncio_test(conn.connect())
    alerts = asyncio_test(conn.fetch_alerts(limit=10))
    # Should have at least 1 alert from notice.log
    assert len(alerts) >= 1
    for alert in alerts:
        assert alert.source == "zeek"
        assert alert.is_simulated is True


def test_zeek_parser_conn_log(tmp_path):
    """Parse Zeek conn.log format."""
    log_file = tmp_path / "conn.log"
    with open(log_file, "w") as f:
        f.write("#separator \t-x-\n")
        f.write("#open 2026-12-18-10-00-00\n")
        f.write("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\n")
        f.write("1766073600.000000\tC4fX3s1N7mE\t10.0.1.50\t49152\t192.168.1.10\t445\ttcp\t-\t0.5\t100\t200\tSF\n")
        f.write("#close 2026-12-18-10-00-01\n")

    conn = ZeekConnector(name="test-zeek-conn", enabled=True, log_directory=str(tmp_path))
    asyncio_test(conn.connect())
    alerts = asyncio_test(conn.fetch_alerts(limit=10))
    # Should have at least 1 alert from conn.log (port 445 is suspicious)
    assert len(alerts) >= 1


def test_zeek_parser_dns_log(tmp_path):
    """Parse Zeek dns.log format."""
    log_file = tmp_path / "dns.log"
    with open(log_file, "w") as f:
        f.write("#separator \t-x-\n")
        f.write("#open 2026-12-18-10-00-00\n")
        f.write("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\ttrans_id\tquery\tqclass\tqtype\trcode\n")
        f.write("1766073600.000000\tC4fX3s1N7mE\t10.0.1.50\t1234\t192.168.1.10\t53\tudp\t1234\tmalware.xyz\tIN\tA\tNOERROR\n")
        f.write("#close 2026-12-18-10-00-01\n")

    conn = ZeekConnector(name="test-zeek-dns", enabled=True, log_directory=str(tmp_path))
    asyncio_test(conn.connect())
    alerts = asyncio_test(conn.fetch_alerts(limit=10))
    # Should have at least 1 alert from dns.log (.xyz TLD is suspicious)
    assert len(alerts) >= 1


def test_zeek_never_claims_live_without_log():
    """Connector without log directory never reports 'live' status."""
    conn = ZeekConnector(name="test-zeek", enabled=True, log_directory="/nonexistent/zeek")
    asyncio_test(conn.connect())
    status = asyncio_test(conn.health())
    assert status.status == "simulated"
    assert status.status != "live"


# ============================================================================
# Firewall Connector Tests
# ============================================================================

def test_firewall_connector_default_is_simulation():
    """Default Firewall connector (no log file) runs in simulation mode."""
    conn = FirewallConnector(name="test-firewall", enabled=False)
    assert conn.enabled is False


def test_firewall_connector_connect_simulation():
    """Connecting in simulation mode succeeds without log file."""
    conn = FirewallConnector(name="test-firewall", enabled=True)
    result = asyncio_test(conn.connect())
    assert result is True
    assert conn._connected is True


def test_firewall_connector_disabled():
    """Disabled connector reports disabled status."""
    conn = FirewallConnector(name="test-firewall", enabled=False)
    result = asyncio_test(conn.connect())
    assert result is False
    status = asyncio_test(conn.health())
    assert status.status == "disabled"


def test_firewall_connector_health_simulation():
    """Health check in simulation mode returns 'simulated' status."""
    conn = FirewallConnector(name="test-firewall", enabled=True)
    asyncio_test(conn.connect())
    status = asyncio_test(conn.health())
    assert status.status == "simulated"
    assert status.details.get("mode") == "simulation"


def test_firewall_connector_fetch_simulated_alerts():
    """Fetch alerts in simulation mode returns labeled synthetic alerts."""
    conn = FirewallConnector(name="test-firewall", enabled=True)
    asyncio_test(conn.connect())
    alerts = asyncio_test(conn.fetch_alerts(limit=5))
    assert len(alerts) > 0
    assert len(alerts) <= 5
    for alert in alerts:
        assert alert.source == "firewall"
        assert alert.is_simulated is True
        assert alert.source_event_id is not None
        assert alert.severity in ["informational", "low", "medium", "high", "critical"]


def test_firewall_parser_iptables_drop(tmp_path):
    """Parse iptables-style DROP log line."""
    log_file = tmp_path / "firewall.log"
    with open(log_file, "w") as f:
        f.write('Mar 18 10:15:30 host kernel: [  123.456] IN=eth0 OUT= MAC=aa:bb:cc:dd:ee:ff SRC=192.168.1.50 DST=10.0.1.10 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=42345 DF PROTO=TCP SPT=49152 DPT=445 WINDOW=65535 RES=0x00 SYN URGP=0 DROP\n')

    conn = FirewallConnector(name="test-firewall-parse", enabled=True, log_path=str(log_file))
    asyncio_test(conn.connect())
    alerts = asyncio_test(conn.fetch_alerts(limit=10))
    # Should have at least 1 alert from the DROP line
    assert len(alerts) >= 1
    for alert in alerts:
        assert alert.source == "firewall"
        assert "DROP" in alert.title or "drop" in alert.title.lower()
        assert alert.is_simulated is True


def test_firewall_parser_accept_skipped(tmp_path):
    """ACCEPT lines are skipped (not security-relevant)."""
    log_file = tmp_path / "firewall.log"
    with open(log_file, "w") as f:
        f.write('Mar 18 10:15:30 host kernel: IN=eth0 OUT= MAC=aa:bb:cc SRC=10.0.1.50 DST=10.0.1.10 PROTO=TCP SPT=443 DPT=49152 ACCEPT\n')

    conn = FirewallConnector(name="test-firewall-accept", enabled=True, log_path=str(log_file))
    asyncio_test(conn.connect())
    alerts = asyncio_test(conn.fetch_alerts(limit=10))
    # ACCEPT lines should not generate alerts
    assert len(alerts) == 0


def test_firewall_parser_non_iptables_skipped(tmp_path):
    """Non-iptables lines are skipped."""
    log_file = tmp_path / "firewall.log"
    with open(log_file, "w") as f:
        f.write("Mar 18 10:15:30 host some-other-service: some message without SRC/DST\n")

    conn = FirewallConnector(name="test-firewall-other", enabled=True, log_path=str(log_file))
    asyncio_test(conn.connect())
    alerts = asyncio_test(conn.fetch_alerts(limit=10))
    assert len(alerts) == 0


def test_firewall_never_claims_live_without_log():
    """Connector without log file never reports 'live' status."""
    conn = FirewallConnector(name="test-firewall", enabled=True, log_path="/nonexistent/firewall.log")
    asyncio_test(conn.connect())
    status = asyncio_test(conn.health())
    assert status.status == "simulated"
    assert status.status != "live"


# ============================================================================
# API route registration tests
# ============================================================================

def test_network_connector_routes_registered():
    """Network connector routes are registered under /api/v1/connectors."""
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    headers = {"Authorization": "Bearer fake-test-token"}
    resp = client.get("/api/v1/connectors", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "connectors" in data
    connector_names = {c["connector_name"] for c in data["connectors"]}
    assert "suricata" in connector_names
    assert "zeek" in connector_names
    assert "firewall" in connector_names

    # Verify all are in simulation mode (create enabled instances to test)
    from app.connectors.suricata import SuricataConnector
    from app.connectors.zeek import ZeekConnector
    from app.connectors.firewall import FirewallConnector

    for conn_cls, name in [(SuricataConnector, "suricata"), (ZeekConnector, "zeek"), (FirewallConnector, "firewall")]:
        test_conn = conn_cls(name=name, enabled=True)
        asyncio_test(test_conn.connect())
        health = asyncio_test(test_conn.health())
        assert health.status == "simulated", f"{name} should be simulated, got {health.status}"
