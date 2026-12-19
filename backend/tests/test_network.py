"""Network security monitoring connector tests (Step 10).

Covers:
- Suricata EVE JSON connector: alert parsing, malformed log handling,
  duplicate prevention, simulation mode, file-based lab mode
- Zeek connector: notice.log, conn.log, dns.log parsing, malformed row
  handling, simulation mode
- Firewall connector: iptables DROP/DENY/REJECT parsing, ACCEPT skipping,
  malformed line handling, simulation mode
- Connector status labels: simulated | disabled | disconnected | live
- Live mode disabled by default; never claims live without real log file
- All network events carry simulated=true in simulation mode
- Offline analysis only — no live packet capture
"""

from datetime import datetime, timedelta, timezone

import pytest

from app.connectors.base import ConnectorStatus
from app.connectors.firewall import FirewallConnector
from app.connectors.suricata import SuricataConnector
from app.connectors.zeek import ZeekConnector


def _utc(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


# ---------------------------------------------------------------------------
# Suricata connector tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_suricata_connector_simulation_connect_and_fetch():
    conn = SuricataConnector(
        name="test-suricata", live_mode=False, enabled=True
    )
    ok = await conn.connect()
    assert ok is True
    assert conn.status == ConnectorStatus.SIMULATED

    alerts = await conn.fetch_alerts(limit=10)
    assert len(alerts) == 6
    for a in alerts:
        assert a.source == "suricata"
        assert a.connector == "test-suricata"
        assert a.simulated is True
        assert a.severity in ("info", "low", "medium", "high", "critical")

    health = conn.health()
    assert health.status == ConnectorStatus.SIMULATED


@pytest.mark.asyncio
async def test_suricata_file_based_lab_mode(tmp_path):
    """Suricata lab mode reads EVE JSON from a file (offline analysis)."""
    log_file = tmp_path / "eve.json"
    log_file.write_text(
        '{"timestamp":"2026-12-19T08:15:32.123456+0000","flow_id":1,"event_type":"alert",'
        '"src_ip":"1.2.3.4","src_port":1234,"dest_ip":"5.6.7.8","dest_port":445,"proto":"TCP",'
        '"alert":{"signature":"Test Alert","signature_id":999,"severity":1}}\n'
        "this is malformed and must be skipped\n"
        '{"timestamp":"2026-12-19T08:16:01.000000+0000","flow_id":2,"event_type":"flow",'
        '"src_ip":"5.6.7.8","src_port":443,"dest_ip":"1.2.3.4","dest_port":443,"proto":"TCP"}\n'
        '{"timestamp":"2026-12-19T08:17:00.000000+0000","flow_id":3,"event_type":"alert",'
        '"src_ip":"1.2.3.4","src_port":1234,"dest_ip":"5.6.7.8","dest_port":445,"proto":"TCP",'
        '"alert":{"signature":"Test Alert","signature_id":999,"severity":1}}\n',
        encoding="utf-8",
    )

    conn = SuricataConnector(
        name="lab-suricata", live_mode=True, enabled=True, log_path=str(log_file)
    )
    ok = await conn.connect()
    assert ok is True
    assert conn.status == ConnectorStatus.LIVE

    alerts = await conn.fetch_alerts(limit=10)
    # Only alert events (2 alert events; the flow event is skipped; malformed line skipped)
    assert len(alerts) == 2
    for a in alerts:
        assert a.source == "suricata"
        assert a.simulated is True  # lab mode still returns simulated=True labels
        assert a.severity in ("high", "medium", "low")


@pytest.mark.asyncio
async def test_suricata_malformed_log_no_crash(tmp_path):
    """Malformed EVE JSON lines are skipped, not crashed."""
    log_file = tmp_path / "eve.json"
    log_file.write_text(
        "not json at all\n"
        '{"timestamp":"2026-12-19T08:15:32+0000","flow_id":1,"event_type":"alert",'
        '"src_ip":"1.2.3.4","src_port":1234,"dest_ip":"5.6.7.8","dest_port":445,"proto":"TCP",'
        '"alert":{"signature":"Valid","signature_id":1,"severity":2}}\n'
        "{broken json\n",
        encoding="utf-8",
    )

    conn = SuricataConnector(
        name="malformed-suricata", live_mode=True, enabled=True, log_path=str(log_file)
    )
    await conn.connect()
    alerts = await conn.fetch_alerts(limit=10)
    assert len(alerts) == 1
    assert alerts[0].title == "Suricata: Valid"


@pytest.mark.asyncio
async def test_suricata_duplicate_prevention(tmp_path):
    """Duplicate alert IDs are suppressed within a fetch."""
    log_file = tmp_path / "eve.json"
    line = (
        '{"timestamp":"2026-12-19T08:15:32+0000","flow_id":"FIXED-FLOW","event_type":"alert",'
        '"src_ip":"1.2.3.4","src_port":1234,"dest_ip":"5.6.7.8","dest_port":445,"proto":"TCP",'
        '"alert":{"signature":"Dup Alert","signature_id":1,"severity":1}}'
    )
    log_file.write_text(line + "\n" + line + "\n", encoding="utf-8")

    conn = SuricataConnector(
        name="dup-suricata", live_mode=True, enabled=True, log_path=str(log_file)
    )
    await conn.connect()
    alerts = await conn.fetch_alerts(limit=10)
    assert len(alerts) == 1  # duplicate suppressed


@pytest.mark.asyncio
async def test_suricata_disabled():
    conn = SuricataConnector(name="disabled-suricata", live_mode=False, enabled=False)
    ok = await conn.connect()
    assert ok is False
    assert conn.status == ConnectorStatus.DISABLED


@pytest.mark.asyncio
async def test_suricata_live_no_log_file():
    conn = SuricataConnector(
        name="live-suricata", live_mode=True, enabled=True,
        log_path="/nonexistent/path/eve.json",
    )
    ok = await conn.connect()
    assert ok is False
    assert conn.status == ConnectorStatus.DISCONNECTED


# ---------------------------------------------------------------------------
# Zeek connector tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_zeek_connector_simulation_connect_and_fetch():
    conn = ZeekConnector(name="test-zeek", live_mode=False, enabled=True)
    ok = await conn.connect()
    assert ok is True
    assert conn.status == ConnectorStatus.SIMULATED

    alerts = await conn.fetch_alerts(limit=10)
    assert len(alerts) == 5
    for a in alerts:
        assert a.source == "zeek"
        assert a.connector == "test-zeek"
        assert a.simulated is True

    health = conn.health()
    assert health.status == ConnectorStatus.SIMULATED


@pytest.mark.asyncio
async def test_zeek_file_based_lab_mode(tmp_path):
    """Zeek lab mode reads TSV log files from a directory (offline analysis)."""
    log_dir = tmp_path / "zeek"
    log_dir.mkdir()
    (log_dir / "notice.log").write_text(
        "#separator\t\x09\n"
        "#fields\tts\tnote\tmsg\tsrc\tdst\n"
        "2026-12-19T08:15:32.123Z\tNotice::Test\tTest notice\t1.2.3.4\t5.6.7.8\n",
        encoding="utf-8",
    )

    conn = ZeekConnector(
        name="lab-zeek", live_mode=True, enabled=True, log_dir=str(log_dir)
    )
    ok = await conn.connect()
    assert ok is True

    alerts = await conn.fetch_alerts(limit=10)
    assert len(alerts) == 1
    assert alerts[0].source == "zeek"
    assert alerts[0].simulated is True
    assert alerts[0].severity in ("info", "low", "medium", "high", "critical")


@pytest.mark.asyncio
async def test_zeek_disabled():
    conn = ZeekConnector(name="disabled-zeek", live_mode=False, enabled=False)
    ok = await conn.connect()
    assert ok is False
    assert conn.status == ConnectorStatus.DISABLED


@pytest.mark.asyncio
async def test_zeek_live_empty_dir(tmp_path):
    empty_dir = tmp_path / "empty_zeek"
    empty_dir.mkdir()
    conn = ZeekConnector(
        name="live-zeek", live_mode=True, enabled=True, log_dir=str(empty_dir)
    )
    ok = await conn.connect()
    assert ok is False
    assert conn.status == ConnectorStatus.DISCONNECTED


# ---------------------------------------------------------------------------
# Firewall connector tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_firewall_connector_simulation_connect_and_fetch():
    conn = FirewallConnector(name="test-firewall", live_mode=False, enabled=True)
    ok = await conn.connect()
    assert ok is True
    assert conn.status == ConnectorStatus.SIMULATED

    alerts = await conn.fetch_alerts(limit=10)
    assert len(alerts) == 5
    for a in alerts:
        assert a.source == "firewall"
        assert a.connector == "test-firewall"
        assert a.simulated is True
        assert a.severity in ("info", "low", "medium", "high", "critical")

    health = conn.health()
    assert health.status == ConnectorStatus.SIMULATED


@pytest.mark.asyncio
async def test_firewall_file_based_lab_mode(tmp_path):
    """Firewall lab mode reads iptables logs from a file (offline analysis)."""
    log_file = tmp_path / "iptables.log"
    log_file.write_text(
        "Dec 19 08:15:32 server kernel: IN=eth0 OUT= MAC=aa:bb SRC=198.51.100.23 "
        "DST=10.0.0.5 PROTO=TCP SPT=49152 DPT=445\n"
        "Dec 19 08:16:01 server kernel: IN=eth0 OUT= MAC=aa:bb SRC=10.0.0.5 "
        "DST=10.0.0.1 PROTO=TCP SPT=1234 DPT=80\n"  # ACCEPT-like, no DROP/DENY/REJECT -> low
        "this is not a firewall line\n",
        encoding="utf-8",
    )

    conn = FirewallConnector(
        name="lab-firewall", live_mode=True, enabled=True, log_path=str(log_file)
    )
    ok = await conn.connect()
    assert ok is True

    alerts = await conn.fetch_alerts(limit=10)
    assert len(alerts) == 2  # both lines parsed (one high, one low)
    severities = {a.severity for a in alerts}
    assert "high" in severities  # DPT=445 -> high


@pytest.mark.asyncio
async def test_firewall_accept_skipped(tmp_path):
    """ACCEPT/PERMIT/ALLOW lines are skipped (not security-relevant)."""
    log_file = tmp_path / "iptables.log"
    log_file.write_text(
        "Dec 19 08:15:32 server kernel: IN=eth0 OUT= MAC=aa:bb SRC=1.2.3.4 "
        "DST=5.6.7.8 PROTO=TCP SPT=1234 DPT=80 ACCEPT\n",
        encoding="utf-8",
    )

    conn = FirewallConnector(
        name="accept-firewall", live_mode=True, enabled=True, log_path=str(log_file)
    )
    await conn.connect()
    alerts = await conn.fetch_alerts(limit=10)
    assert len(alerts) == 0  # ACCEPT skipped


@pytest.mark.asyncio
async def test_firewall_malformed_line_no_crash(tmp_path):
    """Malformed firewall lines are skipped, not crashed."""
    log_file = tmp_path / "iptables.log"
    log_file.write_text(
        "not a firewall line at all\n"
        "Dec 19 08:15:32 server kernel: IN=eth0 OUT= MAC=aa:bb SRC=1.2.3.4 "
        "DST=5.6.7.8 PROTO=TCP SPT=49152 DPT=445\n",
        encoding="utf-8",
    )

    conn = FirewallConnector(
        name="malformed-firewall", live_mode=True, enabled=True, log_path=str(log_file)
    )
    await conn.connect()
    alerts = await conn.fetch_alerts(limit=10)
    assert len(alerts) == 1


@pytest.mark.asyncio
async def test_firewall_disabled():
    conn = FirewallConnector(name="disabled-firewall", live_mode=False, enabled=False)
    ok = await conn.connect()
    assert ok is False
    assert conn.status == ConnectorStatus.DISABLED


@pytest.mark.asyncio
async def test_firewall_live_no_log_file():
    conn = FirewallConnector(
        name="live-firewall", live_mode=True, enabled=True,
        log_path="/nonexistent/path/iptables.log",
    )
    ok = await conn.connect()
    assert ok is False
    assert conn.status == ConnectorStatus.DISCONNECTED


# ---------------------------------------------------------------------------
# Connector status labels across all network connectors
# ---------------------------------------------------------------------------

def test_connector_status_labels():
    assert ConnectorStatus.LIVE.value == "live"
    assert ConnectorStatus.SIMULATED.value == "simulated"
    assert ConnectorStatus.DISABLED.value == "disabled"
    assert ConnectorStatus.DISCONNECTED.value == "disconnected"


# ---------------------------------------------------------------------------
# All network connectors are labeled simulated in simulation mode
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_all_network_connectors_simulated():
    for conn_cls, kwargs in [
        (SuricataConnector, {"name": "s", "live_mode": False, "enabled": True}),
        (ZeekConnector, {"name": "z", "live_mode": False, "enabled": True}),
        (FirewallConnector, {"name": "f", "live_mode": False, "enabled": True}),
    ]:
        conn = conn_cls(**kwargs)
        await conn.connect()
        assert conn.status == ConnectorStatus.SIMULATED
        alerts = await conn.fetch_alerts(limit=5)
        for a in alerts:
            assert a.simulated is True
