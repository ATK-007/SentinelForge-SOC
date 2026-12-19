# Network Security Monitoring

**Components:** Suricata (EVE JSON), Zeek (TSV logs), Firewall (iptables/nftables/Windows/pfSense)  
**Status:** Implemented (simulation mode by default; live mode opt-in)  
**Live packet capture:** NOT supported — offline analysis of authorized lab log files only

## Overview

SentinelForge ingests network security telemetry from three sources:

| Connector | Source | Log Format | Capabilities |
|-----------|--------|------------|--------------|
| Suricata | `suricata` | EVE JSON | Alert events with signature, severity, src/dst IP/port, protocol |
| Zeek | `zeek` | TSV (notice.log, conn.log, dns.log, http.log, ssl.log, files.log) | DNS queries, connections, notices, alerts |
| Firewall | `firewall` | iptables/nftables, Windows Firewall, pfSense, generic syslog | DROP/DENY/REJECT actions, src/dst tracking |

All network events are normalized into the common `ConnectorAlert` schema with:
- Source and destination IP addresses and ports
- Protocol and action
- Severity scoring
- MITRE ATT&CK rule mapping (where available)
- `simulated=true` label in simulation mode

## Configuration

Network connectors are disabled by default. Enable them in `.env`:

```env
SIMULATION_MODE=true
LIVE_CONNECTORS_ENABLED=false

# Network connectors (live mode)
ENABLE_SURICATA=false
ENABLE_ZEEK=false
ENABLE_FIREWALL=false
```

When live mode is enabled for a connector, SentinelForge reads from the configured log file
(offline analysis only). It does NOT capture live network packets.

## API endpoints

```bash
# List all connectors with health status
GET /api/v1/connectors

# Connector health
GET /api/v1/connectors/suricata
GET /api/v1/connectors/zeek
GET /api/v1/connectors/firewall

# Fetch alerts (simulated by default)
POST /api/v1/connectors/suricata/fetch?limit=50
POST /api/v1/connectors/zeek/fetch?limit=50
POST /api/v1/connectors/firewall/fetch?limit=50

# Fetch alerts (GET variant)
GET /api/v1/connectors/suricata/alerts?limit=50
```

## Security boundaries

- **No live packet capture:** Connectors only read log files from disk. They do not
  capture traffic from any network interface.
- **Authorized lab traffic only:** Offline analysis is permitted only on log files from
  networks you own or have explicit authorization to monitor.
- **Simulation mode default:** All connectors return clearly labeled synthetic data
  (`simulated=true`) when live mode is disabled.
- **No false live claims:** A connector reports `status: live` only after successfully
  reading from an actual log file. Otherwise it reports `simulated` or `disconnected`.
- **Malformed log handling:** Corrupted JSON (Suricata) or malformed TSV rows (Zeek)
  are skipped, never crash the connector.
- **Duplicate prevention:** Alert IDs are deduplicated within each fetch.

## Sample data

Sample log files are provided for offline analysis:

- `sample-logs/network/suricata/eve.json` — Suricata EVE JSON alert events
- `sample-logs/network/zeek/notice.log` — Zeek notices
- `sample-logs/network/zeek/conn.log` — Zeek connections
- `sample-logs/network/zeek/dns.log` — Zeek DNS queries
- `sample-logs/network/firewall/iptables.log` — iptables DROP/DENY log lines

All sample data is synthetic and labeled `simulated=true`.

## Severity mapping

- **Suricata:** Alert severity (1-3) → high/medium/low
- **Zeek:** Notice name keywords → critical/high/medium/low
- **Firewall:** Action (DROP/DENY/REJECT) + destination port (445/3389/22/23 → high)

## Limitations

- Live integration reads from log files only; no packet capture or network interface access.
- Suricata parser processes `event_type: "alert"` events only.
- Zeek parser supports notice.log, conn.log, dns.log, http.log, ssl.log, files.log.
- Firewall parser supports iptables/nftables-style `SRC=`/`DST=`/`SPT=`/`DPT=`/`PROTO=` lines.
