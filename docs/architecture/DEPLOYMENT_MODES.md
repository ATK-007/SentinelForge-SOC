# Deployment Modes — Simulation, Local Lab, Enterprise Cloud

**Project:** SentinelForge  
**Status:** Phase 1, Step 3 — Architecture Design

---

## 1. Overview

SentinelForge supports three operating modes. The mode controls which connectors are active, whether external services are contacted, and how data is labeled. **Simulation Mode is the default** and requires no paid services or external accounts.

---

## 2. Mode Comparison

| Capability | Simulation (default) | Local Lab | Enterprise Cloud |
|------------|---------------------|-----------|------------------|
| External services required | None | Local lab appliances | Microsoft Sentinel, Defender XDR, TI feeds |
| Paid subscription required | No | No | Yes (for cloud services) |
| Works on 8 GB Mac | Yes | Yes (opt-in services) | Yes (API calls only) |
| Synthetic telemetry | Yes | Optional supplement | No |
| Live Wazuh/Sysmon | Simulated | Live (lab) | Simulated unless configured |
| Live Microsoft Sentinel/Defender | Simulated | Simulated | Live (opt-in) |
| Live TI lookups | Simulated | Simulated | Live (opt-in) |
| Live network capture | No | Optional (authorized lab) | No |
| Connector status shown as | `simulated` | `live` / `disconnected` | `live` / `disabled` / `disconnected` |
| `is_simulated` on events | `true` | `false` for lab data | `false` for cloud data |

---

## 3. Simulation Mode (default)

### What runs
- FastAPI backend
- PostgreSQL (Docker)
- Redis (Docker)
- Celery worker (Docker)
- Synthetic telemetry generator
- Simulated connectors (all report `simulated`)

### Required
- Docker + Docker Compose

### Optional
- React frontend dev server

### Commands
```bash
make setup        # configure environment
make up           # start PostgreSQL, Redis, backend
make seed         # load reproducible demonstration data
make demo         # alias for seed + start
```

### What is simulated
- Windows security events, Sysmon process events, Linux auth logs, firewall events, DNS, network connections, endpoint alerts, identity events, email alerts, cloud audit events.
- Wazuh, Microsoft Sentinel, Defender XDR, Sysmon, Suricata, Zeek connectors (report `simulated`, return synthetic data).

### Labeling
All events carry `is_simulated: true`. UI displays a persistent "Simulation Mode" banner.

---

## 4. Local Lab Mode

### What connects
- Wazuh manager (lab appliance or VM)
- Sysmon endpoints (Windows lab VMs)
- Suricata / Zeek (authorized lab traffic capture)
- Firewall logs (lab firewall)

### Required
- Docker + Docker Compose
- Authorized, isolated lab network
- Network access to lab appliances

### What remains simulated
- Microsoft Sentinel, Defender XDR, TI feeds (unless separately configured)

### Labeling
Lab events carry `is_simulated: false`. Connector status shown as `live` when reachable, `disconnected` otherwise. Never claims integration works unless tested against the actual service.

### Safety
- No traffic capture from networks without explicit authorization.
- Live packet capture is opt-in and resource-gated.

---

## 5. Enterprise Cloud Mode

### What connects
- Microsoft Sentinel (Azure)
- Microsoft Defender XDR
- VirusTotal, AbuseIPDB, MISP (TI feeds)

### Required
- Azure tenant with appropriate permissions
- API keys for TI services (environment variables only)
- Network access to public endpoints

### What remains simulated
- Nothing (all configured connectors live)

### Labeling
Connector status: `live`, `disabled`, or `disconnected`. Clearly displayed in UI. Disabled by default — must be explicitly enabled.

### Credentials
All secrets via `.env` (never committed). Never request or store user passwords.

---

## 6. Mode Switching

Mode is selected via environment variable `SENTINELFORGE_MODE`:
- `simulation` (default)
- `local_lab`
- `enterprise_cloud`

Connector profiles are enabled via `ENABLED_CONNECTORS` (comma-separated):
```
ENABLED_CONNECTORS=wazuh,suricata
```

### Example .env (simulation)
```env
SENTINELFORGE_MODE=simulation
ENABLED_CONNECTORS=
DEBUG=true
```

### Example .env (local lab)
```env
SENTINELFORGE_MODE=local_lab
ENABLED_CONNECTORS=wazuh,sysmon,suricata
WAZUH_MANAGER_URL=https://lab-wazuh.local
```

### Example .env (enterprise cloud — credentials NOT committed)
```env
SENTINELFORGE_MODE=enterprise_cloud
ENABLED_CONNECTORS=sentinel,defender,virustotal,abuseipdb
AZURE_CLIENT_ID=...
AZURE_CLIENT_SECRET=...
VIRUSTOTAL_API_KEY=...
```

---

## 7. Resource Profiles (Docker Compose)

| Profile | Services | Est. RAM | When to use |
|---------|----------|----------|-------------|
| `simulation` | db, redis, backend, worker | ~1.5–2 GB | Default development |
| `with-frontend` | + frontend | +0.5–1 GB | Full local UI development |
| `lab` | + wazuh, suricata | +1–2 GB | Local Lab Mode |
| `all` | everything | ~4–5 GB | Full local stack (8 GB Mac, close to limit) |

Start only needed services:
```bash
docker compose --profile simulation up
docker compose --profile lab up wazuh suricata
```

---

## 8. Mac Practicality Notes

- 8 GB RAM: run `simulation` profile by default; add `lab` services only when needed.
- PostgreSQL and Redis are not installed on the macOS host — Docker Compose provisions them.
- Python 3.12 target: backend runs in Docker (`python:3.12` image); host Python 3.9.6 used only for light tooling.
- Avoid running Suricata live capture and full Wazuh stack simultaneously on the Mac.

---

## 9. Failure Behavior by Mode

| Failure | Simulation | Local Lab | Enterprise Cloud |
|---------|------------|-----------|------------------|
| Connector down | N/A (simulated) | Marked `disconnected`; retry with backoff | Marked `disconnected`; cached data used |
| TI service unavailable | N/A | N/A | Cached reputation; `unknown` indicators |
| Network partition | N/A | Lab data queued for replay | Cloud alerts paused; local simulation continues |

---

*End of deployment modes document.*