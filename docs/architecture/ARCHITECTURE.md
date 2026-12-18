# SentinelForge System Architecture

**Project:** SentinelForge — Enterprise SOC & AI-Powered Threat Defense Platform  
**Status:** Draft (Phase 1, Step 3)  
**Last updated:** Dec 18 2026

## 1. Overview

SentinelForge is a modular, security-first SOC platform that ingests, normalizes, correlates, and acts on security telemetry from endpoint, network, identity, email, and cloud sources. It supports three operating modes so it can run on a personal Mac (Simulation Mode), in a local lab (Local Lab Mode), or connect to enterprise cloud SIEM/EDR (Enterprise Cloud Mode).

The application is deliberately **simulation-first** so that every feature is demonstrable without paid cloud subscriptions, real malware, or production network access.

## 2. Operating modes

| Mode | Description | External services required | Best for |
|------|-------------|---------------------------|----------|
| **Simulation** | Fully synthetic telemetry, simulated connectors, deterministic random seeds. Works offline. | None | Demo, interviews, development on a Mac |
| **Local Lab** | Real Wazuh/Sysmon/Suricata/Zeek connectors against local or VM-based log sources. No cloud. | Local lab VM / imported logs | Hands-on security monitoring |
| **Enterprise Cloud** | Live Microsoft Sentinel / Defender XDR / VirusTotal / AbuseIPDB / MISP connectors with real credentials. | Cloud subscriptions, API keys | Production SOC (optional) |

Only **Simulation Mode** is enabled by default. Live integrations are opt-in and clearly labeled.

## 3. High-level architecture

### 3.1 Mermaid diagram — system overview

```mermaid
flowchart TD
    subgraph TELEMETRY["Telemetry Sources"]
        ENDPOINT[Endpoint: Sysmon, Windows events, Linux auth]
        NETWORK[Network: Suricata EVE, Zeek, firewall logs]
        IDENTITY[Identity: AD auth, email, cloud audit]
        CLOUD[Cloud: Azure AD, Microsoft 365 audit]
    end

    subgraph INGEST["Ingestion & Normalization Layer"]
        API[REST Ingestion API]
        NORM[Event Normalization Pipeline]
        SCHEMA[Common Event Schema / OCSF-inspired]
        DLQ[Dead-letter queue]
    end

    subgraph CORE["SentinelForge Core (FastAPI + PostgreSQL + Redis + Celery)"]
        AUTH[Authentication & RBAC]
        DETECT[Detection Engine: Sigma, KQL, YARA]
        CORR[Event Correlation & Risk Scoring]
        TI[Threat Intel: VirusTotal, AbuseIPDB, MISP]
        MITRE[MITRE ATT&CK Mapping]
        UBA[User & Entity Behavior Analytics]
        INC[Incident & SLA Management]
        SOAR[SOAR Playbook Engine]
        AI[AI SOC Copilot - NVIDIA API, optional]
    end

    subgraph SIEM_EDR["External SIEM / EDR Connectors (optional)"]
        WAZUH[Wazuh]
        SENTINEL[Microsoft Sentinel]
        DEFENDER[Microsoft Defender XDR]
    end

    subgraph UI["Frontend (React + TypeScript + shadcn/ui)"]
        DASH[SOC Command Center Dashboard]
        EVENTS[Event Explorer]
        INCIDENTS[Incident Management]
        HUNT[Threat Hunting Workspace]
        COPILOT[AI Copilot Chat]
        PLAYBOOKS[SOAR Playbooks]
        REPORTS[Reports & Analytics]
    end

    TELEMETRY --> INGEST
    INGEST --> CORE
    CORE --> SIEM_EDR
    CORE --> UI
    SIEM_EDR -.->|Simulated by default| INGEST
```

### 3.2 Mermaid diagram — data flow

```mermaid
sequenceDiagram
    participant Source as Telemetry Source
    participant Ingest as Ingestion API
    participant Norm as Normalization Pipeline
    participant DB as PostgreSQL
    participant Redis as Redis Cache
    participant Detect as Detection Engine
    participant Correlate as Correlation & Risk
    participant TI as Threat Intel
    participant Incident as Incident Service
    participant UI as Frontend UI

    Source->>Ingest: Raw event (JSON/syslog)
    Ingest->>Norm: Validate + normalize
    Norm->>DB: Store normalized event
    Norm->>Detect: Emit event
    Detect->>TI: Enrich indicators
    Detect->>Correlate: Detection hit
    Correlate->>Incident: Create/update incident
    Incident->>UI: Push alert via API
    UI->>Incident: Analyst investigation
    Incident->>DB: Record audit trail
```

## 4. Service boundaries

| Service | Responsibility | Technology | Bounded by |
|---------|---------------|------------|------------|
| Ingestion API | Receive, validate, normalize raw events | FastAPI | Ingestion boundary |
| Detection Engine | Evaluate Sigma/KQL/YARA rules against events | Python | Detection boundary |
| Correlation Service | Group alerts, compute risk scores, link evidence | Python + PostgreSQL | Correlation boundary |
| Threat Intel Service | Reputation lookups, caching, source attribution | Python + Redis | TI boundary |
| Incident Service | Incident lifecycle, SLA, escalation, evidence | Python + PostgreSQL | Incident boundary |
| SOAR Engine | Playbook execution, approvals, dry-run | Python + Celery | SOAR boundary |
| AI Copilot | LLM-assisted investigation, RAG, redaction | NVIDIA API (optional) | AI boundary (opt-in) |
| Auth Service | JWT, RBAC, sessions, audit logging | FastAPI | Auth boundary |
| Frontend | SOC dashboards, pages, visualizations | React + TypeScript + shadcn/ui | UI boundary |
| Connectors | Wazuh, Sentinel, Defender, Sysmon, Suricata, Zeek adapters | Python | Connector boundary (optional) |

## 5. Database entities

Core entities (Alembic-managed, PostgreSQL):

- `users` — id, email, password_hash, role, is_active, created_at, last_login
- `roles` — id, name, permissions (JSON)
- `assets` — id, hostname, ip, os, criticality, owner, last_seen
- `endpoints` — id, agent_id, hostname, os, sysmon_version, health_status
- `security_events` — id, event_id, source, timestamp, normalized schema JSON, raw_ref
- `alerts` — id, event_ids[], rule_id, severity, status, risk_score, created_at
- `detection_rules` — id, rule_id, type (sigma/kql/yara/native), content, enabled, version, mitre_mapping
- `detection_executions` — id, rule_id, event_count, hits, executed_at
- `incidents` — id, incident_number, title, status, severity, assigned_to, created_at, closed_at
- `investigation_timelines` — id, incident_id, event_id, timestamp, actor, action
- `analyst_notes` — id, incident_id, user_id, content, created_at
- `evidence_records` — id, incident_id, file_path, hash, collected_by, collected_at
- `threat_indicators` — id, indicator, type (ip/domain/url/hash), source, confidence, score, expires_at
- `mitre_techniques` — id, technique_id, name, tactic, version
- `sla_policies` — id, severity, ack_minutes, investigation_minutes
- `escalations` — id, incident_id, level, reason, triggered_by, triggered_at
- `soar_playbooks` — id, name, steps JSON, enabled, requires_approval
- `soar_executions` — id, playbook_id, incident_id, status, result, executed_at
- `approval_requests` — id, incident_id, action, approver, status, requested_at, decided_at
- `audit_logs` — id, user_id, action, resource, details, ip, timestamp
- `reports` — id, type, title, generated_by, format, file_path, generated_at
- `connector_health` — id, connector, status, last_sync, error_message, updated_at

All timestamps stored in UTC. Indexes on frequently queried columns (timestamp, severity, status, assigned_to, rule_id).

## 6. Event schema (OCSF-inspired common schema)

```json
{
  "event_id": "uuid",
  "event_time": "ISO8601 UTC",
  "ingest_time": "ISO8601 UTC",
  "source": "wazuh|sysmon|sentinel|suricata|zeek|simulation",
  "source_connector": "string",
  "category": "authentication|process|network|file|email|cloud",
  "class_uid": 1001,
  "severity": "info|low|medium|high|critical",
  "severity_score": 1-10,
  "actor": { "user_id", "username", "domain" },
  "asset": { "hostname", "ip", "os", "asset_id" },
  "process": { "pid", "ppid", "name", "path", "command_line" },
  "network": { "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "direction" },
  "dns": { "query", "response", "resolver" },
  "file": { "path", "hash_sha256", "hash_md5", "size", "action" },
  "email": { "sender", "recipient", "subject", "message_id" },
  "cloud": { "tenant", "subscription", "operation", "service" },
  "raw_reference": "original event reference",
  "normalized": true,
  "simulated": true|false
}
```

## 7. API contracts

Versioned REST APIs under `/api/v1/`.

| Resource | Endpoints | Auth required |
|----------|-----------|---------------|
| Auth | POST /auth/login, POST /auth/refresh, POST /auth/logout | No (login) / Yes |
| Users | GET/POST/PATCH/DELETE /api/v1/users | Yes (admin) |
| Roles | GET /api/v1/roles | Yes |
| Events | GET /api/v1/events (filter, paginate, search) | Yes |
| Alerts | GET/PATCH /api/v1/alerts | Yes |
| Incidents | GET/POST/PATCH /api/v1/incidents | Yes |
| Investigation | GET /api/v1/incidents/{id}/timeline | Yes |
| Evidence | GET/POST /api/v1/evidence | Yes |
| Detection rules | GET /api/v1/detection-rules | Yes |
| Threat intel | GET /api/v1/intelligence/indicators | Yes |
| MITRE | GET /api/v1/mitre/coverage | Yes |
| Risk | GET /api/v1/risk/scores | Yes |
| SLA | GET /api/v1/sla | Yes |
| SOAR | GET/POST /api/v1/soar/playbooks, /executions | Yes (approval for disruptive) |
| AI | POST /api/v1/ai/copilot/query | Yes (optional) |
| Connectors | GET /api/v1/connectors/health | Yes |
| Reports | GET/POST /api/v1/reports | Yes |
| Audit | GET /api/v1/audit-logs | Yes (auditor/admin) |

Standard error response:
```json
{ "error": "error_code", "message": "human readable", "details": {}, "timestamp": "ISO8601" }
```

OpenAPI documentation auto-generated at `/docs` and `/openapi.json`.

## 8. Communication flows

- **Telemetry → Ingestion**: JSON over HTTPS (or file import in lab), async processing via Celery
- **Ingestion → Detection**: internal event bus (Redis/Celery)
- **Detection → Threat Intel**: async enrichment with caching + rate-limit handling
- **Detection → Incident**: alert grouping + incident creation
- **Frontend → Backend**: REST API with JWT Bearer tokens
- **SOAR → External actions**: only after human approval; dry-run supported
- **AI Copilot → LLM**: NVIDIA API, opt-in, all logs treated as untrusted, redaction applied

## 9. Security boundaries

- No secrets hardcoded — all via environment variables (.env.example provided, .env never committed)
- JWT short-lived access tokens + refresh-token rotation
- RBAC enforced on every API endpoint
- Rate limiting on auth and ingestion endpoints
- Security headers (CSP, HSTS, X-Content-Type-Options, etc.)
- CORS restricted to configured origins
- Input validation via Pydantic schemas
- Audit logging for all state-changing operations
- Human approval required for: endpoint isolation, account disabling, firewall blocking, other disruptive SOAR actions
- AI never executes commands or approves containment
- Public demo: read-only, synthetic data, no destructive actions, no real credentials
- Sensitive data redaction in logs and AI prompts
- Databases/Redis/admin services not exposed publicly by default

## 10. Failure handling

- Connector outages: marked disconnected, retry with backoff, health endpoint reports status
- Malformed events: dead-letter queue, validation error recorded, processing continues
- Duplicate events: detected by event_id, suppressed
- AI service unavailable: non-AI fallback (rule-based summarization)
- Database outage: startup health check fails, clear error message
- Batch ingestion large events: chunked processing, progress tracking
- Data retention: configurable, default 90 days for events, 1 year for incidents

## 11. Resource requirements (Mac-optimized)

Simulation Mode (default, personal Mac):
- Python + FastAPI backend: ~200-400 MB RAM
- PostgreSQL: ~256-512 MB RAM
- Redis: ~100 MB RAM
- Celery worker: ~150-300 MB RAM
- Frontend dev server: ~200-400 MB RAM
- **Total: ~1-1.5 GB RAM** — suitable for 8 GB Mac

Resource-intensive services (Suricata, Zeek, live network capture, live cloud connectors) are optional and disabled by default.

## 12. Initial repository structure

```
SentinelForge-SOC/
├── backend/              # FastAPI application
├── frontend/             # React + TypeScript frontend
├── detection-rules/      # Sigma, KQL, YARA rules
├── threat-hunting/       # Hunting queries
├── soar-playbooks/       # SOAR playbook definitions
├── simulations/          # Synthetic telemetry generators
├── sample-logs/          # Sample log files
├── dashboards/           # Grafana dashboard definitions
├── infrastructure/       # Docker, compose, reverse proxy
├── migrations/           # Alembic migrations
├── tests/                # Backend and frontend tests
├── reports/              # Test and audit reports
├── screenshots/          # Application screenshots
├── portfolio-integration/# Portfolio sync artifacts
├── docs/                 # Architecture, guides, assets
├── scripts/              # publish, metadata, sync scripts
├── .github/              # Workflows, issue templates
├── AGENTS.md
├── PROJECT_STATUS.md
├── TASKS.md
├── CHANGELOG.md
├── Makefile
├── docker-compose.yml
├── project-metadata.json
├── .env.example
├── .gitignore
├── LICENSE
└── README.md
```

## 13. Complexity review for Mac

Reviewed for unnecessary complexity:
- Live network packet capture: **removed from core**, optional only (requires root/sudo, not suitable for Mac demo)
- Real Microsoft cloud sync: **disabled by default**, mock connectors provided
- ML-based behavioral analytics: **replaced with explainable statistical baselines** (not claimed as advanced ML)
- Container orchestration (Kubernetes): **not used**, Docker Compose only
- Heavy vector database for RAG: **optional**, simple document search used by default

The architecture is practical for an 8 GB RAM Apple M2 Mac in Simulation Mode.

---

## Architecture decision records

See:
- `docs/architecture/adr-001-operating-modes.md`
- `docs/architecture/adr-002-detection-stack.md`
- `docs/architecture/adr-003-database-choice.md`
- `docs/architecture/adr-004-ai-integration.md`
