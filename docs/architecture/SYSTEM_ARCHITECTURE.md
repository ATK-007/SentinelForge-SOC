# SentinelForge System Architecture

**Project:** SentinelForge — Enterprise SOC & AI-Powered Threat Defense Platform  
**Repository:** SentinelForge-SOC  
**Status:** Phase 1, Step 3 — Architecture Design  
**Platform:** macOS Darwin 23.6.0, Apple M2 (arm64), 8 GB RAM  
**Classification:** Internal design document — no secrets

---

## 1. Architecture Overview

SentinelForge is a modular, security-first Security Operations Center (SOC) platform
that unifies SIEM, EDR, security monitoring, detection engineering, threat intelligence,
incident management, SOAR automation, threat hunting, and AI-assisted investigation.

The architecture follows a **layered, modular design** with clear service boundaries so
each capability can run independently, be tested in isolation, and be enabled/disabled
based on the selected operating mode and available hardware.

### Core design principles

| Principle | Application |
|-----------|-------------|
| Simulation-first | Core application works without paid cloud subscriptions; synthetic data is clearly labeled |
| Modular connectors | Each external telemetry source (Wazuh, Sentinel, Defender XDR, Sysmon, Suricata, Zeek) is an isolated, swappable connector |
| Least privilege | RBAC with six roles; human approval required for disruptive SOAR actions |
| No hardcoded secrets | All credentials via environment variables; .env files never committed |
| Mac-practical | Resource-intensive services (Suricata, live packet capture) are optional; lightweight simulation profile for 8 GB RAM |
| Observable | Health-check endpoints, connector health monitoring, ingestion metrics, audit logging |

---

## 2. High-Level Architecture Diagram

```mermaid
flowchart TD
    %% Telemetry sources
    subgraph Sources["Telemetry Sources"]
        direction TB
        SYS[Sysmon Endpoint Logs]
        WAZ[Wazuh Agent / Manager]
        SUR[Suricata EVE JSON]
        ZEEK[Zeek Logs]
        FW[Firewall Logs]
        IDP[Identity / Auth Events]
        EML[Email Security Alerts]
        CLD[Cloud Audit Events]
    end

    %% Connectors
    subgraph Connectors["Modular Security Connectors (optional / configurable)"]
        direction TB
        CONN_WAZ[Wazuh Connector]
        CONN_SENT[Microsoft Sentinel Connector]
        CONN_DEF[Defender XDR Connector]
        CONN_SYS[Sysmon Parser]
        CONN_SUR[Suricata Parser]
        CONN_ZEEK[Zeek Parser]
    end

    %% Ingestion
    subgraph Ingestion["Centralized Ingestion & Normalization"]
        direction TB
        ING[Event Ingestion API]
        NORM[OCSF-Inspired Normalizer]
        VAL[Schema Validator]
        DEDUP[Duplicate Detection]
        DLQ[Dead-Letter Queue]
        RET[Retention Policy]
    end

    %% Data layer
    subgraph Data["Data Layer"]
        direction TB
        PG[(PostgreSQL)]
        RED[(Redis Cache)]
        CEL[Celery Workers]
    end

    %% Detection
    subgraph Detection["Detection Engineering"]
        direction TB
        SIG[Sigma Rules]
        KQL[KQL Queries]
        YARA[YARA Scanning]
        DET[Detection Engine]
        CORR[Event Correlation]
    end

    %% Intelligence
    subgraph Intel["Threat Intelligence"]
        direction TB
        VT[VirusTotal]
        ABUSE[AbuseIPDB]
        MISP[MISP]
        TI[TI Enrichment Service]
    end

    %% Risk & analytics
    subgraph Analytics["Risk Scoring & Behavioral Analytics"]
        direction TB
        RISK[Risk Scoring Engine]
        UBA[User & Entity Behavior Analytics]
    end

    %% SOC operations
    subgraph SOC["SOC Operations"]
        direction TB
        INC[Incident Management]
        SLA[SLA & Escalation]
        HUNT[Threat Hunting Workspace]
        SOAR[SOAR Playbook Engine]
    end

    %% AI
    subgraph AI["AI SOC Copilot (optional, NVIDIA API)"]
        direction TB
        COP[Copilot Service]
        RAG[RAG over playbooks & docs]
    end

    %% Application
    subgraph App["SentinelForge Application"]
        direction TB
        API[FastAPI Backend + REST API]
        AUTH[AuthN / AuthZ + RBAC + Audit]
        UI[React + TypeScript + shadcn/ui Frontend]
    end

    %% External
    subgraph External["External Systems"]
        direction TB
        SHUF[Shuffle SOAR adapter]
        LOGIC[Azure Logic Apps adapter]
        GRAF[Grafana dashboards]
    end

    %% Connections
    SYS --> CONN_SYS
    WAZ --> CONN_WAZ
    SUR --> CONN_SUR
    ZEEK --> CONN_ZEEK
    FW --> ING
    IDP --> ING
    EML --> ING
    CLD --> ING

    CONN_WAZ --> ING
    CONN_SENT --> ING
    CONN_DEF --> ING
    CONN_SYS --> ING
    CONN_SUR --> ING
    CONN_ZEEK --> ING

    ING --> NORM --> VAL --> DEDUP --> PG
    DEDUP -.-> DLQ
    ING --> CEL
    PG <--> RED

    PG --> DET
    SIG --> DET
    KQL --> DET
    YARA --> DET
    DET --> CORR

    PG --> TI
    VT -.-> TI
    ABUSE -.-> TI
    MISP -.-> TI

    PG --> RISK
    PG --> UBA
    CORR --> RISK

    PG --> INC
    PG --> SLA
    PG --> HUNT
    PG --> SOAR

    COP -.-> RAG
    COP --> API

    API --> PG
    API --> RED
    API --> CEL
    AUTH --> API
    UI --> API

    SOAR -.-> SHUF
    SOAR -.-> LOGIC
    UI --> GRAF

    %% Styling
    classDef source fill:#e1f5fe,stroke:#01579b,stroke-width:2px
    classDef connector fill:#fff3e0,stroke:#e65100,stroke-width:2px
    classDef ingestion fill:#e8f5e9,stroke:#1b5e20,stroke-width:2px
    classDef data fill:#f3e5f5,stroke:#4a148c,stroke-width:2px
    classDef detection fill:#ffebee,stroke:#b71c1c,stroke-width:2px
    classDef intel fill:#fff8e1,stroke:#f57f17,stroke-width:2px
    classDef analytics fill:#ede7f6,stroke:#4527a0,stroke-width:2px
    classDef soc fill:#e0f7fa,stroke:#006064,stroke-width:2px
    classDef ai fill:#fce4ec,stroke:#880e4f,stroke-width:2px
    classDef app fill:#f5f5f5,stroke:#424242,stroke-width:2px
    classDef external fill:#eceff1,stroke:#37474f,stroke-width:2px

    class SYS,WAZ,SUR,ZEEK,FW,IDP,EML,CLD source
    class CONN_WAZ,CONN_SENT,CONN_DEF,CONN_SYS,CONN_SUR,CONN_ZEEK connector
    class ING,NORM,VAL,DEDUP,DLQ,RET ingestion
    class PG,RED,CEL data
    class SIG,KQL,YARA,DET,CORR detection
    class VT,ABUSE,MISP,TI intel
    class RISK,UBA analytics
    class INC,SLA,HUNT,SOAR soc
    class COP,RAG ai
    class API,AUTH,UI app
    class SHUF,LOGIC,GRAF external
```

---

## 3. Service Boundaries

Each service owns a bounded context and communicates via well-defined interfaces:

| Service | Responsibility | Technology | Optional? |
|---------|---------------|------------|-----------|
| FastAPI Backend | REST API, business logic, auth, orchestration | Python 3.12, FastAPI, SQLAlchemy | No |
| PostgreSQL | Primary data store for alerts, incidents, users, evidence | PostgreSQL | Yes (via Docker) |
| Redis | Cache, Celery broker, rate-limit counters | Redis | Yes (via Docker) |
| Celery Workers | Async ingestion, detection execution, SOAR playbooks, reports | Celery | Yes |
| Ingestion API | Event intake, normalization, validation, dedup | FastAPI | No |
| Detection Engine | Sigma/KQL/YARA rule evaluation, correlation | Python | No |
| TI Enrichment | Indicator lookup, reputation, caching | Python + VT/AbuseIPDB/MISP APIs | Yes (external) |
| Risk Scoring | Explainable 0–100 risk score per alert/incident | Python | No |
| UBA | Behavioral baselines, anomaly detection | Python | No |
| Incident Mgmt | Incident lifecycle, evidence, timelines, audit | FastAPI + PostgreSQL | No |
| SLA Engine | Countdowns, escalation, compliance reporting | Celery + Python | No |
| Threat Hunting | Saved queries, search history, exports | FastAPI + PostgreSQL | No |
| SOAR Engine | Playbook execution, approvals, dry-run, rollback | Python | No |
| AI Copilot | LLM-assisted investigation, RAG, structured output | Python + NVIDIA API | Yes (optional) |
| Frontend | SOC dashboard, pages, charts | React, TypeScript, Tailwind, shadcn/ui | No |
| Connectors | Wazuh, Sentinel, Defender XDR, Sysmon, Suricata, Zeek | Python | Yes (per integration) |

---

## 4. Communication Flows

### Flow A: Event ingestion → detection → alert → incident

```
Telemetry Source → Connector → Ingestion API → Normalizer → Validator → Dedup → PostgreSQL
                                                      ↓
                                             Detection Engine (Sigma/KQL/YARA)
                                                      ↓
                                             Risk Scoring + TI Enrichment
                                                      ↓
                                             Alert created → Incident (if correlated)
                                                      ↓
                                             SOC Analyst investigates → SOAR playbook → Containment (human-approved)
```

### Flow B: AI copilot investigation

```
Analyst request → Copilot Service → RAG (playbooks/docs/incident context) → NVIDIA LLM
                                                              ↓
                                                      Structured output + evidence refs
                                                              ↓
                                                      Analyst review → Action (human-approved)
```

### Flow C: SOAR playbook execution

```
Trigger (alert/SLA breach/manual) → Playbook Engine → Steps with conditions
                                                              ↓
                                                      Dry-run or simulated by default
                                                              ↓
                                                      Human approval for disruptive actions
                                                              ↓
                                                      Execute → Post-action verification → Rollback if needed
```

---

## 5. Three Operating Modes

| Mode | Description | External services | Mac suitability |
|------|-------------|-------------------|-----------------|
| **Simulation Mode** (default) | Fully synthetic telemetry, simulated connectors, no external services required | None | Excellent — runs entirely on localhost with Docker (PostgreSQL + Redis) |
| **Local Lab Mode** | Connects to local lab VMs/appliances: Wazuh manager, Sysmon endpoints, Suricata/Zeek on authorized lab network | Local lab only | Good — Docker-based; live packet capture optional and resource-gated |
| **Enterprise Cloud Mode** | Connects to Microsoft Sentinel, Defender XDR, VirusTotal, AbuseIPDB, MISP | Paid cloud APIs | Limited — disabled by default; requires credentials and network access |

**Default:** Simulation Mode. Live integrations are opt-in and clearly labeled as live/simulated/disabled/disconnected in the UI.

---

## 6. Security Boundaries

```
┌─────────────────────────────────────────────────────────────────────┐
│                    PUBLIC / DEMO NETWORK (read-only)                │
│  • Public demo: synthetic data, no real credentials, no containment │
└─────────────────────────────────────────────────────────────────────┘
                              │
┌─────────────────────────────────────────────────────────────────────┐
│                 DEVELOPMENT / LAB NETWORK (isolated)                │
│  • Simulation Mode: synthetic telemetry only                        │
│  • Local Lab Mode: authorized lab telemetry only                    │
│  • No real enterprise traffic captured without authorization        │
└─────────────────────────────────────────────────────────────────────┘
                              │
┌─────────────────────────────────────────────────────────────────────┐
│                 ENTERPRISE CLOUD (opt-in, disabled by default)      │
│  • Microsoft Sentinel / Defender XDR / TI feeds                     │
│  • Credentials in environment variables only                        │
│  • Human approval required for any disruptive response              │
└─────────────────────────────────────────────────────────────────────┘
```

Security controls:
- All secrets via `.env` (never committed)
- JWT access tokens (short-lived) + refresh token rotation
- RBAC enforced on every API endpoint
- Rate limiting, CORS, security headers, input validation
- Audit logging for all state-changing operations
- Sensitive-data redaction in logs and AI pipeline
- Prompt-injection protection for AI copilot
- No arbitrary shell execution or DB commands from frontend/hunting

---

## 7. Resource Requirements (Mac, 8 GB RAM)

| Profile | Services | Estimated RAM | Notes |
|---------|----------|---------------|-------|
| Simulation (default) | FastAPI, PostgreSQL, Redis, Celery | ~1.5–2 GB | Runs comfortably on 8 GB Mac |
| + Frontend dev server | + React dev (Vite) | +0.5–1 GB | |
| Local Lab | + Wazuh/Suricata/Zeek containers | +1–2 GB | Optional, start manually |
| Enterprise Cloud | + external API calls (no extra local RAM) | — | Network-dependent |

Resource-intensive services (Suricata live capture, full Wazuh stack) are **opt-in** to protect the development Mac.

---

## 8. Failure Handling

| Failure | Behavior |
|---------|----------|
| Connector unavailable | Marked `disconnected` in UI; alerts continue from other sources; retry with exponential backoff |
| TI service down | Cached reputation used; missing indicators marked `unknown`; no alert blocking |
| AI API unavailable | Non-AI fallback; copilot returns rule-based guidance; clearly labeled |
| Database outage | 503 responses; ingestion writes to dead-letter queue for replay |
| Celery worker failure | Tasks retried; failed playbook executions recorded with error details |
| Malformed event | Routed to dead-letter queue; ingestion continues; metrics incremented |

---

## 9. Repository Structure (initial)

```
SentinelForge-SOC/
├── backend/                 # FastAPI application
│   ├── api/                 # Versioned REST API routers
│   ├── models/              # SQLAlchemy database models
│   ├── schemas/             # Pydantic request/response schemas
│   ├── services/            # Business logic (ingestion, detection, risk, TI, etc.)
│   ├── connectors/          # Modular telemetry connectors
│   ├── detection/           # Detection engine (Sigma, KQL, YARA)
│   ├── intelligence/        # Threat intelligence enrichment
│   ├── incidents/           # Incident, SLA, escalation logic
│   ├── authentication/      # JWT, RBAC, session management
│   ├── soar/                # SOAR playbook engine
│   ├── ai/                  # AI copilot, RAG, NVIDIA integration
│   └── workers/             # Celery background tasks
├── detection-rules/         # Sigma, KQL, YARA rules
├── threat-hunting/          # Hunting queries and templates
├── soar-playbooks/          # SOAR playbook definitions
├── simulations/             # Synthetic telemetry generators
├── sample-logs/             # Authorized sample log files
├── dashboards/              # Grafana dashboard JSON (optional)
├── infrastructure/          # Dockerfiles, Compose, reverse proxy, TLS
├── migrations/              # Alembic database migrations
├── tests/                   # Backend unit + integration tests
├── reports/                 # Test, audit, performance reports
├── screenshots/             # Application screenshots (generated)
├── portfolio-integration/   # Portfolio sync scripts/metadata
├── docs/                    # Architecture, guides, ADRs
│   ├── architecture/
│   ├── assets/
│   └── guides/
├── scripts/                 # publish-github.sh, portfolio-sync.sh, generate-metadata.py
├── .github/                 # CI/CD workflows, issue templates
├── AGENTS.md                # Master project instruction
├── PROJECT_STATUS.md        # Progress tracker
├── TASKS.md                 # 43-step task tracker
├── CHANGELOG.md             # Change history
├── SECURITY.md              # Security policy
├── SECURITY_AUDIT.md        # Security audit results
├── PERFORMANCE_REPORT.md    # Performance benchmarks
├── PUBLISHING_REPORT.md     # Publishing verification
├── FINAL_PROJECT_REVIEW.md  # Final review
├── CONTRIBUTING.md          # Contribution guide
├── LICENSE                  # License (TBD)
├── Makefile                 # One-command automation
├── docker-compose.yml       # Multi-service deployment
├── project-metadata.json    # Machine-readable metadata
├── .env.example             # Environment variable template
└── .gitignore               # Git ignore rules
```

---

## 10. Architecture Review for Mac Practicality

| Concern | Assessment | Mitigation |
|---------|------------|------------|
| 8 GB RAM | PostgreSQL + Redis + FastAPI + React dev server may exceed comfortable limits | Docker Compose profiles; start only needed services; simulation profile lightweight |
| Python 3.9.6 installed, 3.12 target | No pyenv available | Use Docker for backend runtime (Python 3.12 image); local dev with system Python where compatible, or install 3.12 via homebrew |
| No local PostgreSQL/Redis | Not installed on macOS | Provision via Docker Compose; documented in setup |
| GitHub CLI not installed | Cannot publish via `gh` yet | Browser-based auth or `gh` installation in Phase 11 |
| No paid cloud subscriptions | Sentinel/Defender XDR/TI feeds may not be accessible | Simulation-first; all cloud integrations optional and disabled by default |

**Verdict:** Architecture is practical for the Mac. Simulation Mode is the default and requires only Docker. All resource-intensive and paid components are opt-in.

---

## 11. Related Documents

- `docs/architecture/DATA_FLOW_AND_EVENT_SCHEMA.md` — ingestion pipeline & common event schema
- `docs/architecture/ADR-001-operating-modes.md`
- `docs/architecture/ADR-002-tech-stack.md`
- `docs/architecture/ADR-003-event-schema.md`
- `docs/architecture/ADR-004-database.md`
- `docs/architecture/ADR-005-authentication.md`
- `docs/architecture/ADR-006-simulation-first.md`
- `docs/architecture/DEPLOYMENT_MODES.md`
- `docs/architecture/API_CONTRACTS.md`
- `docs/architecture/DATABASE_ENTITIES.md`

---

*End of architecture document. Next: create ADRs and supporting documents.*