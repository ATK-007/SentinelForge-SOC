# ADR-002: Technology Stack Selection

**Status:** Accepted  
**Date:** 2026-12-18  
**Author:** SentinelForge architecture  
**Scope:** Platform-wide

## Context

The project targets an advanced cybersecurity portfolio on macOS (Apple M2, 8 GB RAM). The stack must be modular, security-first, publicly demonstrable, and align with common SOC tooling so the project is recognizable to recruiters and interviewers.

## Decision

| Component | Technology | Rationale |
|-----------|------------|-----------|
| Frontend | React, TypeScript, Tailwind CSS, shadcn/ui | Modern, accessible, professional dark-first UI; shadcn/ui provides accessible components; widely recognized by recruiters |
| Frontend charts | Recharts | Declarative React charting; lightweight |
| Backend | Python 3.12, FastAPI | Async-capable, automatic OpenAPI docs, strong typing, fast development |
| ORM | SQLAlchemy | Mature, well-supported, Alembic integration |
| Database | PostgreSQL | Relational integrity for incidents, evidence, audit; industry-standard |
| Migrations | Alembic | Standard for SQLAlchemy; versioned schema |
| Cache / broker | Redis | Celery broker, rate-limit counters, dedup cache |
| Background workers | Celery | Async ingestion, detection execution, SOAR playbooks, reports |
| Authentication | JWT + RBAC | Short-lived access tokens, refresh rotation, six-role permission model |
| Containerization | Docker Compose | Reproducible local dev; profiles for optional services |
| CI/CD | GitHub Actions | Native to repository; free for public repos |
| Testing | Pytest + Playwright | Backend unit/integration + frontend E2E |
| Security scanning | Semgrep, Bandit, Gitleaks, Trivy, pip-audit, npm audit | Dependency + code + secret + container scanning |
| SIEM | Microsoft Sentinel + Wazuh | Industry-standard open + enterprise SIEM |
| EDR | Microsoft Defender XDR | Enterprise endpoint detection |
| Endpoint monitoring | Sysmon + Wazuh agents | Widely deployed endpoint telemetry |
| Network monitoring | Suricata + Zeek + firewall logs | Open IDS + network analytics |
| Detection | Sigma + KQL + YARA | Industry-standard rule formats |
| Threat intelligence | VirusTotal + AbuseIPDB + MISP | Reputation lookups; optional external |
| ATT&CK | MITRE ATT&CK Enterprise | Standard adversary behavior framework |
| SOAR | Shuffle + Azure Logic Apps adapters | Optional orchestration adapters |
| AI | NVIDIA API + RAG | LLM-assisted investigation; optional |
| Visualization | Grafana (optional) | Operational dashboards |

## Python version handling

- Host macOS has Python 3.9.6; target is 3.12.
- No pyenv installed.
- Backend runs in Docker (python:3.12 image) for consistency; local development can use system Python where compatible, with Docker as the source of truth.

## Resource considerations for 8 GB Mac

- PostgreSQL, Redis, FastAPI, Celery run via Docker Compose.
- Suricata live capture, full Wazuh stack are opt-in profiles.
- React dev server adds ~0.5–1 GB RAM; can be run separately.

## Consequences

### Positive
- All components have free/open tiers; core works without paid subscriptions.
- Stack is familiar to cybersecurity and full-stack interviewers.
- Docker Compose enables clean setup/teardown on macOS.

### Negative
- Python 3.12 not natively installed; requires Docker or manual install.
- PostgreSQL/Redis not installed locally; Docker required for full local stack.

## Alternatives considered

- **SQLite instead of PostgreSQL:** Rejected — production parity matters; Alembic + PostgreSQL better represents real SOC data modeling.
- **Node.js backend:** Rejected — Python is the dominant language in security tooling; FastAPI + SQLAlchemy fits detection engineering.
- **Managed cloud database:** Rejected — would add cost and credentials; Docker Compose keeps local dev free.

## Related

- SYSTEM_ARCHITECTURE.md (Section 3: Service Boundaries)
- DEPLOYMENT_MODES.md