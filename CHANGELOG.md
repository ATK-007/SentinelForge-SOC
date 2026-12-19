# Changelog

All notable changes to SentinelForge are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Project workspace, git repository, and master project instruction (AGENTS.md)
- Project status tracker (PROJECT_STATUS.md) and 43-step task tracker (TASKS.md)
- Full system architecture documentation (docs/architecture/)
  - ARCHITECTURE.md: system overview, 3 operating modes, service boundaries,
    database entities, OCSF-inspired event schema, versioned API contracts,
    communication flows, security boundaries, failure handling, Mac resource plan
  - architecture.mmd: Mermaid system and data-flow diagrams
  - ADR-001 to ADR-004: operating modes, detection stack, database choice, AI integration
- Development environment configuration (Step 4)
  - Backend: FastAPI app, health endpoints, pydantic settings, SQLAlchemy async session
  - Frontend: React 18 + TypeScript + Vite + Tailwind shell
  - Infrastructure: Docker Compose (simulation profile default), Dockerfiles,
    .env.example, .gitignore, .dockerignore
  - Makefile: setup, up, down, demo, test, security, screenshots, metadata,
    publish, portfolio-sync, release, dry-run, clean
- Backend and database (Step 5)
  - 18 SQLAlchemy models (users, roles, assets, endpoints, security_events,
    security_alerts, incidents, investigation_timelines, analyst_notes,
    evidence_records, detection_rules, detection_executions, threat_indicators,
    mitre_techniques, sla_policies, escalations, soar_playbooks, soar_executions,
    approval_requests, audit_logs, reports, connector_health, alert_event_links)
  - Alembic initial migration (0001 initial schema) with upgrade + downgrade verified
  - Pydantic schemas for all entities
  - Generic async CRUD base with pagination, filtering, sorting, searching
  - Generic CRUD router factory
  - 36 versioned REST API v1 routes across 16 entity groups
  - Consistent error responses and OpenAPI documentation at /docs and /openapi.json
  - Authentication routes: login, refresh, logout, me (JWT access + refresh tokens)
  - Backend tests: 8 passed (health + CRUD for roles, assets, events, incidents)

### Changed
- Migrated from a single combined model file to one file per entity
- Replaced declarative table partitioning on security_events with a plain indexed
  table (PostgreSQL partitioned PKs require the partition key, adding complexity
  unnecessary for a Mac dev environment)
- BACKEND_CORS_ORIGINS changed from list to comma-separated string for
  pydantic-settings compatibility

### Fixed
- Health endpoints no longer return HTTP 500 when PostgreSQL/Redis are unavailable
  (graceful "unhealthy" reporting)
- Alembic config interpolation (`%` escaping) and async greenlet dependency

### Pending
- Steps 6–43 (authentication hardening, simulation environment, connectors,
  detection engine, threat intelligence, MITRE mapping, risk scoring, behavioral
  analytics, incident management, SLA/escalation, threat hunting, SOAR, AI copilot,
  frontend pages, reporting, testing, security audits, deployment, CI/CD, GitHub
  publishing, portfolio integration)

## [1.0.0] - Not yet released

Initial release criteria are defined in Phase 11, Step 43.
