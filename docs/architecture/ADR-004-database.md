# ADR-004: Primary Database — PostgreSQL

**Status:** Accepted  
**Date:** 2026-12-18  
**Author:** SentinelForge architecture  
**Scope:** Data layer

## Context

SentinelForge stores users, incidents, evidence, alerts, audit logs, and security events. These require relational integrity, ACID transactions, and query flexibility for detection correlation and SOC dashboards.

## Decision

Use PostgreSQL as the primary database, accessed via SQLAlchemy ORM with Alembic migrations. Redis is used for caching, Celery broker, and duplicate-detection windows — not as a primary store.

## Rationale

| Concern | Approach |
|---------|----------|
| Relational integrity | Foreign keys between incidents, alerts, evidence, users |
| ACID transactions | Incident state changes, evidence integrity, audit writes |
| JSON flexibility | `source_metadata`, `actor`, `asset` stored as JSONB for semi-structured telemetry |
| Indexing | B-tree + GIN indexes on event time, category, severity, source, correlation ID |
| Migration management | Alembic provides versioned, testable schema changes |
| Local dev | PostgreSQL provided via Docker Compose (not installed on macOS host) |

## Consequences

### Positive
- Industry-standard relational store; familiar to interviewers.
- Strong consistency for incident lifecycle and evidence.
- JSONB supports telemetry flexibility without schema churn.

### Negative
- Requires Docker or local PostgreSQL installation (not present on host macOS).
- Slightly higher RAM than SQLite (mitigated by Docker profiles on 8 GB Mac).

## Alternatives considered

- **SQLite:** Rejected — no production parity, limited concurrency, weaker relational enforcement.
- **MongoDB / document store:** Rejected — weakens ACID guarantees needed for incidents and audit logs.
- **Elasticsearch as primary:** Rejected — good for search, poor for transactional incident state; PostgreSQL is sufficient for project scale.

## Related

- DATA_FLOW_AND_EVENT_SCHEMA.md (Database Entities section)
- DEPLOYMENT_MODES.md (resource requirements)