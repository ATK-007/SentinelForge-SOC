# ADR-003: Database Choice

**Status:** Proposed  
**Date:** Dec 18 2026

## Context
Need a relational store for users, incidents, alerts, evidence, audit logs with migrations and ACID transactions.

## Decision
- PostgreSQL as primary database.
- SQLAlchemy ORM + Alembic for migrations.
- Redis for caching, Celery broker, and rate-limit counters.
- All timestamps UTC; indexes on high-cardinality query columns.

## Consequences
- Positive: ACID compliance for incident evidence and audit logs; mature tooling.
- Negative: requires running PostgreSQL + Redis in development (handled via Docker Compose).
