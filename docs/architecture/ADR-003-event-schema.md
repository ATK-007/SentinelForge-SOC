# ADR-003: Common Event Schema (OCSF-inspired)

**Status:** Accepted  
**Date:** 2026-12-18  
**Author:** SentinelForge architecture  
**Scope:** Ingestion, detection, detection storage

## Context

SentinelForge ingests telemetry from heterogeneous sources (Sysmon, Wazuh, Suricata, Zeek, Microsoft Sentinel, Defender XDR, synthetic generator). Without a common schema, detection rules, correlation, and dashboards would need source-specific logic everywhere.

## Decision

Adopt a single normalized event schema inspired by OCSF (Open Cybersecurity Schema Framework) and Elastic Common Schema concepts, simplified for the project scope:

- One `security_events` table with common fields.
- Source-specific raw fields preserved in `source_metadata` (JSONB).
- All timestamps in UTC.
- `is_simulated` boolean clearly labels synthetic data.

Core fields: `event_id`, `event_time`, `ingestion_time`, `correlation_id`, `source`, `source_event_id`, `source_metadata`, `event_category`, `event_type`, `severity`, `actor`, `asset`, `process`, `network`, `dns`, `file`, `email`, `cloud`, `is_simulated`, `tags`.

## Rationale

| Concern | Approach |
|---------|----------|
| Source heterogeneity | `source_metadata` preserves raw fields; common fields extracted for querying |
| Investigation traceability | `correlation_id` links events → alerts → incidents → evidence |
| Simulated vs. real | `is_simulated` flag on every event; UI labels simulation data |
| Query performance | Indexes on `source`, `event_time`, `event_category`, `severity`, `correlation_id` |
| Extensibility | JSONB `source_metadata` allows new fields without migrations |

## Consequences

### Positive
- Detection rules written once against the common schema.
- Dashboards and hunting queries work across all sources.
- Clear labeling prevents misrepresenting synthetic data as real telemetry.

### Negative
- Normalization logic required per connector.
- Some source-specific nuance may be lost if not mapped (mitigated by `source_metadata`).

## Alternatives considered

- **Pure OCSF implementation:** Rejected — OCSF is extensive; a simplified subset matches project scope and avoids unnecessary complexity.
- **No common schema (source-specific tables):** Rejected — would duplicate detection, correlation, and dashboard logic per source.

## Related

- DATA_FLOW_AND_EVENT_SCHEMA.md
- ADR-001: Operating Modes (simulation labeling)