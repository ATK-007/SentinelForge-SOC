# Data Flow & Common Event Schema

**Project:** SentinelForge  
**Status:** Phase 1, Step 3 — Architecture Design

---

## 1. Event Ingestion Pipeline

```mermaid
flowchart LR
    subgraph Sources["Telemetry Sources"]
        A[Sysmon / Wazuh Agent]
        B[Suricata EVE JSON]
        C[Zeek Logs]
        D[Firewall Logs]
        E[Microsoft Sentinel]
        F[Defender XDR]
        G[Synthetic Generator]
    end

    subgraph Ingestion["Ingestion Pipeline"]
        H[Ingestion API / Async Worker]
        I[Normalizer → OCSF-inspired schema]
        J[Schema Validator]
        K[Duplicate Detection]
        L[Correlation ID assignment]
        M[Dead-Letter Queue]
        N[Retry Mechanism]
    end

    subgraph Store["Data Store"]
        O[(PostgreSQL — normalized events)]
        P[(Redis — cache + dedup window)]
        Q[(Dead-letter storage)]
    end

    A --> H
    B --> H
    C --> H
    D --> H
    E --> H
    F --> H
    G --> H

    H --> I --> J --> K --> L --> O
    K -.->|duplicate dropped| M
    J -.->|malformed| M
    M --> N --> H
    H --> P
```

### Pipeline stages

1. **Ingress** — Connectors and the synthetic generator push events to the ingestion API (async via Celery).
2. **Normalization** — Raw events are mapped to the common event schema (below). Timestamps normalized to UTC; hostnames and IPs standardized.
3. **Validation** — Pydantic schema validation. Malformed events are rejected and sent to the dead-letter queue.
4. **Duplicate detection** — Event fingerprint (source + event ID + timestamp hash) checked against a Redis time-window cache.
5. **Correlation ID** — Each event receives a correlation ID linking it to alerts, incidents, and investigation timelines.
6. **Storage** — Normalized events written to PostgreSQL; original raw reference preserved.
7. **Dead-letter & retry** — Malformed or failed events go to DLQ with reason; retry mechanism with exponential backoff.

### Health monitoring

- Ingestion rate (events/sec), batch size, error rate, DLQ depth, connector lag.
- Exposed via `/health/ingestion` backend endpoint.

---

## 2. Common Event Schema (OCSF-inspired)

Every normalized event carries these fields. Source-specific fields are nested under `source_metadata`.

| Field | Type | Description | Example |
|-------|------|-------------|---------|
| `event_id` | UUID | Unique event identifier | `550e8400-e29b...` |
| `event_time` | datetime (UTC) | When the event occurred | `2026-12-18T10:15:30Z` |
| `ingestion_time` | datetime (UTC) | When SentinelForge received it | `2026-12-18T10:15:32Z` |
| `correlation_id` | UUID | Links related events/alerts/incidents | `6ba7b810-9dad...` |
| `source` | string | Telemetry source | `wazuh`, `sysmon`, `suricata`, `sentinel`, `simulation` |
| `source_event_id` | string | Original ID from source system | `alert-12345` |
| `source_metadata` | object | Source-specific raw fields (preserved) | `{}` |
| `event_category` | string | High-level category | `authentication`, `process_activity`, `network_connection`, `file_integrity`, `email`, `cloud` |
| `event_type` | string | Specific type | `process_create`, `failed_login`, `dns_query`, `alert` |
| `severity` | string | `informational`, `low`, `medium`, `high`, `critical` | `high` |
| `actor` | object | User/identity performing the action | `{user_id, username, domain}` |
| `asset` | object | Target host/endpoint | `{hostname, ip, os, asset_id, criticality}` |
| `process` | object | Process details | `{pid, ppid, name, path, command_line, hash}` |
| `network` | object | Network connection | `{src_ip, dst_ip, src_port, dst_port, protocol, direction}` |
| `dns` | object | DNS activity | `{query, response, type, server}` |
| `file` | object | File activity | `{path, hash_sha256, action, size}` |
| `email` | object | Email fields | `{sender, recipient, subject, attachment_hash}` |
| `cloud` | object | Cloud audit fields | `{provider, service, action, resource_id}` |
| `is_simulated` | boolean | Clearly labels synthetic data | `true` / `false` |
| `tags` | list[string] | Searchable tags | `["brute_force", "endpoint"]` |

### Severity mapping

| Source severity | SentinelForge severity |
|-----------------|------------------------|
| 0 / informational | informational |
| 1–3 / low | low |
| 4–6 / medium | medium |
| 7–8 / high | high |
| 9–10 / critical | critical |

---

## 3. Data Flow: Detection → Alert → Incident

```mermaid
flowchart TD
    E[Normalized Event in PostgreSQL]
    D[Detection Engine — Sigma / KQL / YARA]
    R[Risk Scoring Engine]
    T[TI Enrichment]
    A[Alert created]
    C[Correlation — group related alerts]
    I[Incident created / linked]
    S[SLA timer starts]

    E --> D
    D -->|matched rule| A
    A --> R
    A --> T
    R -->|score 0-100| A
    T -->|reputation| A
    A --> C
    C -->|new incident| I
    C -->|existing incident| I
    I --> S
```

### Alert fields

| Field | Description |
|-------|-------------|
| `alert_id` | UUID |
| `rule_id` | Detection rule that fired |
| `rule_name` | Human-readable rule name |
| `severity` | Alert severity |
| `risk_score` | 0–100 explainable score |
| `events` | List of correlated event IDs |
| `assets` | Affected assets |
| `actors` | Involved users/identities |
| `mitre_techniques` | ATT&CK technique IDs |
| `status` | `new`, `triaged`, `false_positive`, `escalated` |
| `incident_id` | Linked incident (if any) |

### Incident lifecycle

```
New → Assigned → Under Investigation → Escalated → Contained → Remediated → Resolved → Closed
                                    ↑                                            ↓
                              False Positive ←─────────────────────────────────┘
                                    ↓
                              Reopened (if needed)
```

Valid transitions are enforced by the backend; role permissions restrict who can perform each transition.

---

## 4. API Contracts (summary)

All APIs are versioned under `/api/v1/`. Responses use a consistent envelope:

```json
{
  "success": true,
  "data": { ... },
  "error": null,
  "meta": {
    "request_id": "uuid",
    "timestamp": "2026-12-18T10:15:30Z",
    "page": 1,
    "page_size": 50,
    "total": 1234
  }
}
```

Error responses:

```json
{
  "success": false,
  "data": null,
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Invalid severity value",
    "details": { "field": "severity", "issue": "must be one of ..." }
  },
  "meta": { "request_id": "uuid", "timestamp": "..." }
}
```

Key endpoint groups:
- `/api/v1/auth` — login, refresh, logout, session revocation
- `/api/v1/users` — user/role management (RBAC-protected)
- `/api/v1/events` — security event search and exploration
- `/api/v1/alerts` — alert management, triage, false-positive classification
- `/api/v1/incidents` — incident lifecycle, evidence, timelines
- `/api/v1/detections` — rule management, execution history
- `/api/v1/intelligence` — indicator lookup, TI enrichment
- `/api/v1/risk` — risk scores, scoring explanations
- `/api/v1/sla` — SLA policies, escalations, compliance
- `/api/v1/hunting` — saved queries, search execution, exports
- `/api/v1/soar` — playbooks, executions, approval requests
- `/api/v1/ai` — copilot queries, summarization, KQL generation
- `/api/v1/connectors` — connector configuration, health
- `/api/v1/audit` — audit log query (auditor role)
- `/api/v1/reports` — report generation and export
- `/health` — application health; `/health/ingestion`, `/health/connectors`

Pagination: `page` + `page_size` query params with `total` in meta. Filtering, sorting, and searching supported on list endpoints.

---

## 5. Database Entities (summary)

| Entity | Purpose |
|--------|---------|
| `users` | Authenticated users, roles, password hashes |
| `roles` | Six SOC roles with permissions |
| `user_roles` | User-role assignments |
| `assets` | Monitored endpoints and assets, criticality |
| `security_events` | Normalized security events |
| `security_alerts` | Detection-generated alerts |
| `detection_rules` | Sigma/KQL/YARA rules, versioning |
| `detection_executions` | Rule execution history |
| `incidents` | SOC incidents, lifecycle state |
| `incident_alerts` | Alert-to-incident linking |
| `investigation_timelines` | Timeline events per incident |
| `analyst_notes` | Analyst investigation notes |
| `evidence_records` | Evidence attachments, integrity hashes |
| `threat_indicators` | IOCs (IP, domain, URL, hash) |
| `mitre_techniques` | ATT&CK techniques/sub-techniques |
| `sla_policies` | Configurable SLA targets per severity |
| `escalations` | Escalation history |
| `soar_playbooks` | Playbook definitions |
| `soar_executions` | Playbook execution history |
| `approval_requests` | Human approval for disruptive actions |
| `audit_logs` | Immutable audit trail |
| `reports` | Generated reports metadata |
| `connector_health` | Connector status and last sync |

Full schema details are maintained in Alembic migrations under `migrations/`.

---

## 6. Data Retention & Redaction

- **Retention:** Configurable per event type; simulation data never mixed with real telemetry.
- **Redaction:** Sensitive fields (passwords, tokens, PII) redacted before logging and before AI ingestion.
- **Original preservation:** Raw event reference stored for investigation; normalization does not destroy source data.
- **Dead-letter:** Retained for configurable period, then purged.

---

*End of data flow and event schema document.*