# ADR-005: Authentication & RBAC — JWT with Six Roles

**Status:** Accepted  
**Date:** 2026-12-18  
**Author:** SentinelForge architecture  
**Scope:** Security, backend APIs

## Context

SentinelForge handles incidents, evidence, and containment actions. Access must be tightly controlled by role, sessions must be revocable, and credentials must never be hardcoded.

## Decision

- **Authentication:** JWT-based (short-lived access tokens + refresh-token rotation).
- **Authorization:** RBAC with six roles enforced on every backend API endpoint.
- **Session management:** Refresh tokens stored server-side; supports session revocation.
- **Secrets:** All secrets via environment variables (`SECRET_KEY`, `JWT_SECRET`, etc.); never committed.
- **Additional controls:** Rate limiting, secure CORS, input validation, security headers, audit logging.

## Six roles and permissions (summary)

| Role | Can view incidents | Can assign incidents | Can escalate | Can approve containment | Can manage users | Can view audit logs |
|------|-------------------|---------------------|--------------|------------------------|------------------|---------------------|
| SOC Analyst L1 | Yes | No | No | No | No | No |
| SOC Analyst L2 | Yes | Yes | Yes | No | No | No |
| SOC Analyst L3 | Yes | Yes | Yes | Yes | No | No |
| SOC Manager | Yes | Yes | Yes | Yes | Limited | No |
| Administrator | Yes | Yes | Yes | Yes | Yes | Yes |
| Read-only Auditor | Yes | No | No | No | No | Yes |

Disruptive actions (endpoint isolation, account disabling, firewall blocking) always require explicit human approval via an approval request record, regardless of role.

## Consequences

### Positive
- Clear least-privilege model appropriate for a SOC platform.
- Audit trail satisfies accountability requirements.
- Human approval gate prevents accidental automated containment.

### Negative
- More implementation complexity than a single-admin model; justified by SOC domain requirements.

## Alternatives considered

- **OAuth2/OIDC with external IdP:** Deferred — JWT self-contained keeps the MVP self-contained; OIDC can be added later via connector pattern.
- **Attribute-based access control (ABAC):** Rejected — RBAC is simpler, auditable, and sufficient for the six SOC roles.

## Related

- SYSTEM_ARCHITECTURE.md (Section 6: Security Boundaries)
- Phase 2, Step 6 (authentication implementation)