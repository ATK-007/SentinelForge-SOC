# ADR-006: Simulation-First Architecture

**Status:** Accepted  
**Date:** 2026-12-18  
**Author:** SentinelForge architecture  
**Scope:** Platform-wide

## Context

The project must run without paid cloud services, on a Mac with 8 GB RAM, and must never fabricate test results or claim untested integrations are functional. All simulated data must be clearly distinguishable from real security telemetry.

## Decision

**Simulation-first:** The core application is fully functional in Simulation Mode using synthetic telemetry and simulated connectors. Live integrations (Wazuh, Microsoft Sentinel, Defender XDR, TI feeds, Suricata) are optional, opt-in, and clearly labeled.

Key rules:
1. Every event carries `is_simulated: boolean`.
2. Every connector reports status: `live`, `simulated`, `disabled`, or `disconnected`.
3. Simulation data uses deterministic random seeds for reproducibility.
4. No real malware, destructive tests, or unauthorized traffic capture.
5. Test results, performance stats, and feature claims reflect only verified, implemented functionality.

## Rationale

| Concern | Approach |
|---------|----------|
| No paid subscriptions | Simulation Mode needs no external services |
| 8 GB Mac | Lightweight by design; resource-intensive services opt-in |
| Honest claims | Explicit status labels prevent overstating integration maturity |
| Reproducible demos | Deterministic seeds enable consistent demonstrations |

## Consequences

### Positive
- Application demonstrable out of the box.
- Safe for public demo and portfolio.
- Developers can build and test without cloud credentials.

### Negative
- Detection rules validated against synthetic data may need re-validation against real telemetry (documented as a limitation).
- Enterprise cloud integrations require separate lab validation.

## Alternatives considered

- **Enterprise-first with simulation as add-on:** Rejected — contradicts the no-paid-subscription and Mac-practical requirements.

## Related

- ADR-001: Operating Modes
- docs/architecture/SYSTEM_ARCHITECTURE.md (Section 5, 9)