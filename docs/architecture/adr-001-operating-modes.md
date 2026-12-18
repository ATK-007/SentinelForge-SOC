# ADR-001: Operating Modes — Simulation, Local Lab, Enterprise Cloud

**Status:** Accepted  
**Date:** 2026-12-18  
**Author:** SentinelForge architecture  
**Scope:** Platform-wide

## Context

SentinelForge must run on a macOS development environment (Apple M2, 8 GB RAM) without requiring paid enterprise subscriptions, while still supporting real-world SIEM/EDR integrations for users who have them. The architecture must clearly distinguish simulated data from actual security telemetry and never claim untested integrations are functional.

## Decision

Support three mutually configurable operating modes:

| Mode | Default | External services | Mac suitability | Use case |
|------|---------|-------------------|-----------------|----------|
| **Simulation Mode** | Yes | None | Excellent | Demo, learning, portfolio, offline development |
| **Local Lab Mode** | No | Local lab appliances (Wazuh, Sysmon endpoints, Suricata/Zeek on authorized lab network) | Good (opt-in) | Lab testing with real telemetry |
| **Enterprise Cloud Mode** | No | Microsoft Sentinel, Defender XDR, VirusTotal, AbuseIPDB, MISP | Limited | Production SOC with paid subscriptions |

### Simulation Mode (default)
- Fully synthetic telemetry generated in-app.
- All connectors reported as `simulated`.
- Works with Docker only (PostgreSQL + Redis).
- No external network credentials required.
- Clearly labels all data as `is_simulated: true`.

### Local Lab Mode
- Connectors can be pointed at lab appliances.
- Live packet capture is optional and resource-gated.
- Requires explicit network authorization.

### Enterprise Cloud Mode
- Connectors for Microsoft Sentinel, Defender XDR, TI feeds.
- Disabled by default; requires credentials via environment variables.
- Never claims integration is working unless tested against the actual service.

## Consequences

### Positive
- Core application fully functional without paid services.
- Safe for macOS development and public demo.
- No risk of accidentally capturing unauthorized network traffic.
- Clear separation of simulated vs. live data prevents misleading claims.

### Negative
- Enterprise cloud features cannot be validated without credentials.
- Some integrations remain simulated until tested in a real lab.

## Risks

| Risk | Mitigation |
|------|------------|
| Claiming a live integration works without testing | UI shows connector status: live / simulated / disabled / disconnected |
| Resource exhaustion on 8 GB Mac | Resource-intensive services opt-in; simulation profile lightweight |
| Mixing simulated and real telemetry | Strict `is_simulated` flag; separate ingestion paths |

## Alternatives considered

- **Single production-only mode:** Rejected — would require paid subscriptions and exclude Mac developers without lab infrastructure.
- **Auto-detect mode:** Rejected — implicit behavior makes it unclear whether data is real or simulated; violates the "no fabricated claims" requirement.

## Related

- ADR-006: Simulation-first architecture
- DEPLOYMENT_MODES.md