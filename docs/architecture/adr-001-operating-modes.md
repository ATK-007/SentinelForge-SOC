# ADR-001: Operating Modes

**Status:** Proposed  
**Date:** Dec 18 2026

## Context
SentinelForge must run on a personal Mac (8 GB RAM, Apple M2) while also supporting enterprise cloud integrations. The core application must work without paid subscriptions.

## Decision
Three operating modes:

1. **Simulation Mode** (default): fully synthetic telemetry, simulated connectors, deterministic random seeds, works offline.
2. **Local Lab Mode**: real Wazuh/Sysmon/Suricata/Zeek connectors against local or VM log sources. No cloud required.
3. **Enterprise Cloud Mode**: live Microsoft Sentinel / Defender XDR / VirusTotal / AbuseIPDB / MISP connectors with real credentials.

## Consequences
- Positive: core app works without paid services; safe for interviews and demos.
- Positive: resource-intensive services optional, suitable for Mac.
- Negative: live integrations require manual setup and credentials; clearly disabled by default.
- Negative: cannot claim real cloud integration without testing against actual services.
