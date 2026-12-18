# ADR-002: Detection Stack

**Status:** Proposed  
**Date:** Dec 18 2026

## Context
Need a detection engineering engine supporting multiple rule formats with a supported condition set, without claiming unsupported language coverage.

## Decision
- Native Python detection rules with documented supported condition set (single-event, threshold, time-window correlation, multi-event).
- Sigma rules supported where parsed and tested (no claim of full Sigma language support).
- KQL queries maintained for Microsoft Sentinel / Defender hunting (examples only, no live query execution against Microsoft by default).
- YARA scanning of authorized test files only.
- Minimum 30 validated detection rules, each with rule ID, description, severity, telemetry, MITRE mapping, guidance, false-positive considerations, and test fixtures.

## Consequences
- Positive: testable, deterministic detections; no overclaiming.
- Negative: Sigma/KQL support limited to implemented/tested subset.
