# ADR-004: AI Integration

**Status:** Proposed  
**Date:** Dec 18 2026

## Context
Optional AI-powered SOC copilot using NVIDIA API. Must not execute commands, must treat logs as untrusted, must have fallback when API unavailable.

## Decision
- Provider-independent LLM integration layer.
- RAG using approved playbooks, documentation, incident context.
- Prompt-injection protection, sensitive-data redaction, structured output validation, token tracking, rate limits, timeouts.
- Evidence references and event IDs required in AI-generated investigations.
- Distinguish observed facts from AI-generated hypotheses.
- Non-AI fallback when API unavailable.
- AI never executes commands or approves containment.

## Consequences
- Positive: safe, auditable AI assistance; graceful degradation.
- Negative: AI features require NVIDIA API key (opt-in); not available in offline Simulation Mode.
