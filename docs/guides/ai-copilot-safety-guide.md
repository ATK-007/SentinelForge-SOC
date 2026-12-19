# AI SOC Copilot Safety Guide

## Overview

SentinelForge includes an optional AI-powered SOC analyst copilot using NVIDIA API. This guide covers AI copilot safety and best practices.

## AI Copilot Capabilities

The AI SOC copilot supports:

- Alert summarization
- Security log interpretation
- Incident timeline summarization
- Evidence-based severity recommendations
- MITRE ATT&CK mapping suggestions
- Defensive KQL query generation
- Investigation checklist generation
- False-positive analysis assistance
- Remediation recommendations
- Incident report drafting
- Natural-language threat hunting assistance

## Safety Features

### Prompt Injection Protection

All AI prompts are protected against prompt injection attacks. The system detects and blocks:

- Prompt injection attempts
- Prompt leakage attempts
- Role confusion attempts
- Data exfiltration attempts

### Sensitive Data Redaction

All data sent to the AI copilot is redacted to remove:

- Passwords and tokens
- API keys and secrets
- SSN and credit card numbers
- Email addresses
- IP addresses
- Other sensitive information

### Structured Output Validation

All AI-generated outputs are validated to ensure they conform to expected formats and schemas.

### Token Tracking and Rate Limits

All AI API requests are tracked and rate-limited to prevent abuse.

### Request Timeouts

All AI API requests have timeouts to prevent hanging.

### Evidence References

All AI-generated investigations require evidence references and relevant event IDs.

### Observed Facts vs. AI Hypotheses

All AI-generated investigations clearly distinguish between:

- Observed facts (from telemetry)
- AI-generated hypotheses

## AI Copilot Safety Rules

1. **AI Never Executes Commands**: The AI copilot never executes commands or takes actions
2. **AI Never Approves Containment**: The AI copilot never approves containment actions
3. **Evidence Required**: All AI-generated investigations require evidence references
4. **Facts vs. Hypotheses**: Clearly distinguish observed facts from AI-generated hypotheses
5. **Human in the Loop**: All AI-generated investigations require human review

## AI Copilot Limitations

- AI-generated content may contain errors
- AI-generated investigations require human verification
- AI-generated hypotheses are not facts
- AI-generated recommendations require human review

## Using the AI Copilot Safely

1. **Review AI-Generated Content**: Always review AI-generated content before acting
2. **Verify Evidence**: Verify all evidence references
3. **Cross-Reference**: Cross-reference AI-generated findings with other sources
4. **Escalate When Unsure**: Escalate to senior analysts when unsure
5. **Document AI Usage**: Document all AI-assisted investigations

## AI Copilot Safety Checklist

- [ ] Review AI-generated content
- [ ] Verify evidence references
- [ ] Cross-reference findings
- [ ] Document AI usage
- [ ] Escalate when unsure
- <|separator|>
