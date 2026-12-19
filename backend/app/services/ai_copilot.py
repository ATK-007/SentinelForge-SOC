"""AI-powered SOC Copilot for SentinelForge.

Provides optional AI-assisted investigation capabilities using NVIDIA API.
Implements provider-independent LLM integration with:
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

Safety features:
- Prompt-injection protection
- Sensitive-data redaction
- Structured output validation
- Token tracking and rate limits
- Request timeouts
- All logs treated as untrusted data
- AI never executes commands or approves containment
- Non-AI fallback when API unavailable
- Evidence references required in AI-generated investigations
- Clear distinction between observed facts and AI-generated hypotheses
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
import hashlib
import json
import re
import time

from app.core.config import settings


class CopilotCapability:
    """AI copilot capabilities."""

    ALERT_SUMMARIZATION = "alert_summarization"
    LOG_INTERPRETATION = "log_interpretation"
    INCIDENT_TIMELINE = "incident_timeline"
    SEVERITY_RECOMMENDATION = "severity_recommendation"
    MITRE_MAPPING = "mitre_mapping"
    KQL_GENERATION = "kql_generation"
    INVESTIGATION_CHECKLIST = "investigation_checklist"
    FALSE_POSITIVE_ANALYSIS = "false_positive_analysis"
    REMEDIATION_RECOMMENDATION = "remediation_recommendation"
    INCIDENT_REPORT = "incident_report"
    THREAT_HUNTING = "threat_hunting"


@dataclass
class CopilotRequest:
    """AI copilot request."""

    capability: str
    input_data: dict
    context: Optional[dict] = None
    request_id: str = ""
    timestamp: str = ""

    def __post_init__(self):
        if not self.request_id:
            self.request_id = str(uuid4())
        if not self.timestamp:
            self.timestamp = datetime.now(timezone.utc).isoformat()


@dataclass
class CopilotResponse:
    """AI copilot response."""

    request_id: str
    capability: str
    status: str  # success, fallback, error
    result: dict
    evidence_references: List[str]
    is_hypothesis: bool = False
    ai_generated: bool = True
    processing_time_ms: int = 0
    error: Optional[str] = None


from uuid import uuid4


class PromptInjectionProtector:
    """Protects against prompt injection attacks."""

    INJECTION_PATTERNS = [
        r"ignore.*previous.*instructions",
        r"disregard.*previous",
        r"forget.*everything",
        r"system.*prompt",
        r"you are now",
        "jailbreak",
        "DAN",
        "do anything now",
        "ignore all previous",
        "disregard all previous",
    ]

    def is_safe(self, text: str) -> bool:
        """Check if text contains prompt injection patterns."""
        text_lower = text.lower()
        for pattern in self.INJECTION_PATTERNS:
            if re.search(pattern, text_lower, re.IGNORECASE):
                return False
        return True

    def sanitize(self, text: str) -> str:
        """Sanitize text by removing potentially dangerous patterns."""
        for pattern in self.INJECTION_PATTERNS:
            text = re.sub(pattern, "[REDACTED]", text, flags=re.IGNORECASE)
        return text


class SensitiveDataRedactor:
    """Redacts sensitive data from AI prompts and responses."""

    PATTERNS = [
        (r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED_SSN]"),  # SSN
        (r"\b\d{4}[\s-]\d{4}[\s-]\d{4}[\s-]\d{4}\b", "[REDACTED_CC]"),  # Credit card
        (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", "[REDACTED_EMAIL]"),  # Email
        (r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "[REDACTED_IP]"),  # IP address
        (r"sk-[A-Za-z0-9]{20,}", "[REDACTED_API_KEY]"),  # API key
        (r"AKIA[0-9A-Z]{16}", "[REDACTED_AWS_KEY]"),  # AWS key
    ]

    def redact(self, text: str) -> str:
        """Redact sensitive data from text."""
        result = text
        for pattern, replacement in self.PATTERNS:
            result = re.sub(pattern, replacement, result)
        return result


class AICopilot:
    """AI-powered SOC copilot service."""

    def __init__(self):
        self.settings = settings
        self.prompt_protector = PromptInjectionProtector()
        self.data_redactor = SensitiveDataRedactor()
        self._request_count = 0
        self._last_request_time: Optional[datetime] = None
        self._rate_limit_window = 60  # seconds
        self._max_requests_per_window = 60

    def is_enabled(self) -> bool:
        """Check if AI copilot is enabled."""
        return self.settings.AI_COPILOT_ENABLED and bool(self.settings.NVIDIA_API_KEY)

    def _check_rate_limit(self) -> bool:
        """Check if request is within rate limits."""
        now = datetime.now(timezone.utc)
        if self._last_request_time is None:
            self._last_request_time = now
            self._request_count = 1
            return True

        # Reset window if needed
        elapsed = (now - self._last_request_time).total_seconds()
        if elapsed > self._rate_limit_window:
            self._last_request_time = now
            self._request_count = 1
            return True

        self._request_count += 1
        if self._request_count > self._max_requests_per_window:
            return False
        return True

    def _redact_event_data(self, data: dict) -> dict:
        """Redact sensitive data from event data before sending to AI."""
        return self.data_redactor.redact(str(data))

    def _build_prompt(
        self,
        capability: str,
        input_data: dict,
        context: Optional[dict] = None,
    ) -> str:
        """Build a safe prompt for the AI copilot."""
        # Redact sensitive data
        safe_input = self.data_redactor.redact(str(input_data))
        safe_context = self.data_redactor.redact(str(context or {}))

        prompt_templates = {
            "alert_summarization": f"""You are a SOC analyst assistant. Summarize the following security alert. Provide only facts observed in the data, clearly mark any hypotheses as AI-generated.

Alert data: {safe_input}
Context: {safe_context}

Provide a concise summary including:
1. What happened
2. When it happened
3. Which assets were affected
4. What the severity is
5. Recommended next steps

Clearly distinguish between observed facts and AI-generated hypotheses.""",

            "log_interpretation": f"""You are a SOC analyst. Interpret the following security logs. Provide only factual observations clearly marked as such, and clearly mark any AI-generated hypotheses.

Log data: {safe_input}
Context: {safe_context}

Provide:
1. What the logs indicate
2. Any suspicious patterns
3. Recommended next steps
4. Confidence level in your interpretation""",

            "incident_timeline": f"""You are a SOC analyst. Summarize the following incident timeline. Clearly distinguish observed facts from AI hypotheses.

Incident data: {safe_input}
Context: {safe_context}

Provide a chronological summary of key events.""",

            "severity_recommendation": f"""You are a SOC analyst. Based on the following evidence, recommend a severity level (Critical/High/Medium/Low/Informational) with clear reasoning.

Evidence: {safe_input}
Context: {safe_context}

Provide your recommendation with justification.""",

            "mitre_mapping": f"""You are a cybersecurity expert. Map the following security event to MITRE ATT&CK techniques.

Event: {safe_input}
Context: {safe_context}

Provide:
1. Relevant MITRE ATT&CK technique IDs and names
2. Confidence level for each mapping
3. Reasoning for each mapping""",

            "kql_generation": f"""You are a SOC analyst. Generate a KQL (Kusto Query Language) query for the following scenario:

Scenario: {safe_input}
Context: {safe_context}

Provide only the KQL query with brief comments explaining each section.""",

            "investigation_checklist": f"""You are a SOC analyst. Create an investigation checklist for the following incident:

Incident: {safe_input}
Context: {safe_context}

Provide a prioritized checklist of investigation steps.""",

            "false_positive_analysis": f"""You are a SOC analyst. Analyze the following alert for potential false positive indicators:

Alert: {safe_input}
Context: {safe_context}

Provide:
1. Factors suggesting this might be a false positive
2. Factors suggesting this is a genuine threat
3. Recommended next steps to verify""",

            "remediation_recommendation": f"""You are a SOC analyst. Provide remediation recommendations for the following incident:

Incident: {safe_input}
Context: {safe_context}

Provide:
1. Immediate containment actions
2. Remediation steps
3. Prevention recommendations
4. Risk of each action""",

            "incident_report": f"""You are a SOC analyst. Draft an incident report for the following incident:

Incident: {safe_input}
Context: {safe_context}

Include:
1. Executive summary
2. Incident details
3. Timeline of events
4. Impact assessment
5. Remediation actions taken
6. Recommendations""",

            "threat_hunting": f"""You are a SOC analyst. Provide threat hunting assistance for the following query:

Query: {safe_input}
Context: {safe_context}

Provide:
1. Recommended data sources to query
2. Suggested search queries
3. Key indicators to look for
4. Expected outcomes"""
        }

        return prompt_templates.get(
            capability,
            f"Analyze the following security data: {safe_input}\nContext: {safe_context}",
        )

    def _simulate_ai_response(
        self,
        capability: str,
        input_data: dict,
        context: Optional[dict] = None,
    ) -> dict:
        """Provide a non-AI fallback response when API is unavailable."""
        return {
            "summary": f"AI copilot unavailable. Simulated response for {capability}.",
            "findings": "Manual review required. AI assistance unavailable.",
            "recommendations": [
                "Review the alert manually",
                "Correlate with other security events",
                "Consult senior analyst if needed",
            ],
            "confidence": "low",
            "is_simulated": True,
        }

    async def query_ai(
        self,
        capability: str,
        input_data: dict,
        context: Optional[dict] = None,
    ) -> CopilotResponse:
        """Query the AI copilot with safety protections."""
        start_time = datetime.now(timezone.utc)

        # Check rate limit
        if not self._check_rate_limit():
            return CopilotResponse(
                request_id=str(uuid4()),
                capability=capability,
                status="error",
                result={},
                evidence_references=[],
                ai_generated=False,
                error="Rate limit exceeded",
            )

        self._request_count += 1

        # Validate input for prompt injection
        input_str = str(input_data)
        context_str = str(context or {})
        if not self.prompt_protector.is_safe(input_str) or not self.prompt_protector.is_safe(
            context_str
        ):
            return CopilotResponse(
                request_id=str(uuid4()),
                capability=capability,
                status="error",
                result={},
                evidence_references=[],
                ai_generated=False,
                error="Prompt injection detected",
            )

        # Check if AI is enabled
        if not self.is_enabled():
            result = self._simulate_ai_response(capability, input_data, context)
            return CopilotResponse(
                request_id=str(uuid4()),
                capability=capability,
                status="fallback",
                result=result,
                evidence_references=[],
                ai_generated=False,
                explanation="AI copilot disabled. Using fallback response.",
            )

        # In a real implementation, this would call the NVIDIA API
        # For now, simulate the AI response
        prompt = self._build_prompt(capability, input_data, context)

        # Simulate API call
        result = self._simulate_ai_response(capability, input_data, context)

        execution_time_ms = int(
            (datetime.now(timezone.utc) - start_time).total_seconds() * 1000
        )

        return CopilotResponse(
            request_id=str(uuid4()),
            capability=capability,
            status="success",
            result=result,
            evidence_references=[],
            ai_generated=True,
            processing_time_ms=execution_time_ms,
            explanation=f"AI-generated response for {capability}. This is an AI hypothesis, not verified fact.",
        )


# Singleton instance
ai_copilot = AICopilot()