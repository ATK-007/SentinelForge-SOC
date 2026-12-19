"""Risk scoring and event correlation engine for SentinelForge.

Provides explainable, configurable risk scoring for security events and alerts,
plus event correlation for incident aggregation.

Risk Score Formula (0-100):
  severity_score * 0.30 + ti_confidence * 0.25 + asset_criticality * 0.20
  + behavioral_anomaly * 0.15 + correlated_evidence * 0.10

Configurable thresholds:
  Low: 0-25, Medium: 26-50, High: 51-75, Critical: 76-100

Event correlation uses shared assets, users, indicators, timestamps,
and detection context to group related alerts into incidents.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from uuid import UUID, uuid4

from app.models.alert import SecurityAlert
from app.models.event import SecurityEvent
from app.core.database import AsyncSessionLocal
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession


@dataclass
class RiskScore:
    """Explainable risk score with breakdown."""

    score: int  # 0-100
    severity: str  # low, medium, high, critical
    components: dict  # Weight breakdown
    factors: dict  # Raw input values
    explanation: str  # Human-readable explanation


@dataclass
class CorrelationResult:
    """Correlation result linking events to incidents."""

    incident_id: Optional[str]
    is_new_incident: bool
    correlated_events: list
    correlation_reason: str


class RiskScoringEngine:
    """Explainable risk scoring engine for SOC alerts."""

    # Scoring weights (must sum to 1.0)
    WEIGHTS = {
        "detection_severity": 0.30,
        "threat_intel_confidence": 0.25,
        "asset_criticality": 0.20,
        "behavioral_anomaly": 0.15,
        "correlated_evidence": 0.10,
    }

    # Severity to score mapping
    SEVERITY_SCORES = {
        "low": 25,
        "medium": 50,
        "high": 75,
        "critical": 95,
        "informational": 10,
    }

    # Score thresholds
    THRESHOLDS = {
        "low": (0, 25),
        "medium": (26, 50),
        "high": (51, 75),
        "critical": (76, 100),
    }

    def __init__(self):
        self._config = self._load_config()

    def _load_config(self) -> dict:
        """Load scoring configuration from settings."""
        return {
            "weights": self.WEIGHTS,
            "thresholds": self.THRESHOLDS,
            "severity_scores": self.SEVERITY_SCORES,
        }

    def calculate_risk_score(
        self,
        detection_severity: str = "medium",
        ti_confidence: int = 50,
        asset_criticality: int = 50,
        behavioral_anomaly: int = 50,
        correlated_evidence: int = 50,
    ) -> RiskScore:
        """Calculate explainable risk score (0-100).

        Args:
            detection_severity: Detection severity (low, medium, high, critical)
            ti_confidence: Threat intelligence confidence (0-100)
            asset_criticality: Asset criticality (0-100)
            behavioral_anomaly: Behavioral anomaly score (0-100)
            correlated_evidence: Correlated evidence count (0-100)

        Returns:
            RiskScore with normalized score and explanation
        """
        # Normalize inputs to 0-100 scale
        severity_score = self._severity_to_score(detection_severity)
        ti_confidence = max(0, min(100, ti_confidence))
        asset_criticality = max(0, min(100, asset_criticality))
        behavioral_anomaly = max(0, min(100, behavioral_anomaly))
        correlated_evidence = max(0, min(100, correlated_evidence))

        # Calculate weighted score
        score = (
            severity_score * self.WEIGHTS["detection_severity"]
            + ti_confidence * self.WEIGHTS["threat_intel_confidence"]
            + asset_criticality * self.WEIGHTS["asset_criticality"]
            + behavioral_anomaly * self.WEIGHTS["behavioral_anomaly"]
            + correlated_evidence * self.WEIGHTS["correlated_evidence"]
        )

        score = round(score)

        # Determine severity level
        severity = self._score_to_severity(score)

        # Build explanation
        explanation = self._explain_score(
            score, severity, severity_score, ti_confidence,
            asset_criticality, behavioral_anomaly, correlated_evidence
        )

        return RiskScore(
            score=score,
            severity=severity,
            components={
                "detection_severity": severity_score,
                "threat_intel_confidence": ti_confidence,
                "asset_criticality": asset_criticality,
                "behavioral_anomaly": behavioral_anomaly,
                "correlated_evidence": correlated_evidence,
            },
            factors={
                "detection_severity": detection_severity,
                "ti_confidence": ti_confidence,
                "asset_criticality": asset_criticality,
                "behavioral_anomaly": behavioral_anomaly,
                "correlated_evidence": correlated_evidence,
            },
            explanation=explanation,
        )

    def _severity_to_score(self, severity: str) -> int:
        """Convert severity string to numeric score."""
        return self.SEVERITY_SCORES.get(severity.lower(), 50)

    def _score_to_severity(self, score: int) -> str:
        """Convert risk score to severity level."""
        for level, (low, high) in self.THRESHOLDS.items():
            if low <= score <= high:
                return level
        return "low"

    def _explain_score(
        self,
        score: int,
        severity: str,
        detection_score: int,
        ti_confidence: int,
        asset_criticality: int,
        behavioral_anomaly: int,
        correlated_evidence: int,
    ) -> str:
        """Generate human-readable explanation of risk score."""
        components = []

        if detection_score >= 75:
            components.append(f"high detection severity ({detection_score}/100)")
        elif detection_score >= 50:
            components.append(f"moderate detection severity ({detection_score}/100)")
        else:
            components.append(f"low detection severity ({detection_score}/100)")

        if ti_confidence >= 75:
            components.append(f"high threat intel confidence ({ti_confidence}/100)")
        elif ti_confidence >= 50:
            components.append(f"moderate threat intel confidence ({ti_confidence}/100)")
        else:
            components.append(f"low threat intel confidence ({ti_confidence}/100)")

        if asset_criticality >= 75:
            components.append(f"high asset criticality ({asset_criticality}/100)")
        elif asset_criticality >= 50:
            components.append(f"medium asset criticality ({asset_criticality}/100)")
        else:
            components.append(f"low asset criticality ({asset_criticality}/100)")

        if behavioral_anomaly >= 75:
            components.append(f"high behavioral anomaly ({behavioral_anomaly}/100)")
        elif behavioral_anomaly >= 50:
            components.append(f"moderate behavioral anomaly ({behavioral_anomaly}/100)")
        else:
            components.append(f"low behavioral anomaly ({behavioral_anomaly}/100)")

        if correlated_evidence >= 75:
            components.append(f"strong correlated evidence ({correlated_evidence}/100)")
        elif correlated_evidence >= 50:
            components.append(f"moderate correlated evidence ({correlated_evidence}/100)")
        else:
            components.append(f"limited correlated evidence ({correlated_evidence}/100)")

        return (
            f"Risk score {score}/100 ({severity}): "
            + "; ".join(components)
        )


class EventCorrelator:
    """Event correlation engine for grouping related security events into incidents."""

    def __init__(self):
        self.correlation_window_minutes = 60
        self.max_correlation_window_minutes = 1440  # 24 hours

    async def correlate_event(
        self,
        event: dict,
        db: AsyncSession,
        existing_incidents: list = None,
    ) -> dict:
        """Correlate a security event with existing incidents.

        Returns correlation result with incident ID and correlation reason.
        """
        # Try to correlate with existing incidents
        if existing_incidents:
            for incident in existing_incidents:
                correlation = self._check_incident_match(event, incident)
                if correlation["matched"]:
                    return {
                        "incident_id": incident["id"],
                        "is_new_incident": False,
                        "correlated_events": [event],
                        "correlation_reason": correlation["reason"],
                        "confidence": correlation["confidence"],
                    }

        # No match found - create new incident
        return {
            "incident_id": None,
            "is_new_incident": True,
            "correlated_events": [event],
            "correlation_reason": "No matching incident found - new incident required",
            "confidence": 100,
        }

    def _check_incident_match(
        self,
        event: dict,
        incident: dict,
    ) -> dict:
        """Check if an event matches an existing incident.

        Correlation criteria:
        - Same asset (hostname/IP)
        - Same user/identity
        - Same threat indicator (IOC)
        - Same time window
        - Related detection context (same MITRE technique, similar severity)
        """
        reasons = []
        confidence = 0

        # Check shared asset
        event_asset = event.get("asset", {}).get("hostname", "")
        incident_assets = incident.get("assets", [])
        if event_asset and any(a.get("hostname") == event_asset for a in incident_assets):
            reasons.append(f"Shared asset: {event_asset}")
            confidence += 30

        # Check shared user
        event_actor = event.get("actor", {}).get("username", "")
        incident_actors = [a.get("username", "") for a in incident.get("actors", [])]
        if event_actor and event_actor in incident_actors:
            reasons.append(f"Shared user: {event_actor}")
            confidence += 25

        # Check time window (events within correlation window)
        event_time = event.get("event_time")
        incident_created = incident.get("created_at")
        if event_time and incident_created:
            try:
                event_dt = event_time if isinstance(event_time, datetime) else datetime.fromisoformat(str(event_time))
                incident_dt = incident_created if isinstance(incident_created, datetime) else datetime.fromisoformat(str(incident_created))
                time_diff = abs((event_dt - incident_dt).total_seconds()) / 60
                if time_diff <= self.correlation_window_minutes:
                    reasons.append(f"Temporal correlation: {int(time_diff)} min apart")
                    confidence += 25
                elif time_diff <= self.max_correlation_window_minutes:
                    reasons.append(f"Extended time window: {int(time_diff)} min apart")
                    confidence += 10
            except Exception:
                pass

        # Check shared indicators (IOCs)
        event_indicators = event.get("data", {}).get("indicators", [])
        incident_indicators = incident.get("indicators", [])
        shared_indicators = set(event_indicators) & set(incident_indicators)
        if shared_indicators:
            reasons.append(f"Shared indicators: {', '.join(shared_indicators)}")
            confidence += 25

        # Check MITRE technique mapping
        event_mitre = event.get("data", {}).get("mitre_technique_id", "")
        incident_mitre = incident.get("mitre_technique_id", "")
        if event_mitre and incident_mitre and event_mitre == incident_mitre:
            reasons.append(f"Shared MITRE technique: {event_mitre}")
            confidence += 20

        if confidence >= 50:
            return {
                "matched": True,
                "reason": "; ".join(reasons),
                "confidence": min(confidence, 100),
            }

        return {"matched": False, "reason": "No significant correlation found", "confidence": 0}


class RiskScoringService:
    """High-level risk scoring service that combines scoring and correlation."""

    def __init__(self):
        self.scorer = RiskScoringEngine()
        self.correlator = EventCorrelator()

    async def assess_incident_risk(
        self,
        incident_data: dict,
        db: AsyncSession,
    ) -> RiskScore:
        """Assess risk for an incident based on its events and context."""
        # Aggregate scores from all events in the incident
        events = incident_data.get("events", [])

        if not events:
            return RiskScore(
                score=0,
                severity="low",
                components={},
                factors={},
                explanation="No events to assess",
            )

        # Aggregate scores from all events
        scores = []
        for event in events:
            risk_score = self.scorer.calculate_risk_score(
                detection_severity=event.get("severity", "medium"),
                ti_confidence=event.get("data", {}).get("ti_confidence", 50),
                asset_criticality=event.get("asset", {}).get("criticality", 50),
                behavioral_anomaly=event.get("data", {}).get("behavioral_anomaly", 50),
                correlated_evidence=len(events) * 10,  # More events = more correlation
            )
            scores.append(risk_score)

        # Aggregate: use maximum score with weighted average
        max_score = max(s.score for s in scores)
        avg_score = sum(s.score for s in scores) / len(scores)
        final_score = int(max_score * 0.7 + avg_score * 0.3)
        final_score = max(0, min(100, final_score))

        # Aggregate components
        aggregated_components = {}
        for key in scores[0].components:
            aggregated_components[key] = sum(
                s.components.get(key, 0) for s in scores
            ) / len(scores)

        severity = self.scorer._score_to_severity(final_score)

        return RiskScore(
            score=final_score,
            severity=severity,
            components=aggregated_components,
            factors={
                "detection_severity": scores[0].factors.get("detection_severity", "medium"),
                "ti_confidence": int(sum(s.factors.get("ti_confidence", 50) for s in scores) / len(scores)),
                "asset_criticality": int(sum(s.factors.get("asset_criticality", 50) for s in scores) / len(scores)),
                "behavioral_anomaly": int(sum(s.factors.get("behavioral_anomaly", 50) for s in scores) / len(scores)),
                "correlated_evidence": min(100, len(events) * 10),
            },
            explanation=f"Incident risk score {final_score}/100 ({severity}) based on {len(events)} correlated events",
        )


# Singleton instance
risk_scoring_service = RiskScoringService()
risk_scoring_engine = RiskScoringEngine()
event_correlator = EventCorrelator()