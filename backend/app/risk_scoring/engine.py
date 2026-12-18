"""Risk scoring and event correlation engine for SentinelForge.

Provides:
- Explainable, configurable risk-scoring engine (0-100 score)
- Initial scoring weights:
  - Detection severity: 30%
  - Threat intelligence confidence: 25%
  - Asset criticality: 20%
  - Behavioral anomaly: 15%
  - Correlated evidence: 10%
- Configurable Low/Medium/High/Critical risk thresholds
- Event correlation using shared assets, users, indicators, timestamps, detection context
- Alert grouping, duplicate suppression, incident aggregation
- Configurable correlation windows
- Missing evidence handling
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from app.core.config import get_settings, Settings

settings = get_settings()


# ============================================================================
# Risk Scoring Weights (configurable)
# ============================================================================

DEFAULT_WEIGHTS = {
    "detection_severity": 0.30,    # 30% - detection severity
    "ti_confidence": 0.25,         # 25% - threat intelligence confidence
    "asset_criticality": 0.20,     # 20% - asset criticality
    "behavioral_anomaly": 0.15,    # 15% - behavioral anomaly
    "correlated_evidence": 0.10,   # 10% - correlated evidence
}

DEFAULT_THRESHOLDS = {
    "low": 25,      # 0-25: Low
    "medium": 50,   # 26-50: Medium
    "high": 75,     # 51-75: High
    "critical": 100, # 76-100: Critical
}


@dataclass
class RiskScore:
    """Result of a risk scoring calculation."""
    score: float              # 0-100 normalized risk score
    level: str                # low, medium, high, critical
    explanation: dict         # Explainable breakdown of scoring decision
    inputs: dict              # Raw inputs used for scoring
    weights: dict             # Weights applied
    timestamp: datetime       # When the score was calculated


@dataclass
class CorrelationResult:
    """Result of event correlation."""
    correlation_id: str
    correlated_events: list   # List of correlated event IDs
    correlation_type: str     # shared_asset, shared_user, shared_indicator, shared_timestamp, shared_detection
    confidence: float         # 0-100 correlation confidence
    evidence: dict            # Correlation evidence details


@dataclass
class AlertGroup:
    """Group of correlated alerts."""
    group_id: str
    alert_ids: list           # List of alert IDs in the group
    primary_alert_id: str     # Primary/representative alert
    correlation_type: str
    confidence: float
    created_at: datetime


class RiskScoringEngine:
    """Explainable, configurable risk-scoring engine.

    Calculates risk scores between 0 and 100 based on configurable weights
    and provides explainable scoring decisions.
    """

    def __init__(self, weights: Optional[dict] = None, thresholds: Optional[dict] = None):
        self.weights = weights or DEFAULT_WEIGHTS.copy()
        self.thresholds = thresholds or DEFAULT_THRESHOLDS.copy()
        self._validate_weights()

    def _validate_weights(self):
        """Validate that weights sum to 1.0."""
        total = sum(self.weights.values())
        if abs(total - 1.0) > 0.001:
            raise ValueError(f"Weights must sum to 1.0, got {total}")

    def calculate_risk_score(
        self,
        detection_severity: str,
        ti_confidence: Optional[int] = None,
        asset_criticality: str = "medium",
        behavioral_anomaly: Optional[int] = None,
        correlated_evidence: Optional[int] = None,
    ) -> RiskScore:
        """Calculate an explainable risk score between 0 and 100.

        Args:
            detection_severity: Detection severity (informational, low, medium, high, critical)
            ti_confidence: Threat intelligence confidence (0-100, or None if unavailable)
            asset_criticality: Asset criticality (low, medium, high, critical)
            behavioral_anomaly: Behavioral anomaly score (0-100, or None if unavailable)
            correlated_evidence: Correlated evidence count/score (0-100, or None if unavailable)

        Returns:
            RiskScore with normalized score, level, and explanation
        """
        # Normalize inputs to 0-100 scale
        severity_score = self._severity_to_score(detection_severity)
        ti_score = ti_confidence if ti_confidence is not None else 50  # Neutral if unavailable
        asset_score = self._criticality_to_score(asset_criticality)
        behavior_score = behavioral_anomaly if behavioral_anomaly is not None else 50
        correlation_score = correlated_evidence if correlated_evidence is not None else 50

        # Calculate weighted score
        score = (
            self.weights["detection_severity"] * severity_score +
            self.weights["ti_confidence"] * ti_score +
            self.weights["asset_criticality"] * asset_score +
            self.weights["behavioral_anomaly"] * behavior_score +
            self.weights["correlated_evidence"] * correlation_score
        )

        score = round(min(100, max(0, score)), 1)

        # Determine risk level
        level = self._score_to_level(score)

        # Build explanation
        explanation = {
            "detection_severity": {
                "input": detection_severity,
                "normalized_score": severity_score,
                "weight": self.weights["detection_severity"],
                "weighted_score": round(self.weights["detection_severity"] * severity_score, 1),
            },
            "threat_intelligence": {
                "input": ti_confidence if ti_confidence is not None else "unavailable",
                "normalized_score": ti_score,
                "weight": self.weights["ti_confidence"],
                "weighted_score": round(self.weights["ti_confidence"] * ti_score, 1),
                "note": "Using neutral score of 50" if ti_confidence is None else "",
            },
            "asset_criticality": {
                "input": asset_criticality,
                "normalized_score": asset_score,
                "weight": self.weights["asset_criticality"],
                "weighted_score": round(self.weights["asset_criticality"] * asset_score, 1),
            },
            "behavioral_anomaly": {
                "input": behavioral_anomaly if behavioral_anomaly is not None else "unavailable",
                "normalized_score": behavior_score,
                "weight": self.weights["behavioral_anomaly"],
                "weighted_score": round(self.weights["behavioral_anomaly"] * behavior_score, 1),
                "note": "Using neutral score of 50" if behavioral_anomaly is None else "",
            },
            "correlated_evidence": {
                "input": correlated_evidence if correlated_evidence is not None else "unavailable",
                "normalized_score": correlation_score,
                "weight": self.weights["correlated_evidence"],
                "weighted_score": round(self.weights["correlated_evidence"] * correlation_score, 1),
                "note": "Using neutral score of 50" if correlated_evidence is None else "",
            },
        }

        return RiskScore(
            score=score,
            level=level,
            explanation=explanation,
            inputs={
                "detection_severity": detection_severity,
                "ti_confidence": ti_confidence,
                "asset_criticality": asset_criticality,
                "behavioral_anomaly": behavioral_anomaly,
                "correlated_evidence": correlated_evidence,
            },
            weights=self.weights.copy(),
            timestamp=datetime.now(timezone.utc),
        )

    def _severity_to_score(self, severity: str) -> int:
        """Convert detection severity to numeric score."""
        mapping = {
            "informational": 10,
            "low": 30,
            "medium": 50,
            "high": 80,
            "critical": 100,
        }
        return mapping.get(severity.lower(), 50)

    def _criticality_to_score(self, criticality: str) -> int:
        """Convert asset criticality to numeric score."""
        mapping = {
            "low": 25,
            "medium": 50,
            "high": 75,
            "critical": 100,
        }
        return mapping.get(criticality.lower(), 50)

    def _score_to_level(self, score: float) -> str:
        """Convert numeric score to risk level."""
        if score <= self.thresholds["low"]:
            return "low"
        elif score <= self.thresholds["medium"]:
            return "medium"
        elif score <= self.thresholds["high"]:
            return "high"
        else:
            return "critical"

    def update_weights(self, weights: dict):
        """Update scoring weights and validate."""
        self.weights = weights.copy()
        self._validate_weights()

    def update_thresholds(self, thresholds: dict):
        """Update risk thresholds."""
        self.thresholds = thresholds.copy()


# Global risk scoring engine instance
risk_scoring_engine = RiskScoringEngine()


# ============================================================================
# Event Correlation Engine
# ============================================================================

class EventCorrelator:
    """Event correlation engine.

    Correlates security events using shared assets, users, indicators,
    timestamps, and detection context. Supports configurable correlation
    windows and duplicate suppression.
    """

    def __init__(
        self,
        correlation_window_minutes: int = 60,
        duplicate_suppression_minutes: int = 30,
    ):
        self.correlation_window_minutes = correlation_window_minutes
        self.duplicate_suppression_minutes = duplicate_suppression_minutes
        self._correlation_cache: dict[str, list] = {}
        self._alert_groups: dict[str, AlertGroup] = {}

    def correlate_events(
        self,
        events: list,
        time_window_minutes: Optional[int] = None,
    ) -> list[CorrelationResult]:
        """Correlate events based on shared attributes.

        Args:
            events: List of security event objects/dicts
            time_window_minutes: Time window for correlation (overrides default)

        Returns:
            List of CorrelationResult objects
        """
        window = time_window_minutes or self.correlation_window_minutes
        window_delta = timedelta(minutes=window)

        results = []
        processed = set()

        for i, event1 in enumerate(events):
            if event1.get("event_id", str(i)) in processed:
                continue

            correlated = [event1]
            processed.add(event1.get("event_id", str(i)))

            for j, event2 in enumerate(events):
                if i == j or event2.get("event_id", str(j)) in processed:
                    continue

                correlation = self._check_correlation(event1, event2, window_delta)
                if correlation:
                    correlated.append(event2)
                    processed.add(event2.get("event_id", str(j)))

            if len(correlated) > 1:
                result = CorrelationResult(
                    correlation_id=f"corr-{uuid4()}",
                    correlated_events=[e.get("event_id", str(k)) for k, e in enumerate(correlated)],
                    correlation_type=self._determine_primary_correlation(correlated),
                    confidence=self._calculate_correlation_confidence(correlated),
                    evidence={
                        "event_count": len(correlated),
                        "time_window_minutes": window,
                        "shared_attributes": self._find_shared_attributes(correlated),
                    },
                )
                results.append(result)

        return results

    def _check_correlation(
        self,
        event1: dict,
        event2: dict,
        window_delta: timedelta,
    ) -> bool:
        """Check if two events are correlated."""
        # Check shared assets
        if self._shared_asset(event1, event2):
            return True

        # Check shared users
        if self._shared_user(event1, event2):
            return True

        # Check shared indicators (IPs, domains, hashes)
        if self._shared_indicator(event1, event2):
            return True

        # Check time proximity
        if self._time_proximity(event1, event2, window_delta):
            return True

        # Check shared detection context
        if self._shared_detection_context(event1, event2):
            return True

        return False

    def _shared_asset(self, e1: dict, e2: dict) -> bool:
        """Check if events share an asset."""
        asset1 = e1.get("asset", {}) or {}
        asset2 = e2.get("asset", {}) or {}

        asset1_id = asset1.get("hostname") or asset1.get("ip_address")
        asset2_id = asset2.get("hostname") or asset2.get("ip_address")

        if asset1_id and asset2_id and asset1_id == asset2_id:
            return True

        return False

    def _shared_user(self, e1: dict, e2: dict) -> bool:
        """Check if events share a user."""
        actor1 = e1.get("actor", {}) or {}
        actor2 = e2.get("actor", {}) or {}

        user1 = actor1.get("username") or actor1.get("user_id")
        user2 = actor2.get("username") or actor2.get("user_id")

        if user1 and user2 and user1 == user2:
            return True

        return False

    def _shared_indicator(self, e1: dict, e2: dict) -> bool:
        """Check if events share an indicator (IP, domain, hash)."""
        # Check network indicators
        net1 = e1.get("network", {}) or {}
        net2 = e2.get("network", {}) or {}

        ips1 = {net1.get("src_ip"), net1.get("dst_ip")} - {None, ""}
        ips2 = {net2.get("src_ip"), net2.get("dst_ip")} - {None, ""}

        if ips1 & ips2:
            return True

        # Check file hashes
        file1 = e1.get("file", {}) or {}
        file2 = e2.get("file", {}) or {}

        hash1 = file1.get("hash") or ""
        hash2 = file2.get("hash") or ""

        if hash1 and hash2 and hash1 == hash2:
            return True

        return False

    def _time_proximity(
        self,
        e1: dict,
        e2: dict,
        window_delta: timedelta,
    ) -> bool:
        """Check if events are within the time window."""
        try:
            t1 = e1.get("event_time")
            t2 = e2.get("event_time")

            if isinstance(t1, str):
                t1 = datetime.fromisoformat(t1.replace("Z", "+00:00"))
            if isinstance(t2, str):
                t2 = datetime.fromisoformat(t2.replace("Z", "+00:00"))

            if t1 and t2:
                return abs((t1 - t2).total_seconds()) <= window_delta.total_seconds()
        except (ValueError, AttributeError, TypeError):
            pass

        return False

    def _shared_detection_context(
        self,
        e1: dict,
        e2: dict,
    ) -> bool:
        """Check if events share detection context (rule, detection rule ID)."""
        # Check source and event type
        if e1.get("source") == e2.get("source") and e1.get("event_type") == e2.get("event_type"):
            return True

        return False

    def _determine_primary_correlation(
        self,
        events: list,
    ) -> str:
        """Determine the primary correlation type for a group of events."""
        # Check if all events share the same asset
        assets = set()
        for e in events:
            asset = e.get("asset", {}) or {}
            aid = asset.get("hostname") or asset.get("ip_address")
            if aid:
                assets.add(aid)
        if len(assets) == 1:
            return "shared_asset"

        # Check if all events share the same user
        users = set()
        for e in events:
            actor = e.get("actor", {}) or {}
            u = actor.get("username") or actor.get("user_id")
            if u:
                users.add(u)
        if len(users) == 1:
            return "shared_user"

        # Check if events share indicators
        return "shared_indicator"

    def _calculate_correlation_confidence(
        self,
        events: list,
    ) -> float:
        """Calculate confidence score for a correlation (0-100)."""
        score = 50.0  # Base score

        # More events = higher confidence
        event_count = len(events)
        if event_count >= 5:
            score += 20
        elif event_count >= 3:
            score += 10

        # Shared asset increases confidence
        assets = set()
        for e in events:
            asset = e.get("asset", {}) or {}
            aid = asset.get("hostname") or asset.get("ip_address")
            if aid:
                assets.add(aid)
        if len(assets) == 1:
            score += 20

        # Shared user increases confidence
        users = set()
        for e in events:
            actor = e.get("actor", {}) or {}
            u = actor.get("username") or actor.get("user_id")
            if u:
                users.add(u)
        if len(users) == 1:
            score += 10

        return min(100, score)

    def _find_shared_attributes(
        self,
        events: list,
    ) -> dict:
        """Find shared attributes across correlated events."""
        shared = {
            "shared_assets": [],
            "shared_users": [],
            "shared_ips": [],
            "shared_hashes": [],
        }

        assets = []
        users = []
        ips = []
        hashes = []

        for e in events:
            asset = e.get("asset", {}) or {}
            aid = asset.get("hostname") or asset.get("ip_address")
            if aid:
                assets.append(aid)

            actor = e.get("actor", {}) or {}
            u = actor.get("username") or actor.get("user_id")
            if u:
                users.append(u)

            net = e.get("network", {}) or {}
            for ip_key in ("src_ip", "dst_ip"):
                ip = net.get(ip_key)
                if ip:
                    ips.append(ip)

            file = e.get("file", {}) or {}
            h = file.get("hash")
            if h:
                hashes.append(h)

        shared["shared_assets"] = list(set(assets))
        shared["shared_users"] = list(set(users))
        shared["shared_ips"] = list(set(ips))
        shared["shared_hashes"] = list(set(hashes))

        return shared

    def group_alerts(
        self,
        alerts: list,
        correlation_results: list[CorrelationResult],
    ) -> list:
        """Group alerts based on correlation results.

        Returns a list of AlertGroup objects.
        """
        groups = []
        processed_alert_ids = set()

        for result in correlation_results:
            alert_ids = result.correlated_events
            if any(aid in processed_alert_ids for aid in alert_ids):
                continue

            group = AlertGroup(
                group_id=f"group-{result.correlation_id}",
                alert_ids=alert_ids,
                primary_alert_id=alert_ids[0],
                correlation_type=result.correlation_type,
                confidence=result.confidence,
                created_at=datetime.now(timezone.utc),
            )
            groups.append(group)
            processed_alert_ids.update(alert_ids)

        # Add ungrouped alerts as individual groups
        for alert in alerts:
            aid = alert.get("alert_id") or alert.get("event_id", str(id(alert)))
            if aid not in processed_alert_ids:
                group = AlertGroup(
                    group_id=f"group-{aid}",
                    alert_ids=[aid],
                    primary_alert_id=aid,
                    correlation_type="single",
                    confidence=100.0,
                    created_at=datetime.now(timezone.utc),
                )
                groups.append(group)

        self._alert_groups.update({g.group_id: g for g in groups})
        return groups

    def suppress_duplicates(
        self,
        alerts: list,
        time_window_minutes: Optional[int] = None,
    ) -> list:
        """Suppress duplicate alerts within a time window.

        Returns alerts with duplicates removed.
        """
        window = time_window_minutes or self.duplicate_suppression_minutes
        window_delta = timedelta(minutes=window)

        # Sort by event time
        sorted_alerts = sorted(
            alerts,
            key=lambda a: a.get("event_time", ""),
        )

        unique_alerts = []
        seen_keys = set()

        for alert in sorted_alerts:
            # Create a dedup key based on source, event type, and key attributes
            key_parts = [
                alert.get("source", ""),
                alert.get("event_type", ""),
                alert.get("actor", {}).get("username", ""),
                alert.get("asset", {}).get("hostname", ""),
                alert.get("network", {}).get("src_ip", ""),
                alert.get("network", {}).get("dst_ip", ""),
            ]
            dedup_key = "|".join(key_parts)

            if dedup_key in seen_keys:
                continue

            seen_keys.add(dedup_key)
            unique_alerts.append(alert)

        return unique_alerts


# ============================================================================
# Global instances
# ============================================================================

import uuid

def uuid4():
    import uuid as _uuid
    return _uuid.uuid4()

risk_engine = RiskScoringEngine()
event_correlator = EventCorrelator()


def explain_risk_score(score: float) -> str:
    """Generate a human-readable explanation of a risk score."""
    if score <= 25:
        return f"Low risk ({score}/100): Minimal threat indicator, routine monitoring recommended."
    elif score <= 50:
        return f"Medium risk ({score}/100): Notable security event, investigate within normal SLA."
    elif score <= 75:
        return f"High risk ({score}/100): Significant threat indicator, prioritize investigation."
    else:
        return f"Critical risk ({score}/100): Severe threat indicator, immediate response required."
