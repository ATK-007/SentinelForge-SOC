"""User and Entity Behavior Analytics (UEBA) engine for SentinelForge.

Provides lightweight statistical baselines for:
- Login activity patterns
- Authentication failure patterns
- Process execution frequency
- Network activity patterns
- Asset behavior patterns

Implements explainable anomaly detection with learning periods and
configurable thresholds. Not advanced machine learning - statistical
baselines with explainable anomaly detection.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from collections import defaultdict
import statistics
import math


@dataclass
class BehaviorBaseline:
    """Statistical baseline for entity behavior."""

    entity_id: str
    entity_type: str  # user, asset, process, network
    metric_type: str  # login_count, auth_failures, process_count, etc.
    mean: float
    std_dev: float
    min_val: float
    max_val: float
    sample_count: int
    last_updated: datetime
    learning_period_days: int = 7
    is_learned: bool = False  # True after sufficient samples


@dataclass
class AnomalyResult:
    """Anomaly detection result."""

    entity_id: str
    entity_type: str
    metric_type: str
    anomaly_score: float  # 0-100
    is_anomaly: bool
    confidence: float  # 0-100
    explanation: str
    current_value: float
    baseline_value: float
    deviation_factor: float  # How many standard deviations


class BehaviorBaselineStore:
    """In-memory storage for behavior baselines."""

    def __init__(self):
        self._baselines: Dict[str, BehaviorBaseline] = {}

    def get_or_create(
        self,
        entity_id: str,
        entity_type: str,
        metric_type: str,
    ) -> BehaviorBaseline:
        """Get or create a behavior baseline."""
        key = f"{entity_type}:{entity_id}:{metric_type}"
        if key not in self._baselines:
            self._baselines[key] = BehaviorBaseline(
                entity_id=entity_id,
                entity_type=entity_type,
                metric_type=metric_type,
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
            )
        return self._baselines[key]

    def get(self, entity_id: str, entity_type: str, metric_type: str) -> Optional[BehaviorBaseline]:
        """Get a behavior baseline."""
        key = f"{entity_type}:{entity_id}:{metric_type}"
        return self._baselines.get(key)

    def update(
        self,
        entity_id: str,
        entity_type: str,
        metric_type: str,
        value: float,
    ) -> BehaviorBaseline:
        """Update a baseline with a new observation."""
        baseline = self.get_or_create(entity_id, entity_type, metric_type)

        # Update running statistics using Welford's online algorithm
        baseline.sample_count += 1
        n = baseline.sample_count
        delta = value - baseline.mean
        baseline.mean += delta / n
        delta2 = value - baseline.mean
        baseline.m2 += delta * delta2

        if n > 1:
            baseline.std_dev = (baseline.m2 / (n - 1)) ** 0.5
        else:
            baseline.std_dev = 0.0

        baseline.min_val = min(baseline.min_val, value) if baseline.sample_count > 1 else value
        baseline.max_val = max(baseline.max_val, value) if baseline.sample_count > 1 else value
        baseline.updated_at = datetime.now(timezone.utc)

        # Mark as learned after sufficient samples (minimum 7 days or 30 samples)
        if baseline.sample_count >= 30:
            baseline.is_learned = True

        return baseline


class BehavioralAnalyticsEngine:
    """Lightweight behavioral analytics engine.

    Implements explainable anomaly detection using statistical baselines.
    Not advanced machine learning - statistical baselines with explainable
    anomaly detection.
    """

    def __init__(self):
        self.store = BehaviorBaselineStore()
        self.anomaly_threshold = 3.0  # Standard deviations for anomaly
        self.min_sample_count = 10  # Minimum samples before anomaly detection

    def record_event(
        self,
        entity_id: str,
        entity_type: str,
        metric_type: str,
        value: float,
    ) -> BehaviorBaseline:
        """Record an event observation and update baselines."""
        return self.store.update(entity_id, entity_type, metric_type, value)

    def detect_anomaly(
        self,
        entity_id: str,
        entity_type: str,
        metric_type: str,
        current_value: float,
    ) -> AnomalyResult:
        """Detect if an event is anomalous based on baselines."""
        baseline = self.store.get(entity_id, entity_type, metric_type)

        if baseline is None or not baseline.is_learned:
            return AnomalyResult(
                entity_id=entity_id,
                entity_type=entity_type,
                metric_type=metric_type,
                anomaly_score=0.0,
                is_anomaly=False,
                confidence=0.0,
                explanation="Insufficient baseline data for anomaly detection",
                current_value=current_value,
                baseline_value=0.0,
                deviation_factor=0.0,
            )

        # Calculate z-score
        if baseline.std_dev == 0:
            deviation_factor = 0.0
        else:
            deviation_factor = abs(current_value - baseline.mean) / baseline.std_dev

        # Calculate anomaly score (0-100)
        anomaly_score = min(100, deviation_factor * 20)  # Scale to 0-100

        is_anomaly = deviation_factor >= self.anomaly_threshold
        confidence = min(100, deviation_factor * 25)

        explanation = self._explain_anomaly(
            entity_type, metric_type, current_value,
            baseline.mean, baseline.std_dev, deviation_factor, anomaly_score
        )

        return AnomalyResult(
            entity_id=entity_id,
            entity_type=entity_type,
            metric_type=metric_type,
            anomaly_score=anomaly_score,
            is_anomaly=is_anomaly,
            confidence=confidence,
            explanation=explanation,
            current_value=current_value,
            baseline_value=baseline.mean,
            deviation_factor=deviation_factor,
        )

    def _explain_anomaly(
        self,
        entity_type: str,
        metric_type: str,
        current_value: float,
        baseline_mean: float,
        baseline_std: float,
        deviation_factor: float,
        anomaly_score: float,
    ) -> str:
        """Explain anomaly detection result."""
        if deviation_factor < 1.0:
            return f"Normal behavior: {metric_type} value {current_value:.1f} is within normal range (baseline: {baseline_mean:.1f})"
        elif deviation_factor < 2.0:
            return f"Mild anomaly: {metric_type} value {current_value:.1f} is {deviation_factor:.1f} std dev above baseline ({baseline_mean:.1f})"
        elif deviation_factor < 3.0:
            return f"Moderate anomaly: {metric_type} value {current_value:.1f} is {deviation_factor:.1f} std dev above baseline ({baseline_mean:.1f})"
        else:
            return f"Severe anomaly: {metric_type} value {current_value:.1f} is {deviation_factor:.1f} std dev above baseline ({baseline_mean:.1f})"

    def analyze_entity(
        self,
        entity_id: str,
        entity_type: str,
        metrics: Dict[str, float],
    ) -> List[AnomalyResult]:
        """Analyze all metrics for an entity and return anomalies."""
        results = []
        for metric_type, value in metrics.items():
            result = self.detect_anomaly(entity_id, entity_type, metric_type, value)
            if result.is_anomaly:
                results.append(result)
        return results


# Singleton instance
behavioral_analytics_engine = BehavioralAnalyticsEngine()