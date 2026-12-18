"""User and Entity Behavior Analytics (UEBA) engine for SentinelForge.

Provides lightweight statistical behavioral analytics for detecting
anomalous user and entity behavior without using advanced machine learning.

Features:
- Statistical baselines for login activity, authentication failures,
  process execution frequency, network activity, and asset behavior
- Explainable anomaly detection using statistical methods (z-score,
  percentile, moving average)
- Configurable learning periods and minimum sample requirements
- Configurable anomaly thresholds
- Vulnerability monitoring integration
- File integrity monitoring
- Unauthorized application inventory
- Clear documentation of limitations (not advanced ML)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional
import uuid

from app.core.config import get_settings, Settings

settings = get_settings()


@dataclass
class BehaviorBaseline:
    """Statistical baseline for a behavioral metric."""
    entity_id: str
    metric_type: str  # login_frequency, auth_failures, process_exec, network_activity
    mean: float
    std_dev: float
    min_value: float
    max_value: float
    percentile_25: float
    percentile_50: float
    percentile_75: float
    percentile_95: float
    sample_count: int
    learning_period_start: datetime
    learning_period_end: datetime
    last_updated: datetime


@dataclass
class AnomalyResult:
    """Result of anomaly detection."""
    entity_id: str
    metric_type: str
    current_value: float
    baseline_value: float
    z_score: float
    is_anomaly: bool
    anomaly_score: float  # 0-100
    explanation: str
    timestamp: datetime


@dataclass
class VulnerabilityRecord:
    """Vulnerability record for an asset."""
    asset_id: str
    asset_hostname: str
    vuln_id: str
    title: str
    severity: str  # low, medium, high, critical
    cvss_score: Optional[float]
    description: str
    first_detected: datetime
    last_detected: datetime
    is_remediated: bool
    source: str  # wazuh, nessus, qualys, manual
    is_simulated: bool


@dataclass
class UnauthorizedApplication:
    """Unauthorized application inventory entry."""
    asset_id: str
    asset_hostname: str
    app_name: str
    app_version: Optional[str]
    install_path: Optional[str]
    first_detected: datetime
    last_detected: datetime
    is_blocked: bool
    risk_level: str  # low, medium, high, critical


class BehaviorBaselineEngine:
    """Statistical baseline engine for User and Entity Behavior Analytics.

    Uses simple statistical methods (mean, standard deviation, percentiles,
    z-scores) to establish baselines and detect anomalies. Does NOT use
    advanced machine learning - all methods are transparent and explainable.
    """

    def __init__(
        self,
        learning_period_days: int = 7,
        min_samples: int = 10,
        anomaly_threshold: float = 3.0,  # z-score threshold
    ):
        self.learning_period_days = learning_period_days
        self.min_samples = min_samples
        self.anomaly_threshold = anomaly_threshold
        self._baselines: dict[str, BehaviorBaseline] = {}
        self._raw_data: dict[str, list[float]] = {}

    def add_observation(
        self,
        entity_id: str,
        metric_type: str,
        value: float,
        timestamp: Optional[datetime] = None,
    ) -> None:
        """Add an observation for baseline computation."""
        key = f"{entity_id}:{metric_type}"
        if key not in self._raw_data:
            self._raw_data[key] = []
        self._raw_data[key].append(value)

    def compute_baseline(
        self,
        entity_id: str,
        metric_type: str,
    ) -> Optional[BehaviorBaseline]:
        """Compute statistical baseline from observed data."""
        key = f"{entity_id}:{metric_type}"
        values = self._raw_data.get(key, [])

        if len(values) < self.min_samples:
            return None

        values_sorted = sorted(values)
        n = len(values_sorted)
        mean = sum(values_sorted) / n
        variance = sum((v - mean) ** 2 for v in values_sorted) / n
        std_dev = variance ** 0.5

        percentiles = self._percentiles(values_sorted, [25, 50, 75, 95])

        now = datetime.now(timezone.utc)
        baseline = BehaviorBaseline(
            entity_id=entity_id,
            metric_type=metric_type,
            mean=round(mean, 4),
            std_dev=round(std_dev, 4),
            min_value=round(values_sorted[0], 4),
            max_value=round(values_sorted[-1], 4),
            percentile_25=percentiles[0],
            percentile_50=percentiles[1],
            percentile_75=percentiles[2],
            percentile_95=percentiles[3],
            sample_count=n,
            learning_period_start=now - timedelta(days=self.learning_period_days),
            learning_period_end=now,
            last_updated=now,
        )

        self._baselines[key] = baseline
        return baseline

    def _percentiles(
        self,
        sorted_values: list[float],
        percentiles: list[int],
    ) -> list[float]:
        """Compute percentile values from sorted data."""
        results = []
        n = len(sorted_values)
        for p in percentiles:
            rank = (p / 100) * (n - 1)
            lower = int(rank)
            upper = min(lower + 1, n - 1)
            fraction = rank - lower
            value = sorted_values[lower] + fraction * (sorted_values[upper] - sorted_values[lower])
            results.append(round(value, 4))
        return results

    def detect_anomaly(
        self,
        entity_id: str,
        metric_type: str,
        current_value: float,
    ) -> Optional[AnomalyResult]:
        """Detect if a value is anomalous compared to baseline."""
        key = f"{entity_id}:{metric_type}"
        baseline = self._baselines.get(key)

        if baseline is None:
            return None

        if baseline.std_dev == 0:
            z_score = 0.0
        else:
            z_score = abs((current_value - baseline.mean) / baseline.std_dev)

        is_anomaly = abs(z_score) >= self.anomaly_threshold

        # Compute anomaly score (0-100)
        anomaly_score = min(100, abs(z_score) / self.anomaly_threshold * 100)

        explanation = self._generate_explanation(
            entity_id, metric_type, current_value, baseline, z_score, is_anomaly
        )

        return AnomalyResult(
            entity_id=entity_id,
            metric_type=metric_type,
            current_value=current_value,
            baseline_value=baseline.mean,
            z_score=round(z_score, 4),
            is_anomaly=is_anomaly,
            anomaly_score=round(anomaly_score, 1),
            explanation=explanation,
            timestamp=datetime.now(timezone.utc),
        )

    def _generate_explanation(
        self,
        entity_id: str,
        metric_type: str,
        current_value: float,
        baseline: BehaviorBaseline,
        z_score: float,
        is_anomaly: bool,
    ) -> str:
        """Generate human-readable explanation of anomaly detection."""
        if not is_anomaly:
            return (
                f"{entity_id} {metric_type} value {current_value} is within "
                f"normal baseline (mean={baseline.mean}, std_dev={baseline.std_dev}). "
                f"Z-score: {z_score:.2f}."
            )

        direction = "above" if current_value > baseline.mean else "below"
        return (
            f"{entity_id} {metric_type} value {current_value} is {direction} normal "
            f"baseline (mean={baseline.mean}, std_dev={baseline.std_dev}). "
            f"Z-score: {z_score:.2f} exceeds threshold {self.anomaly_threshold}."
        )


class VulnerabilityMonitor:
    """Vulnerability monitoring and prioritization engine.

    Associates vulnerability severity, asset criticality, and exposure
    with incident prioritization. Does not perform active scanning -
    integrates with existing vulnerability management tools.
    """

    def __init__(self):
        self._vulnerabilities: dict[str, VulnerabilityRecord] = {}
        self._asset_criticality: dict[str, str] = {}  # asset_id -> criticality

    def add_vulnerability(self, vuln: VulnerabilityRecord) -> None:
        """Add or update a vulnerability record."""
        self._vulnerabilities[vuln.vuln_id] = vuln

    def get_vulnerabilities_for_asset(
        self,
        asset_id: str,
    ) -> list[VulnerabilityRecord]:
        """Get all vulnerabilities for an asset."""
        return [
            v for v in self._vulnerabilities.values()
            if v.asset_id == asset_id
        ]

    def get_critical_vulnerabilities(
        self,
        min_severity: str = "high",
    ) -> list[VulnerabilityRecord]:
        """Get vulnerabilities at or above a severity threshold."""
        severity_order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        min_level = severity_order.get(min_severity.lower(), 2)

        return [
            v for v in self._vulnerabilities.values()
            if severity_order.get(v.severity.lower(), 0) >= min_level
            and not v.is_remediated
        ]

    def set_asset_criticality(
        self,
        asset_id: str,
        criticality: str,
    ) -> None:
        """Set asset criticality level."""
        self._asset_criticality[asset_id] = criticality.lower()

    def get_risk_prioritization(
        self,
        asset_id: str,
    ) -> dict:
        """Get risk prioritization for an asset based on vulnerabilities
        and asset criticality.

        Combines vulnerability severity, asset criticality, and exposure
        to produce a prioritization score.
        """
        asset_criticality = self._asset_criticality.get(asset_id, "medium")
        vulns = self.get_vulnerabilities_for_asset(asset_id)

        if not vulns:
            return {
                "asset_id": asset_id,
                "asset_criticality": asset_criticality,
                "vulnerability_count": 0,
                "max_severity": "none",
                "prioritization_score": 0,
                "priority_level": "low",
                "recommendation": "No known vulnerabilities. Maintain standard monitoring.",
            }

        severity_order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        crit_order = {"low": 1, "medium": 2, "high": 3, "critical": 4}

        max_severity = max(
            vulns,
            key=lambda v: severity_order.get(v.severity.lower(), 0),
        ).severity

        # Calculate prioritization score
        sev_score = severity_order.get(max_severity.lower(), 1)
        crit_score = crit_order.get(asset_criticality, 2)
        vuln_count = len(vulns)

        # Weighted score: 40% severity, 40% criticality, 20% count
        prioritization_score = round(
            (sev_score / 4) * 40 +
            (crit_score / 4) * 40 +
            (min(vuln_count, 10) / 10) * 20,
            1,
        )

        if prioritization_score >= 75:
            priority_level = "critical"
        elif prioritization_score >= 50:
            priority_level = "high"
        elif prioritization_score >= 25:
            priority_level = "medium"
        else:
            priority_level = "low"

        return {
            "asset_id": asset_id,
            "asset_criticality": asset_criticality,
            "vulnerability_count": vuln_count,
            "max_severity": max_severity,
            "prioritization_score": prioritization_score,
            "priority_level": priority_level,
            "recommendation": self._prioritization_recommendation(
                prioritization_score, max_severity, asset_criticality
            ),
        }

    def _prioritization_recommendation(
        self,
        score: float,
        severity: str,
        criticality: str,
    ) -> str:
        """Generate prioritization recommendation."""
        if score >= 75:
            return (
                f"Critical risk: {severity} vulnerability on {criticality} "
                f"asset. Immediate remediation recommended."
            )
        elif score >= 50:
            return (
                f"High risk: {severity} vulnerability on {criticality} "
                f"asset. Schedule remediation within 7 days."
            )
        elif score >= 25:
            return (
                f"Medium risk: {severity} vulnerability on {criticality} "
                f"asset. Schedule remediation within 30 days."
            )
        else:
            return (
                f"Low risk: {severity} vulnerability on {criticality} "
                f"asset. Address during next maintenance window."
            )


class FileIntegrityMonitor:
    """File integrity monitoring for critical system files.

    Tracks file changes and alerts on unauthorized modifications.
    """

    def __init__(self):
        self._monitored_files: dict[str, dict] = {}
        self._file_changes: list[dict] = []

    def add_monitored_file(
        self,
        file_path: str,
        expected_hash: Optional[str] = None,
        criticality: str = "medium",
    ) -> None:
        """Add a file to integrity monitoring."""
        self._monitored_files[file_path] = {
            "expected_hash": expected_hash,
            "criticality": criticality,
            "added_at": datetime.now(timezone.utc),
        }

    def check_file_integrity(
        self,
        file_path: str,
        current_hash: Optional[str],
    ) -> Optional[dict]:
        """Check if a file has been modified."""
        if file_path not in self._monitored_files:
            return None

        monitored = self._monitored_files[file_path]
        expected_hash = monitored.get("expected_hash")

        if expected_hash and current_hash and expected_hash != current_hash:
            change_record = {
                "file_path": file_path,
                "change_type": "modified",
                "previous_hash": expected_hash,
                "current_hash": current_hash,
                "criticality": monitored["criticality"],
                "detected_at": datetime.now(timezone.utc),
            }
            self._file_changes.append(change_record)
            return change_record

        return None

    def get_recent_changes(
        self,
        hours: int = 24,
    ) -> list[dict]:
        """Get recent file integrity changes."""
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        return [
            c for c in self._file_changes
            if c["detected_at"] >= cutoff
        ]


class UnauthorizedApplicationMonitor:
    """Unauthorized application inventory and monitoring.

    Tracks unauthorized applications installed on endpoints.
    """

    def __init__(self):
        self._applications: dict[str, UnauthorizedApplication] = {}
        self._authorized_apps: set[str] = set()

    def add_authorized_application(self, app_name: str) -> None:
        """Add an application to the authorized list."""
        self._authorized_apps.add(app_name.lower())

    def add_unauthorized_application(
        self,
        app_name: str,
        asset_id: str,
        asset_hostname: str,
        app_version: Optional[str] = None,
        install_path: Optional[str] = None,
        risk_level: str = "medium",
    ) -> UnauthorizedApplication:
        """Add an unauthorized application record."""
        app = UnauthorizedApplication(
            asset_id=asset_id,
            asset_hostname=asset_hostname,
            app_name=app_name,
            app_version=app_version,
            install_path=install_path,
            first_detected=datetime.now(timezone.utc),
            last_detected=datetime.now(timezone.utc),
            is_blocked=False,
            risk_level=risk_level,
        )
        self._applications[app_name.lower()] = app
        return app

    def get_unauthorized_applications(
        self,
        asset_id: Optional[str] = None,
    ) -> list[UnauthorizedApplication]:
        """Get unauthorized applications, optionally filtered by asset."""
        apps = list(self._applications.values())
        if asset_id:
            apps = [a for a in apps if a.asset_id == asset_id]
        return apps

    def is_authorized(self, app_name: str) -> bool:
        """Check if an application is authorized."""
        return app_name.lower() in self._authorized_apps


# Global instances
behavior_baseline_engine = BehaviorBaselineEngine()
vulnerability_monitor = VulnerabilityMonitor()
file_integrity_monitor = FileIntegrityMonitor()
unauthorized_app_monitor = UnauthorizedApplicationMonitor()


def explain_anomaly(
    entity_id: str,
    metric_type: str,
    current_value: float,
    baseline: BehaviorBaseline,
    z_score: float,
    is_anomaly: bool,
) -> str:
    """Generate human-readable explanation of anomaly detection."""
    if not is_anomaly:
        return (
            f"{entity_id} {metric_type} value {current_value} is within "
            f"normal baseline (mean={baseline.mean}, std_dev={baseline.std_dev}). "
            f"Z-score: {z_score:.2f}."
        )

    direction = "above" if current_value > baseline.mean else "below"
    return (
        f"{entity_id} {metric_type} value {current_value} is {direction} normal "
        f"baseline (mean={baseline.mean}, std_dev={baseline.std_dev}). "
        f"Z-score: {z_score:.2f} exceeds threshold "
        f"{3.0}."
    )
