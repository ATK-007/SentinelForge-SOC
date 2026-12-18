"""User and Entity Behavior Analytics (UEBA) API endpoints for SentinelForge.

Provides:
- POST /api/v1/ueba/baseline — create/update behavior baseline
- POST /api/v1/ueba/anomaly — detect anomaly for an entity/metric
- GET /api/v1/ueba/baseline/{entity_id}/{metric_type} — get baseline
- GET /api/v1/ueba/vulnerabilities — list vulnerability records
- POST /api/v1/ueba/vulnerabilities — add vulnerability record
- GET /api/v1/ueba/vulnerabilities/prioritize/{asset_id} — risk prioritization
- POST /api/v1/ueba/evidence/file-integrity — check file integrity
- GET /api/v1/ueba/evidence/file-integrity — list recent file changes
- POST /api/v1/ueba/applications/unauthorized — add unauthorized app
- GET /api/v1/ueba/applications/unauthorized — list unauthorized apps
- GET /api/v1/ueba/health — UEBA service health
"""

from typing import Optional, List

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.ueba.engine import (
    BehaviorBaselineEngine,
    VulnerabilityMonitor,
    FileIntegrityMonitor,
    UnauthorizedApplicationMonitor,
    behavior_baseline_engine,
    vulnerability_monitor,
    file_integrity_monitor,
    unauthorized_app_monitor,
    explain_anomaly,
)

router = APIRouter(prefix="/ueba", tags=["ueba"])


# ------------------------------------------------------------------
# Behavior baselines
# ------------------------------------------------------------------

@router.post(
    "/baseline",
    summary="Create or update behavior baseline",
)
async def create_baseline(
    entity_id: str,
    metric_type: str,
    value: float,
):
    """Add an observation and compute baseline for an entity metric."""
    behavior_baseline_engine.add_observation(entity_id, metric_type, value)
    baseline = behavior_baseline_engine.compute_baseline(entity_id, metric_type)

    if baseline is None:
        return {
            "entity_id": entity_id,
            "metric_type": metric_type,
            "status": "insufficient_data",
            "message": f"Not enough samples (minimum {behavior_baseline_engine.min_samples} required)",
        }

    return {
        "entity_id": baseline.entity_id,
        "metric_type": baseline.metric_type,
        "mean": baseline.mean,
        "std_dev": baseline.std_dev,
        "min_value": baseline.min_value,
        "max_value": baseline.max_value,
        "percentile_25": baseline.percentile_25,
        "percentile_50": baseline.percentile_50,
        "percentile_75": baseline.percentile_75,
        "percentile_95": baseline.percentile_95,
        "sample_count": baseline.sample_count,
        "last_updated": baseline.last_updated.isoformat(),
    }


@router.get(
    "/baseline/{entity_id}/{metric_type}",
    summary="Get behavior baseline",
)
async def get_baseline(
    entity_id: str,
    metric_type: str,
):
    """Get the behavior baseline for an entity metric."""
    key = f"{entity_id}:{metric_type}"
    baseline = behavior_baseline_engine._baselines.get(key)

    if baseline is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No baseline found for {entity_id}:{metric_type}",
        )

    return {
        "entity_id": baseline.entity_id,
        "metric_type": baseline.metric_type,
        "mean": baseline.mean,
        "std_dev": baseline.std_dev,
        "min_value": baseline.min_value,
        "max_value": baseline.max_value,
        "percentile_25": baseline.percentile_25,
        "percentile_50": baseline.percentile_50,
        "percentile_75": baseline.percentile_75,
        "percentile_95": baseline.percentile_95,
        "sample_count": baseline.sample_count,
        "learning_period_start": baseline.learning_period_start.isoformat(),
        "learning_period_end": baseline.learning_period_end.isoformat(),
        "last_updated": baseline.last_updated.isoformat(),
    }


# ------------------------------------------------------------------
# Anomaly detection
# ------------------------------------------------------------------

@router.post(
    "/anomaly",
    summary="Detect anomaly for an entity metric",
)
async def detect_anomaly(
    entity_id: str,
    metric_type: str,
    current_value: float,
):
    """Detect if a value is anomalous compared to baseline."""
    result = behavior_baseline_engine.detect_anomaly(
        entity_id, metric_type, current_value
    )

    if result is None:
        return {
            "entity_id": entity_id,
            "metric_type": metric_type,
            "is_anomaly": False,
            "message": "No baseline available for this entity/metric",
        }

    return {
        "entity_id": result.entity_id,
        "metric_type": result.metric_type,
        "current_value": result.current_value,
        "baseline_value": result.baseline_value,
        "z_score": result.z_score,
        "is_anomaly": result.is_anomaly,
        "anomaly_score": result.anomaly_score,
        "explanation": result.explanation,
        "timestamp": result.timestamp.isoformat(),
    }


# ------------------------------------------------------------------
# Vulnerability monitoring
# ------------------------------------------------------------------

@router.post(
    "/vulnerabilities",
    summary="Add vulnerability record",
)
async def add_vulnerability(
    asset_id: str,
    asset_hostname: str,
    vuln_id: str,
    title: str,
    severity: str,
    description: str,
    cvss_score: Optional[float] = Query(default=None, ge=0, le=10),
    is_simulated: bool = Query(default=True),
):
    """Add a vulnerability record to the monitor."""
    from datetime import datetime, timezone

    vuln = VulnerabilityRecord(
        asset_id=asset_id,
        asset_hostname=asset_hostname,
        vuln_id=vuln_id,
        title=title,
        severity=severity,
        cvss_score=cvss_score,
        description=description,
        first_detected=datetime.now(timezone.utc),
        last_detected=datetime.now(timezone.utc),
        is_remediated=False,
        source="manual",
        is_simulated=is_simulated,
    )

    vulnerability_monitor.add_vulnerability(vuln)
    return {
        "vuln_id": vuln.vuln_id,
        "title": vuln.title,
        "severity": vuln.severity,
        "asset_id": vuln.asset_id,
        "is_simulated": vuln.is_simulated,
        "added": True,
    }


@router.get(
    "/vulnerabilities",
    summary="List vulnerability records",
)
async def list_vulnerabilities(
    asset_id: Optional[str] = Query(default=None),
    min_severity: Optional[str] = Query(default=None),
):
    """List vulnerability records, optionally filtered by asset and severity."""
    vulns = vulnerability_monitor.get_vulnerabilities_for_asset(asset_id) if asset_id else list(vulnerability_monitor._vulnerabilities.values())

    if min_severity:
        severity_order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        min_level = severity_order.get(min_severity.lower(), 2)
        vulns = [
            v for v in vulns
            if severity_order.get(v.severity.lower(), 0) >= min_level
        ]

    return {
        "total": len(vulns),
        "vulnerabilities": [
            {
                "vuln_id": v.vuln_id,
                "title": v.title,
                "severity": v.severity,
                "cvss_score": v.cvss_score,
                "asset_id": v.asset_id,
                "asset_hostname": v.asset_hostname,
                "is_remediated": v.is_remediated,
                "is_simulated": v.is_simulated,
                "first_detected": v.first_detected.isoformat(),
                "last_detected": v.last_detected.isoformat(),
            }
            for v in vulns
        ],
    }


@router.get(
    "/vulnerabilities/prioritize/{asset_id}",
    summary="Get risk prioritization for an asset",
)
async def get_vulnerability_prioritization(
    asset_id: str,
):
    """Get risk prioritization for an asset based on vulnerabilities
    and asset criticality."""
    result = vulnerability_monitor.get_risk_prioritization(asset_id)
    return result


# ------------------------------------------------------------------
# File integrity monitoring
# ------------------------------------------------------------------

@router.post(
    "/evidence/file-integrity",
    summary="Check file integrity",
)
async def check_file_integrity(
    file_path: str,
    current_hash: Optional[str] = Query(default=None),
    criticality: str = Query(default="medium"),
):
    """Check file integrity against baseline."""
    result = file_integrity_monitor.check_file_integrity(file_path, current_hash)

    if result is None:
        return {
            "file_path": file_path,
            "integrity_verified": True,
            "message": "No baseline or no change detected",
        }

    return {
        "file_path": result["file_path"],
        "change_type": result["change_type"],
        "criticality": result["criticality"],
        "detected_at": result["detected_at"].isoformat(),
        "alert": True,
    }


@router.get(
    "/evidence/file-integrity",
    summary="List recent file integrity changes",
)
async def list_file_integrity_changes(
    hours: int = Query(default=24, ge=1, le=720),
):
    """List recent file integrity changes."""
    changes = file_integrity_monitor.get_recent_changes(hours)
    return {
        "total": len(changes),
        "changes": [
            {
                "file_path": c["file_path"],
                "change_type": c["change_type"],
                "criticality": c["criticality"],
                "detected_at": c["detected_at"].isoformat(),
            }
            for c in changes
        ],
    }


# ------------------------------------------------------------------
# Unauthorized applications
# ------------------------------------------------------------------

@router.post(
    "/applications/unauthorized",
    summary="Add unauthorized application",
)
async def add_unauthorized_application(
    app_name: str,
    asset_id: str,
    asset_hostname: str,
    app_version: Optional[str] = Query(default=None),
    install_path: Optional[str] = Query(default=None),
    risk_level: str = Query(default="medium"),
):
    """Add an unauthorized application record."""
    app = unauthorized_app_monitor.add_unauthorized_application(
        app_name=app_name,
        asset_id=asset_id,
        asset_hostname=asset_hostname,
        app_version=app_version,
        install_path=install_path,
        risk_level=risk_level,
    )
    return {
        "app_name": app.app_name,
        "asset_id": app.asset_id,
        "risk_level": app.risk_level,
        "first_detected": app.first_detected.isoformat(),
        "added": True,
    }


@router.get(
    "/applications/unauthorized",
    summary="List unauthorized applications",
)
async def list_unauthorized_applications(
    asset_id: Optional[str] = Query(default=None),
):
    """List unauthorized applications."""
    apps = unauthorized_app_monitor.get_unauthorized_applications(asset_id)
    return {
        "total": len(apps),
        "applications": [
            {
                "app_name": a.app_name,
                "asset_id": a.asset_id,
                "asset_hostname": a.asset_hostname,
                "risk_level": a.risk_level,
                "first_detected": a.first_detected.isoformat(),
                "last_detected": a.last_detected.isoformat(),
                "is_blocked": a.is_blocked,
            }
            for a in apps
        ],
    }


# ------------------------------------------------------------------
# Health and metrics
# ------------------------------------------------------------------

@router.get(
    "/health",
    summary="Get UEBA service health",
)
async def get_ueba_health():
    """Return UEBA service health status."""
    return {
        "service": "ueba",
        "status": "ok",
        "components": {
            "behavior_baseline_engine": "ok",
            "vulnerability_monitor": "ok",
            "file_integrity_monitor": "ok",
            "unauthorized_app_monitor": "ok",
        },
    }


@router.get(
    "/metrics",
    summary="Get UEBA metrics",
)
async def get_ueba_metrics():
    """Return UEBA metrics."""
    return {
        "baselines": len(behavior_baseline_engine._baselines),
        "vulnerabilities": len(vulnerability_monitor._vulnerabilities),
        "unauthorized_applications": len(unauthorized_app_monitor._applications),
        "monitored_files": len(file_integrity_monitor._monitored_files),
        "file_changes": len(file_integrity_monitor._file_changes),
    }
