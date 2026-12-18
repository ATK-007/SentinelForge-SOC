"""Risk scoring and correlation API endpoints for SentinelForge.

Provides:
- POST /api/v1/risk/score — calculate risk score for an event/alert
- POST /api/v1/risk/score/batch — batch risk scoring
- POST /api/v1/risk/correlate — correlate events
- POST /api/v1/risk/correlate/alerts — group alerts by correlation
- POST /api/v1/risk/correlate/suppress-duplicates — suppress duplicate alerts
- GET /api/v1/risk/config — get current scoring configuration
- PUT /api/v1/risk/config — update scoring weights and thresholds
- GET /api/v1/risk/explain/{score} — explain a risk score
"""

from typing import Optional, List

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.risk_scoring.engine import (
    risk_engine,
    event_correlator,
    explain_risk_score,
    RiskScoringEngine,
    EventCorrelator,
    RiskScore,
    DEFAULT_WEIGHTS,
    DEFAULT_THRESHOLDS,
)

router = APIRouter(prefix="/risk", tags=["risk_scoring"])


# ------------------------------------------------------------------
# Risk scoring
# ------------------------------------------------------------------

@router.post(
    "/score",
    summary="Calculate risk score for an event",
)
async def calculate_risk_score(
    detection_severity: str = Query(..., description="Detection severity (informational, low, medium, high, critical)"),
    ti_confidence: Optional[int] = Query(default=None, ge=0, le=100, description="Threat intelligence confidence (0-100)"),
    asset_criticality: str = Query(default="medium", description="Asset criticality (low, medium, high, critical)"),
    behavioral_anomaly: Optional[int] = Query(default=None, ge=0, le=100, description="Behavioral anomaly score (0-100)"),
    correlated_evidence: Optional[int] = Query(default=None, ge=0, le=100, description="Correlated evidence score (0-100)"),
):
    """Calculate a dynamic risk score between 0 and 100.

    Uses configurable weights:
    - Detection severity: 30%
    - Threat intelligence confidence: 25%
    - Asset criticality: 20%
    - Behavioral anomaly: 15%
    - Correlated evidence: 10%
    """
    result = risk_engine.calculate_risk_score(
        detection_severity=detection_severity,
        ti_confidence=ti_confidence,
        asset_criticality=asset_criticality,
        behavioral_anomaly=behavioral_anomaly,
        correlated_evidence=correlated_evidence,
    )

    return {
        "score": result.score,
        "level": result.level,
        "explanation": result.explanation,
        "inputs": result.inputs,
        "weights": result.weights,
        "timestamp": result.timestamp.isoformat(),
        "human_readable": explain_risk_score(result.score),
    }


@router.post(
    "/score/batch",
    summary="Calculate risk scores for multiple events",
)
async def calculate_risk_scores_batch(
    events: List[dict],
):
    """Calculate risk scores for a batch of events.

    Each event should contain detection_severity and optional ti_confidence,
    asset_criticality, behavioral_anomaly, correlated_evidence fields.
    """
    if not events:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No events provided",
        )

    if len(events) > 1000:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Batch size exceeds maximum of 1000 events",
        )

    results = []
    for event in events:
        result = risk_engine.calculate_risk_score(
            detection_severity=event.get("detection_severity", "medium"),
            ti_confidence=event.get("ti_confidence"),
            asset_criticality=event.get("asset_criticality", "medium"),
            behavioral_anomaly=event.get("behavioral_anomaly"),
            correlated_evidence=event.get("correlated_evidence"),
        )
        results.append({
            "event_id": event.get("event_id"),
            "score": result.score,
            "level": result.level,
            "explanation": result.explanation,
        })

    return {
        "total": len(results),
        "results": results,
    }


# ------------------------------------------------------------------
# Event correlation
# ------------------------------------------------------------------

@router.post(
    "/correlate",
    summary="Correlate security events",
)
async def correlate_events(
    events: List[dict],
    time_window_minutes: Optional[int] = Query(default=None, ge=1, le=1440, description="Correlation window in minutes"),
):
    """Correlate security events based on shared assets, users, indicators,
    timestamps, and detection context.

    Returns correlation results with grouped events and confidence scores.
    """
    if not events:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No events provided",
        )

    if len(events) > 10000:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Batch size exceeds maximum of 10000 events",
        )

    results = event_correlator.correlate_events(events, time_window_minutes)

    return {
        "total_correlations": len(results),
        "correlations": [
            {
                "correlation_id": r.correlation_id,
                "correlated_events": r.correlated_events,
                "correlation_type": r.correlation_type,
                "confidence": r.confidence,
                "evidence": r.evidence,
            }
            for r in results
        ],
    }


@router.post(
    "/correlate/alerts",
    summary="Group alerts by correlation",
)
async def group_alerts_by_correlation(
    alerts: List[dict],
    correlation_results: List[dict],
):
    """Group alerts based on correlation results.

    Takes correlated events and groups alerts accordingly, returning
    alert groups with primary alert assignments.
    """
    if not alerts:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No alerts provided",
        )

    # Convert correlation results dicts to CorrelationResult objects
    from app.risk_scoring.engine import CorrelationResult

    corr_results = []
    for cr in correlation_results:
        corr_results.append(CorrelationResult(
            correlation_id=cr.get("correlation_id", ""),
            correlated_events=cr.get("correlated_events", []),
            correlation_type=cr.get("correlation_type", "shared_indicator"),
            confidence=cr.get("confidence", 50.0),
            evidence=cr.get("evidence", {}),
        ))

    groups = event_correlator.group_alerts(alerts, corr_results)

    return {
        "total_groups": len(groups),
        "groups": [
            {
                "group_id": g.group_id,
                "alert_ids": g.alert_ids,
                "primary_alert_id": g.primary_alert_id,
                "correlation_type": g.correlation_type,
                "confidence": g.confidence,
                "created_at": g.created_at.isoformat(),
            }
            for g in groups
        ],
    }


@router.post(
    "/correlate/suppress-duplicates",
    summary="Suppress duplicate alerts",
)
async def suppress_duplicate_alerts(
    alerts: List[dict],
    time_window_minutes: Optional[int] = Query(default=None, ge=1, le=1440, description="Time window in minutes"),
):
    """Suppress duplicate alerts within a configurable time window.

    Duplicate detection is based on source, event type, source IP, destination IP,
    and source user. Alerts with identical attributes within the time window
    are considered duplicates.
    """
    if not alerts:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No alerts provided",
        )

    unique_alerts = event_correlator.suppress_duplicates(alerts, time_window_minutes)

    return {
        "total_original": len(alerts),
        "total_unique": len(unique_alerts),
        "duplicates_suppressed": len(alerts) - len(unique_alerts),
        "alerts": unique_alerts,
    }


# ------------------------------------------------------------------
# Configuration
# ------------------------------------------------------------------

@router.get(
    "/config",
    summary="Get risk scoring configuration",
)
async def get_risk_config():
    """Get current risk scoring weights and thresholds."""
    return {
        "weights": risk_engine.weights.copy(),
        "thresholds": risk_engine.thresholds.copy(),
        "weight_descriptions": {
            "detection_severity": "Severity of the detection rule that fired",
            "ti_confidence": "Confidence from threat intelligence sources",
            "asset_criticality": "Criticality of the affected asset",
            "behavioral_anomaly": "Behavioral anomaly score from UEBA",
            "correlated_evidence": "Amount of correlated evidence",
        },
    }


@router.put(
    "/config",
    summary="Update risk scoring configuration",
)
async def update_risk_config(
    weights: Optional[dict] = None,
    thresholds: Optional[dict] = None,
):
    """Update risk scoring weights and thresholds.

    Weights must sum to 1.0. Thresholds define score boundaries for
    risk levels (low, medium, high, critical).
    """
    if weights:
        risk_engine.update_weights(weights)

    if thresholds:
        risk_engine.update_thresholds(thresholds)

    return {
        "weights": risk_engine.weights.copy(),
        "thresholds": risk_engine.thresholds.copy(),
        "message": "Configuration updated successfully",
    }


# ------------------------------------------------------------------
# Explain score
# ------------------------------------------------------------------

@router.get(
    "/explain/{score}",
    summary="Explain a risk score",
)
async def explain_score(
    score: float,
):
    """Get a human-readable explanation of a risk score."""
    return {
        "score": score,
        "level": risk_engine._score_to_level(score),
        "explanation": explain_risk_score(score),
    }


# ------------------------------------------------------------------
# Score boundaries
# ------------------------------------------------------------------

@router.get(
    "/boundaries",
    summary="Get risk score boundaries",
)
async def get_score_boundaries():
    """Get the boundaries for each risk level."""
    thresholds = risk_engine.thresholds
    return {
        "boundaries": {
            "low": {"min": 0, "max": thresholds["low"], "label": "Low"},
            "medium": {"min": thresholds["low"] + 1, "max": thresholds["medium"], "label": "Medium"},
            "high": {"min": thresholds["medium"] + 1, "max": thresholds["high"], "label": "High"},
            "critical": {"min": thresholds["high"] + 1, "max": 100, "label": "Critical"},
        },
    }
