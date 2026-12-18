"""Detection engineering API endpoints for SentinelForge.

Provides:
- GET /api/v1/detection/rules — list detection rules
- GET /api/v1/detection/rules/{rule_id} — get specific rule
- POST /api/v1/detection/rules — create a detection rule
- PATCH /api/v1/detection/rules/{rule_id} — update a detection rule
- DELETE /api/v1/detection/rules/{rule_id} — delete a detection rule
- POST /api/v1/detection/rules/{rule_id}/enable — enable a rule
- POST /api/v1/detection/rules/{rule_id}/disable — disable a rule
- POST /api/v1/detection/evaluate — evaluate a rule against events
- GET /api/v1/detection/executions — rule execution history
- GET /api/v1/detection/coverage — MITRE ATT&CK coverage matrix
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.detection.engine import detection_engine, DetectionResult, DetectionContext
from app.models.base import DetectionRule
from app.schemas import (
    DetectionRuleCreate, DetectionRuleUpdate, DetectionRuleResponse,
    DetectionExecutionResponse,
)

router = APIRouter(prefix="/detection", tags=["detection"])


# ------------------------------------------------------------------
# Rule management
# ------------------------------------------------------------------

@router.get(
    "/rules",
    summary="List detection rules",
)
async def list_detection_rules(
    enabled_only: bool = Query(default=False),
    rule_type: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    db: AsyncSession = Depends(get_db),
):
    """List all detection rules with optional filtering."""
    rules = detection_engine.list_rules(enabled_only=enabled_only)

    # Apply additional filters
    if rule_type:
        rules = [r for r in rules if r.rule_type == rule_type]
    if severity:
        rules = [r for r in rules if r.severity == severity]

    return {
        "rules": [
            {
                "rule_id": r.rule_id,
                "name": r.name,
                "description": r.description,
                "rule_type": r.rule_type,
                "severity": r.severity,
                "is_enabled": r.is_enabled,
                "is_validated": r.is_validated,
                "mitre_technique_id": r.mitre_technique_id,
                "mitre_tactic": r.mitre_tactic,
                "version": r.version,
            }
            for r in rules
        ],
        "total": len(rules),
    }


@router.get(
    "/rules/{rule_id}",
    summary="Get detection rule by ID",
)
async def get_detection_rule(rule_id: str):
    """Get a specific detection rule."""
    rule = detection_engine.get_rule(rule_id)
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detection rule '{rule_id}' not found",
        )
    return {
        "rule_id": rule.rule_id,
        "name": rule.name,
        "description": rule.description,
        "rule_type": rule.rule_type,
        "query": rule.query,
        "severity": rule.severity,
        "required_telemetry": rule.required_telemetry,
        "mitre_technique_id": rule.mitre_technique_id,
        "mitre_tactic": rule.mitre_tactic,
        "investigation_guidance": rule.investigation_guidance,
        "false_positive_notes": rule.false_positive_notes,
        "is_enabled": rule.is_enabled,
        "is_validated": rule.is_validated,
        "version": rule.version,
    }


@router.post(
    "/rules",
    summary="Create a detection rule",
    status_code=status.HTTP_201_CREATED,
)
async def create_detection_rule(rule_in: DetectionRuleCreate, db: AsyncSession = Depends(get_db)):
    """Create a new detection rule."""
    # Check for duplicate rule_id
    if detection_engine.get_rule(rule_in.rule_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Detection rule '{rule_in.rule_id}' already exists",
        )

    rule = DetectionRule(
        rule_id=rule_in.rule_id,
        name=rule_in.name,
        description=rule_in.description,
        rule_type=rule_in.rule_type,
        query=rule_in.query,
        severity=rule_in.severity,
        mitre_technique_id=rule_in.mitre_technique_id,
        mitre_tactic=rule_in.mitre_tactic,
        required_telemetry=rule_in.required_telemetry,
        is_enabled=rule_in.is_enabled,
        version=rule_in.version,
        investigation_guidance=rule_in.investigation_guidance,
        false_positive_notes=rule_in.false_positive_notes,
        is_validated=rule_in.is_validated,
    )

    detection_engine.register_rule(rule)

    return {
        "rule_id": rule.rule_id,
        "name": rule.name,
        "created": True,
    }


@router.patch(
    "/rules/{rule_id}",
    summary="Update a detection rule",
)
async def update_detection_rule(
    rule_id: str,
    rule_in: DetectionRuleUpdate,
    db: AsyncSession = Depends(get_db),
):
    """Update an existing detection rule."""
    rule = detection_engine.get_rule(rule_id)
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detection rule '{rule_id}' not found",
        )

    # Update fields
    update_data = rule_in.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(rule, field, value)

    return {
        "rule_id": rule.rule_id,
        "name": rule.name,
        "updated": True,
    }


@router.delete(
    "/rules/{rule_id}",
    summary="Delete a detection rule",
)
async def delete_detection_rule(rule_id: str):
    """Delete a detection rule."""
    rule = detection_engine.get_rule(rule_id)
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detection rule '{rule_id}' not found",
        )

    del detection_engine._rules[rule_id]
    return {"rule_id": rule_id, "deleted": True}


@router.post(
    "/rules/{rule_id}/enable",
    summary="Enable a detection rule",
)
async def enable_detection_rule(rule_id: str):
    """Enable a detection rule."""
    if not detection_engine.enable_rule(rule_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detection rule '{rule_id}' not found",
        )
    return {"rule_id": rule_id, "enabled": True}


@router.post(
    "/rules/{rule_id}/disable",
    summary="Disable a detection rule",
)
async def disable_detection_rule(rule_id: str):
    """Disable a detection rule."""
    if not detection_engine.disable_rule(rule_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detection rule '{rule_id}' not found",
        )
    return {"rule_id": rule_id, "enabled": False}


# ------------------------------------------------------------------
# Rule evaluation
# ------------------------------------------------------------------

@router.post(
    "/evaluate",
    summary="Evaluate a detection rule against events",
)
async def evaluate_detection_rule(
    rule_id: str,
    event_ids: Optional[list[str]] = Query(default=None),
    db: AsyncSession = Depends(get_db),
):
    """Evaluate a detection rule against stored security events."""
    rule = detection_engine.get_rule(rule_id)
    if not rule:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detection rule '{rule_id}' not found",
        )

    # Query events from database
    from sqlalchemy import select
    from app.models.base import SecurityEvent

    query = select(SecurityEvent)
    if event_ids:
        query = query.where(SecurityEvent.event_id.in_(event_ids))

    result = await db.execute(query)
    events = result.scalars().all()

    # Build detection context
    context = DetectionContext(
        events=events,
        time_window_minutes=60,
        lookback_minutes=1440,
    )

    # Evaluate rule
    detection_result = detection_engine.evaluate_rule(rule, context)

    return {
        "rule_id": detection_result.rule_id,
        "rule_name": detection_result.rule_name,
        "matched": detection_result.matched,
        "match_count": detection_result.match_count,
        "risk_score": detection_result.risk_score,
        "explanation": detection_result.explanation,
        "mitre_techniques": detection_result.mitre_techniques,
        "execution_time_ms": detection_result.execution_time_ms,
        "matched_events": detection_result.matched_events[:10],  # Limit to 10 for response
    }


# ------------------------------------------------------------------
# Execution history
# ------------------------------------------------------------------

@router.get(
    "/executions",
    summary="Get detection rule execution history",
)
async def list_detection_executions(
    rule_id: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=1000),
    db: AsyncSession = Depends(get_db),
):
    """Get detection rule execution history."""
    from sqlalchemy import select, desc
    from app.models.base import DetectionExecution

    query = select(DetectionExecution)
    if rule_id:
        query = query.where(DetectionExecution.rule_id == rule_id)

    query = query.order_by(desc(DetectionExecution.executed_at)).limit(limit)

    result = await db.execute(query)
    executions = result.scalars().all()

    return {
        "executions": [
            {
                "execution_id": str(e.id),
                "rule_id": str(e.rule_id),
                "executed_at": e.executed_at.isoformat(),
                "events_matched": e.events_matched,
                "alerts_generated": e.alerts_generated,
                "status": e.status,
                "error_message": e.error_message,
            }
            for e in executions
        ],
        "total": len(executions),
    }


# ------------------------------------------------------------------
# MITRE ATT&CK coverage
# ------------------------------------------------------------------

@router.get(
    "/coverage",
    summary="Get MITRE ATT&CK coverage matrix",
)
async def get_mitre_coverage(db: AsyncSession = Depends(get_db)):
    """Get MITRE ATT&CK coverage matrix showing detection coverage by technique."""
    from sqlalchemy import select, func
    from app.models.base import MITRETechnique

    # Get all MITRE techniques
    result = await db.execute(select(MITRETechnique))
    techniques = result.scalars().all()

    # Count validated detections per technique
    coverage = []
    for technique in techniques:
        validated_count = 0
        for rule in detection_engine.list_rules():
            if rule.mitre_technique_id == technique.technique_id and rule.is_validated:
                validated_count += 1

        coverage.append({
            "technique_id": technique.technique_id,
            "technique_name": technique.name,
            "tactic": technique.tactic,
            "detection_count": validated_count,
            "is_covered": validated_count > 0,
        })

    total_techniques = len(coverage)
    covered_techniques = sum(1 for c in coverage if c["is_covered"])
    coverage_pct = round((covered_techniques / total_techniques * 100), 1) if total_techniques > 0 else 0

    return {
        "total_techniques": total_techniques,
        "covered_techniques": covered_techniques,
        "coverage_percentage": coverage_pct,
        "techniques": coverage,
    }
