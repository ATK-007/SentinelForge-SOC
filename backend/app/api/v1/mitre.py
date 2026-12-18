"""MITRE ATT&CK API endpoints for SentinelForge.

Provides:
- GET /api/v1/mitre/techniques — list all techniques
- GET /api/v1/mitre/techniques/{technique_id} — get technique details
- GET /api/v1/mitre/techniques/{technique_id}/detections — detection rules for technique
- GET /api/v1/mitre/techniques/{technique_id}/alerts — alerts for technique
- GET /api/v1/mitre/techniques/{technique_id}/incidents — incidents for technique
- GET /api/v1/mitre/coverage — coverage matrix
- GET /api/v1/mitre/navigator — ATT&CK Navigator export
- POST /api/v1/mitre/import — import ATT&CK dataset from file
- POST /api/v1/mitre/sync — sync database to mapper
- GET /api/v1/mitre/validate — validate all mappings
- POST /api/v1/mitre/rules/{rule_id}/technique/{technique_id} — map rule to technique
- DELETE /api/v1/mitre/rules/{rule_id}/technique/{technique_id} — unmap rule from technique
- POST /api/v1/mitre/alerts/{alert_id}/technique/{technique_id} — map alert to technique
- POST /api/v1/mitre/incidents/{incident_id}/technique/{technique_id} — map incident to technique
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status, UploadFile, File
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.intelligence.mitre import (
    mitre_dataset,
    mitre_mapper,
    MITREAttackDataset,
    MITREAttackMapper,
    import_mitre_dataset_from_db,
    sync_detection_rules_to_mapper,
    sync_alerts_to_mapper,
    sync_incidents_to_mapper,
)

router = APIRouter(prefix="/mitre", tags=["mitre"])


# ------------------------------------------------------------------
# Technique management
# ------------------------------------------------------------------

@router.get(
    "/techniques",
    summary="List all MITRE ATT&CK techniques",
)
async def list_techniques():
    """List all imported MITRE ATT&CK techniques."""
    techniques = mitre_dataset.get_all_techniques()
    return {
        "total": len(techniques),
        "techniques": [
            {
                "technique_id": t["technique_id"],
                "name": t["name"],
                "tactic": t["tactics"][0] if t.get("tactics") else "",
                "is_subtechnique": t.get("is_subtechnique", False),
                "version": t.get("version"),
            }
            for t in techniques
        ],
    }


@router.get(
    "/techniques/{technique_id}",
    summary="Get MITRE ATT&CK technique details",
)
async def get_technique(technique_id: str):
    """Get detailed information about a specific MITRE ATT&CK technique."""
    technique = mitre_dataset.get_technique(technique_id)
    if not technique:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"MITRE ATT&CK technique '{technique_id}' not found",
        )
    return technique


@router.get(
    "/techniques/{technique_id}/detections",
    summary="Get detection rules for a technique",
)
async def get_technique_detections(technique_id: str):
    """Get detection rules mapped to a MITRE ATT&CK technique."""
    if not mitre_dataset.validate_technique_id(technique_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"MITRE ATT&CK technique '{technique_id}' not found",
        )

    rule_ids = mitre_mapper.get_rules_for_technique(technique_id)
    from app.detection.engine import detection_engine

    rules = []
    for rid in rule_ids:
        rule = detection_engine.get_rule(rid)
        if rule:
            rules.append({
                "rule_id": rule.rule_id,
                "name": rule.name,
                "description": rule.description,
                "severity": rule.severity,
                "is_enabled": rule.is_enabled,
                "is_validated": rule.is_validated,
            })

    return {
        "technique_id": technique_id,
        "detection_rules": rules,
        "total": len(rules),
    }


@router.get(
    "/techniques/{technique_id}/alerts",
    summary="Get security alerts for a technique",
)
async def get_technique_alerts(technique_id: str):
    """Get security alerts mapped to a MITRE ATT&CK technique."""
    if not mitre_dataset.validate_technique_id(technique_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"MITRE ATT&CK technique '{technique_id}' not found",
        )

    alert_ids = mitre_mapper.get_alerts_for_technique(technique_id)
    return {
        "technique_id": technique_id,
        "alert_ids": alert_ids,
        "total": len(alert_ids),
    }


@router.get(
    "/techniques/{technique_id}/incidents",
    summary="Get incidents for a technique",
)
async def get_technique_incidents(technique_id: str):
    """Get incidents mapped to a MITRE ATT&CK technique."""
    if not mitre_dataset.validate_technique_id(technique_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"MITRE ATT&CK technique '{technique_id}' not found",
        )

    incident_ids = mitre_mapper.get_incidents_for_technique(technique_id)
    return {
        "technique_id": technique_id,
        "incident_ids": incident_ids,
        "total": len(incident_ids),
    }


# ------------------------------------------------------------------
# Coverage matrix
# ------------------------------------------------------------------

@router.get(
    "/coverage",
    summary="Get MITRE ATT&CK coverage matrix",
)
async def get_coverage_matrix():
    """Get MITRE ATT&CK coverage matrix showing detection coverage
    by technique, including coverage gaps and validation status.
    """
    return mitre_mapper.get_coverage_matrix()


@router.get(
    "/navigator",
    summary="Export ATT&CK Navigator-compatible layer",
)
async def export_attack_navigator():
    """Export MITRE ATT&CK Navigator-compatible layer format
    for visualizing coverage across the ATT&CK matrix.
    """
    return mitre_mapper.export_attack_navigator()


# ------------------------------------------------------------------
# Dataset import
# ------------------------------------------------------------------

@router.post(
    "/import",
    summary="Import MITRE ATT&CK dataset from STIX bundle",
)
async def import_attack_dataset(
    file: UploadFile = File(...),
):
    """Import MITRE ATT&CK Enterprise framework from a STIX 2.1 JSON bundle.

    Uploads a STIX bundle file and imports techniques, tactics, and
    sub-techniques with version metadata.
    """
    try:
        content = await file.read()
        import tempfile
        import os

        with tempfile.NamedTemporaryFile(mode="wb", suffix=".json", delete=False) as f:
            f.write(content)
            tmp_path = f.name

        try:
            result = mitre_dataset.import_stix_bundle(tmp_path)
            return result
        finally:
            os.unlink(tmp_path)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to import ATT&CK dataset: {str(exc)}",
        )


# ------------------------------------------------------------------
# Database sync
# ------------------------------------------------------------------

@router.post(
    "/sync",
    summary="Sync database to MITRE mapper",
)
async def sync_database_to_mapper(db: AsyncSession = Depends(get_db)):
    """Sync detection rules, alerts, and incidents from the database
    to the MITRE ATT&CK mapper.

    Reads MITRE technique mappings from existing database records
    and populates the mapper's internal mapping tables.
    """
    rules_result = await sync_detection_rules_to_mapper(db)
    alerts_result = await sync_alerts_to_mapper(db)
    incidents_result = await sync_incidents_to_mapper(db)

    # Also import techniques from database
    dataset_result = await import_mitre_dataset_from_db(db)

    return {
        "dataset": dataset_result,
        "detection_rules": rules_result,
        "alerts": alerts_result,
        "incidents": incidents_result,
    }


# ------------------------------------------------------------------
# Validation
# ------------------------------------------------------------------

@router.get(
    "/validate",
    summary="Validate all MITRE ATT&CK mappings",
)
async def validate_mappings():
    """Validate all technique-to-entity mappings against the dataset.

    Returns validation results including invalid mappings and
    unmapped techniques.
    """
    return mitre_mapper.validate_all_mappings()


# ------------------------------------------------------------------
# Rule-technique mapping
# ------------------------------------------------------------------

@router.post(
    "/rules/{rule_id}/technique/{technique_id}",
    summary="Map detection rule to MITRE ATT&CK technique",
)
async def map_rule_to_technique(
    rule_id: str,
    technique_id: str,
):
    """Map a detection rule to a MITRE ATT&CK technique.

    Validates that the technique ID exists in the imported dataset.
    """
    if not mitre_dataset.validate_technique_id(technique_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid MITRE ATT&CK technique ID: {technique_id}",
        )

    success = mitre_mapper.map_rule_to_technique(rule_id, technique_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to map rule to technique",
        )

    return {
        "rule_id": rule_id,
        "technique_id": technique_id,
        "mapped": True,
    }


@router.delete(
    "/rules/{rule_id}/technique/{technique_id}",
    summary="Unmap detection rule from MITRE ATT&CK technique",
)
async def unmap_rule_from_technique(
    rule_id: str,
    technique_id: str,
):
    """Remove a technique mapping from a detection rule."""
    success = mitre_mapper.unmap_rule_from_technique(rule_id, technique_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Mapping not found: rule '{rule_id}' -> technique '{technique_id}'",
        )

    return {
        "rule_id": rule_id,
        "technique_id": technique_id,
        "unmapped": True,
    }


@router.post(
    "/alerts/{alert_id}/technique/{technique_id}",
    summary="Map security alert to MITRE ATT&CK technique",
)
async def map_alert_to_technique(
    alert_id: str,
    technique_id: str,
):
    """Map a security alert to a MITRE ATT&CK technique."""
    if not mitre_dataset.validate_technique_id(technique_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid MITRE ATT&CK technique ID: {technique_id}",
        )

    success = mitre_mapper.map_alert_to_technique(alert_id, technique_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to map alert to technique",
        )

    return {
        "alert_id": alert_id,
        "technique_id": technique_id,
        "mapped": True,
    }


@router.post(
    "/incidents/{incident_id}/technique/{technique_id}",
    summary="Map incident to MITRE ATT&CK technique",
)
async def map_incident_to_technique(
    incident_id: str,
    technique_id: str,
):
    """Map an incident to a MITRE ATT&CK technique."""
    if not mitre_dataset.validate_technique_id(technique_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid MITRE ATT&CK technique ID: {technique_id}",
        )

    success = mitre_mapper.map_incident_to_technique(incident_id, technique_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to map incident to technique",
        )

    return {
        "incident_id": incident_id,
        "technique_id": technique_id,
        "mapped": True,
    }
