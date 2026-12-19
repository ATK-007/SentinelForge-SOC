"""Threat hunting API endpoints for SentinelForge.

Provides:
- GET /api/v1/threat-hunting/queries — list all hunting queries
- GET /api/v1/threat-hunting/queries/{query_id} — get specific query
- POST /api/v1/threat-hunting/queries — create hunting query
- POST /api/v1/threat-hunting/queries/{query_id}/execute — execute hunting query
- GET /api/v1/threat-hunting/queries/{query_id}/results — get query results
- POST /api/v1/threat-hunting/hypotheses — create hunting hypothesis
- GET /api/v1/threat-hunting/hypotheses — list hypotheses
- GET /api/v1/threat-hunting/hypotheses/{hypothesis_id} — get hypothesis
- GET /api/v1/threat-hunting/stats — hunting workspace statistics
"""

from typing import Optional, List

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.threat_hunting.engine import (
    threat_hunting_workspace,
    HuntingQuery,
    HuntingResult,
    HuntingHypothesis,
)

router = APIRouter(prefix="/threat-hunting", tags=["threat-hunting"])


# ------------------------------------------------------------------
# Threat Hunting Queries
# ------------------------------------------------------------------

@router.get(
    "/queries",
    summary="List all threat hunting queries",
)
async def list_hunting_queries():
    """List all saved hunting queries."""
    queries = threat_hunting_workspace.get_queries()
    return {
        "total": len(queries),
        "queries": [q.to_dict() for q in queries],
    }


@router.get(
    "/queries/{query_id}",
    summary="Get threat hunting query by ID",
)
async def get_hunting_query(query_id: str):
    """Get a specific hunting query by ID."""
    query = threat_hunting_workspace.get_query(query_id)
    if not query:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Hunting query {query_id} not found",
        )
    return query.to_dict()


@router.post(
    "/queries",
    summary="Create a new hunting query",
    status_code=status.HTTP_201_CREATED,
)
async def create_hunting_query(
    name: str,
    description: str,
    query_text: str,
    query_type: str = Query(default="native"),
    category: str = Query(default="general"),
    mitre_technique_ids: Optional[str] = Query(default=None),
    is_simulated: bool = Query(default=True),
):
    """Create a new threat hunting query."""
    query = threat_hunting_workspace.create_query(
        name=name,
        description=description,
        query_text=query_text,
        query_type=query_type,
        category=category,
        mitre_technique_ids=mitre_technique_ids.split(",") if mitre_techniques else None,
        is_simulated=is_simulated,
    )
    return query.to_dict()


@router.post(
    "/queries/{query_id}/execute",
    summary="Execute a hunting query",
)
async def execute_hunting_query(
    query_id: str,
    time_range_hours: int = Query(default=24, ge=1, le=168),
):
    """Execute a saved hunting query."""
    result = threat_hunting_workspace.execute_query(
        query_id=query_id,
        time_range_hours=time_range_hours,
    )
    if not result:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Hunting query {query_id} not found",
        )
    return result.to_dict()


@router.get(
    "/queries/{query_id}/results",
    summary="Get hunting query results",
)
async def get_query_results(query_id: str):
    """Get results for a specific hunting query."""
    results = threat_hunting_workspace.get_query_results(query_id)
    return {
        "query_id": query_id,
        "total": len(results),
        "results": [r.to_dict() for r in results],
    }


# ------------------------------------------------------------------
# Hypotheses
# ============================================================================

@router.post(
    "/hypotheses",
    summary="Create hunting hypothesis",
)
async def create_hypothesis(
    title: str,
    description: str,
    hypothesis_text: str,
):
    """Create a new hunting hypothesis."""
    hypothesis = threat_hunting_workspace.create_hypothesis(
        title=title,
        description=description,
        hypothesis_text=hypothesis_text,
    )
    return hypothesis.to_dict()


@router.get(
    "/hypotheses",
    summary="List all hunting hypotheses",
)
async def list_hypotheses():
    """List all hunting hypotheses."""
    hypotheses = threat_hunting_workspace.get_hypotheses()
    return {
        "total": len(hypotheses),
        "hypotheses": [h.to_dict() for h in hypotheses],
    }


@router.get(
    "/hypotheses/{hypothesis_id}",
    summary="Get hunting hypothesis by ID",
)
async def get_hypothesis(hypothesis_id: str):
    """Get a specific hunting hypothesis by ID."""
    hypothesis = threat_hunting_workspace.get_hypothesis(hypothesis_id)
    if not hypothesis:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Hunting hypothesis {hypothesis_id} not found",
        )
    return hypothesis.to_dict()


# ------------------------------------------------------------------
# Statistics
# ------------------------------------------------------------------

@router.get(
    "/stats",
    summary="Get hunting workspace statistics",
)
async def get_hunting_stats():
    """Get threat hunting workspace statistics."""
    stats = threat_hunting_workspace.get_statistics()
    return stats