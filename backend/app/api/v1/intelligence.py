"""Threat intelligence API endpoints for SentinelForge.

Provides:
- POST /api/v1/intelligence/lookup — enrich a single indicator
- POST /api/v1/intelligence/lookup/batch — enrich multiple indicators
- GET /api/v1/intelligence/indicators/{type}/{value} — lookup a specific indicator
- GET /api/v1/intelligence/health — threat intelligence service health
- GET /api/v1/intelligence/metrics — threat intelligence metrics
- POST /api/v1/intelligence/indicators — add a local indicator
- GET /api/v1/intelligence/indicators — list all local indicators
"""

from typing import Optional, List

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.intelligence.service import (
    threat_intel_service,
    ThreatIndicator,
    IndicatorType,
    IndicatorSource,
    LocalIndicatorStore,
)

router = APIRouter(prefix="/intelligence", tags=["intelligence"])


# ------------------------------------------------------------------
# Indicator enrichment
# ------------------------------------------------------------------

@router.post(
    "/lookup",
    summary="Enrich a single indicator with threat intelligence",
)
async def enrich_indicator(value: str):
    """Enrich a single indicator (IP, domain, URL, or file hash) with
    threat intelligence from all configured sources.

    Automatically detects the indicator type and queries all enabled
    connectors (VirusTotal, AbuseIPDB, MISP) plus the local store.
    """
    result = await threat_intel_service.enrich(value)
    return {
        "indicator_type": result.indicator_type,
        "value": result.value,
        "found": result.found,
        "sources": result.sources,
        "overall_confidence": result.overall_confidence,
        "overall_reputation": result.overall_reputation,
        "enrichment_time_ms": result.enrichment_time_ms,
        "indicators": [
            {
                "source": ind.source,
                "confidence": ind.confidence,
                "reputation": ind.reputation,
                "is_simulated": ind.is_simulated,
                "source_metadata": ind.source_metadata,
                "expires_at": ind.expires_at.isoformat() if ind.expires_at else None,
                "last_updated": ind.last_updated.isoformat() if ind.last_updated else None,
            }
            for ind in (result.indicators or [])
        ],
    }


@router.post(
    "/lookup/batch",
    summary="Enrich multiple indicators with threat intelligence",
)
async def enrich_indicators_batch(values: List[str]):
    """Enrich multiple indicators concurrently.

    Maximum 100 indicators per batch to prevent abuse.
    """
    if not values:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No indicators provided",
        )

    if len(values) > 100:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Batch size exceeds maximum of 100 indicators",
        )

    results = await threat_intel_service.enrich_batch(values)
    return {
        "total": len(results),
        "results": [
            {
                "indicator_type": r.indicator_type,
                "value": r.value,
                "found": r.found,
                "sources": r.sources,
                "overall_confidence": r.overall_confidence,
                "overall_reputation": r.overall_reputation,
                "enrichment_time_ms": r.enrichment_time_ms,
            }
            for r in results
        ],
    }


@router.get(
    "/indicators/{indicator_type}/{value:path}",
    summary="Look up a specific indicator",
)
async def lookup_indicator(indicator_type: str, value: str):
    """Look up a specific indicator by type and value.

    Supported indicator types: ip, domain, url, hash
    """
    valid_types = [IndicatorType.IP, IndicatorType.DOMAIN, IndicatorType.URL, IndicatorType.HASH]
    if indicator_type not in valid_types:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid indicator type. Must be one of: {valid_types}",
        )

    result = await threat_intel_service.enrich(value)
    return {
        "indicator_type": result.indicator_type,
        "value": result.value,
        "found": result.found,
        "sources": result.sources,
        "overall_confidence": result.overall_confidence,
        "overall_reputation": result.overall_reputation,
        "enrichment_time_ms": result.enrichment_time_ms,
    }


# ------------------------------------------------------------------
# Local indicator store
# ------------------------------------------------------------------

@router.post(
    "/indicators",
    summary="Add a local threat indicator",
)
async def add_local_indicator(
    indicator_type: str,
    value: str,
    source: str = "local",
    confidence: Optional[int] = Query(default=None, ge=0, le=100),
    reputation: Optional[str] = Query(default=None),
    is_simulated: bool = Query(default=True),
):
    """Add a custom indicator to the local threat intelligence store."""
    valid_types = [IndicatorType.IP, IndicatorType.DOMAIN, IndicatorType.URL, IndicatorType.HASH]
    if indicator_type not in valid_types:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid indicator type. Must be one of: {valid_types}",
        )

    indicator = ThreatIndicator(
        indicator_type=indicator_type,
        value=value,
        source=source,
        confidence=confidence,
        reputation=reputation,
        source_metadata={"added_via": "api"},
        is_simulated=is_simulated,
        last_updated=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
    )

    threat_intel_service.local_store.add_indicator(indicator)
    return {
        "indicator_type": indicator_type,
        "value": value,
        "source": source,
        "added": True,
    }


@router.get(
    "/indicators",
    summary="List all local threat indicators",
)
async def list_local_indicators():
    """List all indicators in the local threat intelligence store."""
    indicators = threat_intel_service.local_store.get_all()
    return {
        "total": len(indicators),
        "indicators": [
            {
                "indicator_type": ind.indicator_type,
                "value": ind.value,
                "source": ind.source,
                "confidence": ind.confidence,
                "reputation": ind.reputation,
                "is_simulated": ind.is_simulated,
                "last_updated": ind.last_updated.isoformat() if ind.last_updated else None,
            }
            for ind in indicators
        ],
    }


# ------------------------------------------------------------------
# Health and metrics
# ------------------------------------------------------------------

@router.get(
    "/health",
    summary="Get threat intelligence service health",
)
async def get_intelligence_health():
    """Return threat intelligence service health status."""
    return threat_intel_service.get_health()


@router.get(
    "/metrics",
    summary="Get threat intelligence metrics",
)
async def get_intelligence_metrics():
    """Return threat intelligence metrics."""
    return threat_intel_service.get_metrics()


# ------------------------------------------------------------------
# Indicator types reference
# ------------------------------------------------------------------

@router.get(
    "/types",
    summary="List supported indicator types",
)
async def get_indicator_types():
    """Return supported indicator types."""
    return {
        "indicator_types": [
            {
                "type": IndicatorType.IP,
                "description": "IP address (IPv4 or IPv6)",
            },
            {
                "type": IndicatorType.DOMAIN,
                "description": "Domain name",
            },
            {
                "type": IndicatorType.URL,
                "description": "URL (http:// or https://)",
            },
            {
                "type": IndicatorType.HASH,
                "description": "File hash (MD5, SHA1, or SHA256)",
            },
        ],
        "sources": [
            IndicatorSource.VIRUSTOTAL,
            IndicatorSource.ABUSEIPDB,
            IndicatorSource.MISP,
            IndicatorSource.LOCAL,
            IndicatorSource.SIMULATED,
        ],
    }
