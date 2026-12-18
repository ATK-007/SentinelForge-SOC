"""Health-check endpoints.

These endpoints report the liveness and readiness of the SentinelForge
backend and its dependencies (database, Redis). They are intentionally
read-only and expose no sensitive information.
"""

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.core.config import get_settings, Settings

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    environment: str
    mode: str
    timestamp: str


class DependencyHealth(BaseModel):
    name: str
    status: str  # "up" | "down" | "degraded"
    detail: Optional[str] = None

    model_config = {"extra": "allow"}


class ReadinessResponse(BaseModel):
    status: str
    service: str
    version: str
    dependencies: list[DependencyHealth]
    timestamp: str


@router.get("/health", response_model=HealthResponse, summary="Liveness check")
async def health(settings: Settings = Depends(get_settings)):
    """Return basic service liveness information."""
    return HealthResponse(
        status="ok",
        service=settings.APP_NAME,
        version=settings.APP_VERSION,
        environment=settings.ENVIRONMENT,
        mode=settings.SENTINELFORGE_MODE,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@router.get(
    "/health/ready",
    response_model=ReadinessResponse,
    summary="Readiness check including dependencies",
)
async def readiness(settings: Settings = Depends(get_settings)):
    """Return readiness status including database and Redis connectivity.

    Dependency status is best-effort: a dependency reported as "down" does
    not fail the request but is reflected in the response so operators can
    identify degraded components.
    """
    deps: list[DependencyHealth] = []

    # Database check (best-effort; no hard failure)
    try:
        from sqlalchemy import text
        from sqlalchemy.ext.asyncio import create_async_engine

        engine = create_async_engine(settings.DATABASE_URL, pool_pre_ping=True)
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        await engine.dispose()
        deps.append(DependencyHealth(name="postgresql", status="up"))
    except Exception as exc:  # pragma: no cover - depends on environment
        deps.append(
            DependencyHealth(name="postgresql", status="down", detail=str(exc)[:200])
        )

    # Redis check (best-effort)
    try:
        import redis.asyncio as redis

        client = redis.from_url(settings.REDIS_URL)
        await client.ping()
        await client.close()
        deps.append(DependencyHealth(name="redis", status="up"))
    except Exception as exc:  # pragma: no cover - depends on environment
        deps.append(
            DependencyHealth(name="redis", status="down", detail=str(exc)[:200])
        )

    all_up = all(d.status == "up" for d in deps)
    return ReadinessResponse(
        status="ok" if all_up else "degraded",
        service=settings.APP_NAME,
        version=settings.APP_VERSION,
        dependencies=deps,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@router.get("/health/ingestion", summary="Ingestion pipeline health")
async def ingestion_health(settings: Settings = Depends(get_settings)):
    """Report ingestion pipeline health (best-effort)."""
    return {
        "status": "ok",
        "service": "ingestion",
        "mode": settings.SENTINELFORGE_MODE,
        "simulation": settings.SIMULATION_MODE,
        "enabled_connectors": settings.ENABLED_CONNECTORS or "none (simulated)",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
