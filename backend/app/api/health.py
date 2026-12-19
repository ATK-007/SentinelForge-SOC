"""Health-check endpoints.

These endpoints report the live status of the application and its dependencies.
They are used by Docker Compose health checks and load balancers.
"""

from fastapi import APIRouter, Depends

from app.core.database import AsyncSessionLocal, get_db
from app.core.config import settings
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter()


@router.get("/health", tags=["health"])
async def health():
    """Overall application health."""
    return {
        "status": "healthy",
        "application": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.ENVIRONMENT,
        "simulation_mode": settings.SIMULATION_MODE,
    }


@router.get("/health/db", tags=["health"])
async def health_db():
    """Database connectivity check.

    Never returns HTTP 500: if the session cannot be created or the query
    fails, reports unhealthy with the error message.
    """
    try:
        async with AsyncSessionLocal() as db:
            await db.execute(text("SELECT 1"))
        return {"status": "healthy", "service": "postgresql"}
    except Exception as exc:  # pragma: no cover - depends on live DB
        return {"status": "unhealthy", "service": "postgresql", "error": str(exc)}


@router.get("/health/redis", tags=["health"])
async def health_redis():
    """Redis connectivity check."""
    import redis

    try:
        client = redis.Redis.from_url(settings.REDIS_URL, socket_connect_timeout=2)
        client.ping()
        return {"status": "healthy", "service": "redis"}
    except Exception as exc:  # pragma: no cover - depends on live Redis
        return {"status": "unhealthy", "service": "redis", "error": str(exc)}
