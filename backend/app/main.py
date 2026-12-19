"""SentinelForge FastAPI application entry point.

Exposes:
- GET /health         - application health
- GET /health/db      - database connectivity
- GET /health/redis   - redis connectivity
- GET /openapi.json   - OpenAPI schema
- GET /docs           - Swagger UI

Versioned REST API v1 is mounted under /api/v1.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1 import (
    alerts,
    assets,
    audit,
    connectors,
    detection_rules,
    events,
    health as v1_health,
    incidents,
    indicators,
    mitre,
    roles,
    sla,
    soar,
    users,
)
from app.api.v1 import auth as auth_router
from app.api.v1 import reports as reports_router
from app.core.config import settings


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description="Enterprise SOC & AI-Powered Threat Defense Platform",
        docs_url="/docs",
        openapi_url="/openapi.json",
        debug=settings.DEBUG,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list(),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    # Health endpoints
    app.include_router(v1_health.router, prefix="/api/v1", tags=["health-v1"])

    # Auth
    app.include_router(auth_router.router, prefix="/api/v1")

    # Resource routers
    app.include_router(roles.router, prefix="/api/v1")
    app.include_router(users.router, prefix="/api/v1")
    app.include_router(assets.router, prefix="/api/v1")
    app.include_router(events.router, prefix="/api/v1")
    app.include_router(alerts.router, prefix="/api/v1")
    app.include_router(incidents.router, prefix="/api/v1")
    app.include_router(detection_rules.router, prefix="/api/v1")
    app.include_router(indicators.router, prefix="/api/v1")
    app.include_router(mitre.router, prefix="/api/v1")
    app.include_router(sla.router, prefix="/api/v1")
    app.include_router(soar.router, prefix="/api/v1")
    app.include_router(audit.router, prefix="/api/v1")
    app.include_router(reports_router.router, prefix="/api/v1")
    app.include_router(connectors.router, prefix="/api/v1")

    @app.get("/", tags=["root"])
    async def root():
        return {
            "name": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "environment": settings.ENVIRONMENT,
            "simulation_mode": settings.SIMULATION_MODE,
            "status": "running",
        }

    return app


app = create_app()
