"""SentinelForge FastAPI application entry point.

Exposes:
- GET /health         - application health
- GET /health/db      - database connectivity
- GET /health/redis   - redis connectivity
- GET /openapi.json   - OpenAPI schema
- GET /docs           - Swagger UI
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.health import router as health_router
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
        allow_origins=settings.BACKEND_CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    app.include_router(health_router, prefix="/api/v1", tags=["health"])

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
