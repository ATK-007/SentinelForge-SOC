"""SentinelForge FastAPI application entry point.

Creates the FastAPI app, configures middleware (CORS, security headers,
rate limiting, request size, sensitive-path auth, request ID), and mounts
the API routers. Health endpoints are available at /health, /health/ready,
and /health/ingestion.
"""

import time
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

from app.api.v1 import api_router
from app.api.v1.auth import router as auth_router
from app.authentication.middleware import (
    SecurityHeadersMiddleware,
    RateLimitingMiddleware,
    RequestSizeMiddleware,
    SensitivePathMiddleware,
)
from app.core.config import get_settings, Settings


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan: startup and shutdown logic."""
    settings = get_settings()
    # Startup
    yield
    # Shutdown


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description="Enterprise SOC & AI-Powered Threat Defense Platform",
        openapi_url=f"{settings.API_V1_STR}/openapi.json",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    # Security: trusted hosts (restrict in production via env)
    _default_hosts = ["localhost", "127.0.0.1", "testserver"]
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=["*"] if settings.DEBUG else _default_hosts,
    )

    # CORS: restrict to configured origins
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.BACKEND_CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    # Request ID + timing middleware (for audit tracing)
    @app.middleware("http")
    async def add_request_id_and_timing(request: Request, call_next):
        request_id = request.headers.get("x-request-id") or uuid4().hex
        start = time.time()
        response: JSONResponse = await call_next(request)  # type: ignore[assignment]
        duration_ms = int((time.time() - start) * 1000)
        response.headers["x-request-id"] = request_id
        response.headers["x-response-time-ms"] = str(duration_ms)
        return response

    # Sensitive-path authentication enforcement (defense-in-depth)
    app.add_middleware(SensitivePathMiddleware)

    # Request body size limit
    app.add_middleware(RequestSizeMiddleware, max_size_mb=10)

    # Rate limiting
    app.add_middleware(RateLimitingMiddleware, requests_per_minute=100)

    # Security headers (outermost)
    app.add_middleware(SecurityHeadersMiddleware)

    # Mount API routers under /api/v1
    app.include_router(api_router, prefix=settings.API_V1_STR)
    app.include_router(auth_router, prefix=settings.API_V1_STR)

    # Standalone health endpoints (root-level for load balancers)
    from app.api.health import router as health_router

    app.include_router(health_router)

    return app


app = create_app()
