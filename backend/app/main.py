"""SentinelForge FastAPI application entry point.

Exposes:
- GET /health         - application health
- GET /health/db      - database connectivity
- GET /health/redis   - redis connectivity
- GET /openapi.json   - OpenAPI schema
- GET /docs           - Swagger UI

Versioned REST API v1 is mounted under /api/v1.
"""

import json
import os
import uuid
from pathlib import Path
from contextlib import asynccontextmanager

import yaml
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select, text

from app.api.v1 import (
    alerts,
    assets,
    audit,
    ai_copilot as ai_copilot_router,
    auth as auth_router,
    connectors,
    detection_rules,
    events,
    health as v1_health,
    incidents,
    ingestion as ingestion_router,
    indicators,
    mitre,
    reports as reports_router,
    roles,
    simulation as simulation_router,
    sla,
    soar,
    users,
)
from app.core.config import settings
from app.core.database import AsyncSessionLocal, engine
from app.middleware.security import (
    RequestSizeMiddleware,
    RateLimitingMiddleware,
    SecurityHeadersMiddleware,
    SensitivePathMiddleware,
)
from app.models.user import Role
from app.services.soar import soar_engine


# Default roles with their permissions (JSON string).
DEFAULT_ROLES = [
    {
        "name": "SOC Analyst L1",
        "description": "Tier 1 analyst - triage and initial investigation",
        "permissions": json.dumps([
            "events:read", "alerts:read", "alerts:update:own",
            "incidents:read", "incidents:create", "notes:create",
            "hunting:read", "intelligence:read",
        ]),
    },
    {
        "name": "SOC Analyst L2",
        "description": "Tier 2 analyst - deeper investigation and correlation",
        "permissions": json.dumps([
            "events:read", "alerts:read", "alerts:update",
            "incidents:read", "incidents:update", "incidents:escalate",
            "notes:create", "notes:update", "evidence:create",
            "hunting:read", "hunting:create", "intelligence:read",
            "detection:read",
        ]),
    },
    {
        "name": "SOC Analyst L3",
        "description": "Tier 3 analyst - threat hunting and response",
        "permissions": json.dumps([
            "events:read", "alerts:read", "alerts:update",
            "incidents:read", "incidents:update", "incidents:escalate",
            "incidents:close", "notes:create", "notes:update",
            "evidence:create", "evidence:update",
            "hunting:read", "hunting:create", "hunting:execute",
            "intelligence:read", "detection:read", "detection:update",
            "soar:read", "soar:execute",
        ]),
    },
    {
        "name": "SOC Manager",
        "description": "SOC manager - oversight, SLA, escalation, reporting",
        "permissions": json.dumps([
            "events:read", "alerts:read", "alerts:update",
            "incidents:read", "incidents:update", "incidents:escalate",
            "incidents:close", "notes:create", "notes:update",
            "evidence:create", "evidence:update", "evidence:delete",
            "hunting:read", "hunting:create", "hunting:execute",
            "intelligence:read", "detection:read", "detection:update",
            "soar:read", "soar:execute", "soar:approve",
            "sla:read", "sla:update", "reports:read", "reports:create",
            "users:read", "connectors:read",
        ]),
    },
    {
        "name": "Administrator",
        "description": "Administrator - full system access",
        "permissions": json.dumps([
            "events:read", "alerts:read", "alerts:update", "alerts:delete",
            "incidents:read", "incidents:update", "incidents:escalate",
            "incidents:close", "incidents:delete",
            "notes:create", "notes:update", "notes:delete",
            "evidence:create", "evidence:update", "evidence:delete",
            "hunting:read", "hunting:create", "hunting:execute", "hunting:delete",
            "intelligence:read", "intelligence:create", "intelligence:update", "intelligence:delete",
            "detection:read", "detection:create", "detection:update", "detection:delete",
            "soar:read", "soar:create", "soar:update", "soar:delete", "soar:execute", "soar:approve",
            "sla:read", "sla:create", "sla:update", "sla:delete",
            "reports:read", "reports:create", "reports:delete",
            "users:read", "users:create", "users:update", "users:delete",
            "roles:read", "roles:create", "roles:update", "roles:delete",
            "connectors:read", "connectors:write",
            "audit:read", "system:admin",
        ]),
    },
    {
        "name": "Read-only Auditor",
        "description": "Read-only auditor - audit logs and reports only",
        "permissions": json.dumps([
            "events:read", "alerts:read", "incidents:read",
            "audit:read", "reports:read", "connectors:read",
        ]),
    },
]


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Seed default roles and SOAR playbooks on startup; dispose engine on shutdown."""
    # Seed default roles
    async with AsyncSessionLocal() as session:
        for role_data in DEFAULT_ROLES:
            result = await session.execute(
                select(Role).where(Role.name == role_data["name"])
            )
            if result.scalar_one_or_none() is None:
                session.add(Role(**role_data))
        await session.commit()

    # Register SOAR playbooks from YAML files
    playbooks_dir = Path(__file__).resolve().parent.parent / "soar-playbooks"
    if playbooks_dir.exists():
        for yaml_file in playbooks_dir.glob("*.yml"):
            try:
                with open(yaml_file, "r") as f:
                    playbook_data = yaml.safe_load(f)
                if playbook_data and "rule_id" in playbook_data:
                    from app.models.soar import SoarPlaybook
                    playbook = SoarPlaybook(
                        id=uuid4(),
                        name=playbook_data.get("name", playbook_data.get("rule_id", "Unknown")),
                        description=playbook_data.get("description", ""),
                        steps=playbook_data.get("steps", []),
                        enabled=playbook_data.get("enabled", True),
                        requires_approval=playbook_data.get("requires_approval", False),
                    )
                    soar_engine.register_playbook(playbook)
            except Exception as exc:
                # Log but don't fail startup
                import logging
                logging.getLogger(__name__).warning(
                    f"Failed to load playbook {yaml_file}: {exc}"
                )

    yield
    await engine.dispose()


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description="Enterprise SOC & AI-Powered Threat Defense Platform",
        docs_url="/docs",
        openapi_url="/openapi.json",
        debug=settings.DEBUG,
        lifespan=lifespan,
    )

    # Security middleware (order matters: outermost runs first)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        RateLimitingMiddleware,
        general_limit=100,
        general_window=60,
        auth_limit=10,
        auth_window=60,
    )
    app.add_middleware(RequestSizeMiddleware, max_size=10 * 1024 * 1024)
    app.add_middleware(SensitivePathMiddleware)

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
    app.include_router(ai_copilot_router.router, prefix="/api/v1")
    app.include_router(audit.router, prefix="/api/v1")
    app.include_router(reports_router.router, prefix="/api/v1")
    app.include_router(connectors.router, prefix="/api/v1")
    app.include_router(simulation_router.router, prefix="/api/v1")
    app.include_router(ingestion_router.router, prefix="/api/v1")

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
