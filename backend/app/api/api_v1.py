"""Aggregate API v1 routers.

Individual domain routers (events, alerts, incidents, etc.) are included
here as they are implemented in later steps.
"""

from fastapi import APIRouter

from app.api.health import router as health_router

api_router = APIRouter()

# Health endpoints are mounted at the root /health path in main.py.
# Domain routers are added below as each phase is implemented.
# from app.api.v1 import events, alerts, incidents
# api_router.include_router(events.router, prefix="/events", tags=["events"])

api_router.include_router(health_router)
