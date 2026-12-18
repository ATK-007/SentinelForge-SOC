"""Simulation API endpoints.

Provides endpoints for generating, seeding, and replaying synthetic
SOC telemetry. All simulation data is clearly labeled with
`is_simulated: true`.
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.services.simulation import (
    SimulationConfig,
    simulation_service,
)

router = APIRouter(prefix="/simulation", tags=["simulation"])


@router.get(
    "/config",
    summary="Get the current simulation configuration",
)
async def get_config(name: str = Query(default="default")):
    config = simulation_service.get_config(name)
    if config is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Simulation config '{name}' not found",
        )
    return {
        "name": name,
        "seed": config.seed,
        "events_per_minute": config.events_per_minute,
        "duration_minutes": config.duration_minutes,
        "scenario": config.scenario,
        "start_time": config.start_time.isoformat() if config.start_time else None,
    }


@router.post(
    "/config",
    summary="Create or update a simulation configuration",
)
async def set_config(
    name: str,
    seed: int = 42,
    events_per_minute: int = 60,
    duration_minutes: int = 60,
    scenario: str = "mixed",
):
    valid_scenarios = ["mixed", "normal", "malware", "bruteforce", "phishing", "privilege_change", "network_anomaly"]
    if scenario not in valid_scenarios:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid scenario. Must be one of: {valid_scenarios}",
        )
    config = SimulationConfig(
        seed=seed,
        events_per_minute=events_per_minute,
        duration_minutes=duration_minutes,
        scenario=scenario,
    )
    simulation_service.create_config(name, config)
    return {
        "name": name,
        "seed": config.seed,
        "events_per_minute": config.events_per_minute,
        "duration_minutes": config.duration_minutes,
        "scenario": config.scenario,
    }


@router.post(
    "/generate",
    summary="Generate synthetic security events",
)
async def generate_events(
    name: str = Query(default="default"),
    db: AsyncSession = Depends(get_db),
):
    """Generate a batch of synthetic security events.

    Events are generated in memory and returned. They are NOT persisted
    to the database unless the /seed endpoint is called.
    """
    try:
        events = simulation_service.generate_events(name)
        return {
            "name": name,
            "event_count": len(events),
            "is_simulated": True,
            "events": events[:50],  # Return first 50 for preview
            "note": "Use /simulation/seed to persist events to the database.",
        }
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to generate events: {str(exc)}",
        )


@router.post(
    "/seed",
    summary="Seed generated events into the database",
)
async def seed_events(
    name: str = Query(default="default"),
    db: AsyncSession = Depends(get_db),
):
    """Persist synthetic events to the security_events table.

    This is used for demonstration mode. All events are clearly labeled
    with is_simulated=true.
    """
    events = simulation_service.get_generated_events(name)
    if not events:
        # Generate first if not already generated
        events = simulation_service.generate_events(name)

    from app.models.base import SecurityEvent
    from app.schemas import SecurityEventCreate

    seeded = 0
    for ev_dict in events:
        try:
            event_in = SecurityEventCreate(**ev_dict)
            from app.services.crud import CRUDBase
            crud = CRUDBase(SecurityEvent)
            await crud.create(db, event_in)
            seeded += 1
        except Exception:
            # Skip events that fail validation (e.g., missing DB)
            continue

    await db.commit()
    return {
        "name": name,
        "seeded": seeded,
        "total_available": len(events),
        "is_simulated": True,
        "message": f"Seeded {seeded} simulated events into the database.",
    }


@router.get(
    "/replay",
    summary="Replay previously generated simulation events",
)
async def replay_events(name: str = Query(default="default")):
    events = simulation_service.get_generated_events(name)
    if not events:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No generated events for simulation '{name}'. Call /generate first.",
        )
    return {
        "name": name,
        "event_count": len(events),
        "is_simulated": True,
        "events": events[:100],
    }


@router.get(
    "/scenarios",
    summary="List available simulation scenarios",
)
async def list_scenarios():
    return {
        "scenarios": [
            {
                "id": "mixed",
                "description": "Mix of normal activity and benign anomalies with labeled suspicious scenarios",
            },
            {
                "id": "normal",
                "description": "Normal business activity only (benign)",
            },
            {
                "id": "malware",
                "description": "Suspicious PowerShell / malware indicator events",
            },
            {
                "id": "bruteforce",
                "description": "Brute-force authentication attempts",
            },
            {
                "id": "phishing",
                "description": "Email phishing indicators",
            },
            {
                "id": "privilege_change",
                "description": "Unexpected privilege change events",
            },
            {
                "id": "network_anomaly",
                "description": "Suspicious outbound network connections",
            },
        ],
        "note": "All simulation events carry is_simulated=true and are clearly labeled as synthetic data.",
    }
