"""Simulation API routes.

Exposes endpoints to configure, generate, and replay synthetic SOC telemetry.
All events are clearly labeled `simulated=True` — never mistaken for real telemetry.
"""

from dataclasses import asdict as _asdict

from fastapi import APIRouter, HTTPException, Query, status

from app.services.simulation import (
    SimulationConfig,
    simulation_service,
)

router = APIRouter(prefix="/simulation", tags=["simulation"])


@router.get(
    "/config",
    response_model=SimulationConfig,
    summary="Get current simulation configuration",
)
def get_config(seed: int = Query(42, description="Random seed for reproducible config")):
    cfg = simulation_service.get_config(seed)
    if cfg is None:
        cfg = SimulationConfig(seed=seed)
        simulation_service.create_config(cfg)
    return cfg


@router.post(
    "/config",
    response_model=SimulationConfig,
    summary="Set simulation configuration",
)
def set_config(config: SimulationConfig):
    return simulation_service.create_config(config)


@router.post(
    "/generate",
    response_model=dict,
    summary="Generate reproducible synthetic telemetry",
)
def generate(config: SimulationConfig):
    simulation_service.create_config(config)
    result = simulation_service.generate(config)
    return {
        "config": _asdict(config),
        "events_generated": result.events_generated,
        "scenario": result.scenario,
        "generated_at": result.generated_at,
        "sample_events": result.events[:10],
    }


@router.get(
    "/replay",
    response_model=dict,
    summary="Replay previously generated simulation (same seed)",
)
def replay(seed: int = Query(42, description="Seed of the simulation to replay")):
    result = simulation_service.replay(seed)
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No simulation found for seed {seed}. Call /generate first.",
        )
    return {
        "seed": seed,
        "scenario": result.scenario,
        "events_generated": result.events_generated,
        "generated_at": result.generated_at,
        "events": result.events,
    }


@router.get(
    "/scenarios",
    response_model=list,
    summary="List available simulation scenarios",
)
def list_scenarios():
    return simulation_service.list_scenarios()


@router.get(
    "/health",
    summary="Simulation connector health (always 'simulated')",
)
def simulation_health():
    return {
        "connector": "simulation",
        "status": "simulated",
        "message": "Simulation mode active — synthetic telemetry only, no real telemetry",
        "simulated": True,
    }
