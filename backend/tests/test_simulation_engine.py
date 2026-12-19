"""Tests for the SOC simulation environment."""

import pytest
from app.services.simulation import (
    SimulationConfig,
    SimulationScenario,
    EventGenerator,
    simulation_service,
)


def test_simulation_config_creation():
    """Test SimulationConfig creation."""
    config = SimulationConfig(
        seed=42,
        events_per_minute=60,
        duration_minutes=5,
        scenario=SimulationScenario.MIXED,
    )
    assert config.seed == 42
    assert config.events_per_minute == 60
    assert config.duration_minutes == 5
    assert config.scenario == SimulationScenario.MIXED


def test_event_generator_deterministic():
    """Test that event generator produces deterministic output."""
    gen1 = EventGenerator(seed=42)
    gen2 = EventGenerator(seed=42)
    assert gen1.seed == gen2.seed



def test_simulation_service():
    """Test simulation service."""
    config = SimulationConfig(seed=42, events_per_minute=10, duration_minutes=1)
    result = simulation_service.generate(config)
    assert result.events_generated > 0
    assert result.scenario == "mixed"
    assert len(result.events) > 0


def test_deterministic_generation():
    """Test that same seed produces same events."""
    config1 = SimulationConfig(seed=42, events_per_minute=10, duration_minutes=1)
    config2 = SimulationConfig(seed=42, events_per_minute=10, duration_minutes=1)

    result1 = simulation_service.generate(config1)
    result2 = simulation_service.generate(config2)

    assert result1.events == result2.events
    assert result1.events_generated == result2.events_generated


def test_all_scenarios():
    """Test that all scenarios produce events."""
    for scenario in SimulationScenario:
        config = SimulationConfig(seed=42, events_per_minute=5, duration_minutes=1, scenario=scenario)
        result = simulation_service.generate(config)
        assert result.events_generated > 0
        assert result.scenario == scenario.value


def test_replay():
    """Test replay functionality."""
    config = SimulationConfig(seed=42, events_per_minute=5, duration_minutes=1)
    result = simulation_service.generate(config)
    replayed = simulation_service.replay(seed=42)
    assert replayed is not None
    assert replayed.events == result.events


def test_scenario_validation():
    """Test that scenarios have required fields."""
    scenarios = simulation_service.list_scenarios()
    assert len(scenarios) == len(SimulationScenario)
    for scenario in scenarios:
        assert "value" in scenario
        assert "label" in scenario