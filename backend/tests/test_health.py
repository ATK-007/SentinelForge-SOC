"""Health endpoint tests."""

import pytest


@pytest.mark.asyncio
async def test_health(client):
    resp = await client.get("/api/v1/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert data["application"] == "SentinelForge"
    assert data["simulation_mode"] is True


@pytest.mark.asyncio
async def test_health_db(client):
    resp = await client.get("/api/v1/health/db")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert data["service"] == "postgresql"


@pytest.mark.asyncio
async def test_health_redis(client):
    resp = await client.get("/api/v1/health/redis")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert data["service"] == "redis"


@pytest.mark.asyncio
async def test_root(client):
    resp = await client.get("/")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "running"
