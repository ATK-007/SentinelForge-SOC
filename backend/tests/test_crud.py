"""CRUD API tests for core entities."""

from uuid import uuid4

import pytest


@pytest.mark.asyncio
async def test_role_crud(client):
    unique = uuid4().hex[:6]
    # Create
    resp = await client.post(
        "/api/v1/roles",
        json={"name": f"SOC Analyst L1 {unique}", "description": "Tier 1 analyst", "permissions": "[]"},
    )
    assert resp.status_code == 201, resp.text
    role = resp.json()
    assert role["name"] == f"SOC Analyst L1 {unique}"
    role_id = role["id"]

    # List
    resp = await client.get("/api/v1/roles")
    assert resp.status_code == 200
    assert resp.json()["total"] >= 1

    # Get
    resp = await client.get(f"/api/v1/roles/{role_id}")
    assert resp.status_code == 200
    assert resp.json()["id"] == role_id

    # Update
    resp = await client.patch(
        f"/api/v1/roles/{role_id}",
        json={"description": "Updated description"},
    )
    assert resp.status_code == 200
    assert resp.json()["description"] == "Updated description"

    # Delete
    resp = await client.delete(f"/api/v1/roles/{role_id}")
    assert resp.status_code == 204

    # Verify deleted
    resp = await client.get(f"/api/v1/roles/{role_id}")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_asset_crud(client):
    unique = uuid4().hex[:6]
    resp = await client.post(
        "/api/v1/assets",
        json={
            "hostname": f"ws-{unique}",
            "ip_address": "10.0.0.1",
            "os": "Windows 10",
            "asset_type": "workstation",
            "criticality": "high",
        },
    )
    assert resp.status_code == 201, resp.text
    asset = resp.json()
    assert asset["hostname"] == f"ws-{unique}"
    asset_id = asset["id"]

    resp = await client.get("/api/v1/assets")
    assert resp.status_code == 200
    assert resp.json()["total"] >= 1

    resp = await client.patch(f"/api/v1/assets/{asset_id}", json={"criticality": "critical"})
    assert resp.status_code == 200
    assert resp.json()["criticality"] == "critical"

    resp = await client.delete(f"/api/v1/assets/{asset_id}")
    assert resp.status_code == 204


@pytest.mark.asyncio
async def test_event_ingest_and_list(client):
    resp = await client.post(
        "/api/v1/events",
        json={
            "event_id": f"evt-{uuid4()}",
            "event_time": "2026-12-19T10:00:00Z",
            "source": "simulation",
            "category": "authentication",
            "severity": "high",
            "severity_score": 8,
            "simulated": True,
        },
    )
    assert resp.status_code == 201, resp.text
    event = resp.json()
    assert event["source"] == "simulation"
    assert event["simulated"] is True

    resp = await client.get("/api/v1/events?search=simulation")
    assert resp.status_code == 200
    assert resp.json()["total"] >= 1


@pytest.mark.asyncio
async def test_incident_crud(client):
    unique = f"INC-{uuid4().hex[:8]}"
    resp = await client.post(
        "/api/v1/incidents",
        json={
            "incident_number": unique,
            "title": "Suspicious PowerShell activity",
            "status": "new",
            "severity": "high",
            "simulated": True,
        },
    )
    assert resp.status_code == 201, resp.text
    incident = resp.json()
    assert incident["incident_number"] == unique
    assert incident["status"] == "new"
    incident_id = incident["id"]

    resp = await client.patch(
        f"/api/v1/incidents/{incident_id}",
        json={"status": "under investigation", "severity": "critical"},
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "under investigation"

    resp = await client.get("/api/v1/incidents")
    assert resp.status_code == 200
    assert resp.json()["total"] >= 1
