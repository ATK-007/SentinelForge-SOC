"""Connector operations API endpoints.

Provides operational endpoints for managing security connectors:
- GET /connectors/ — list all connectors with health status
- GET /connectors/{name}/health — get specific connector health
- POST /connectors/{name}/connect — connect a connector
- POST /connectors/{name}/disconnect — disconnect a connector
- POST /connectors/{name}/fetch — fetch alerts from a connector
- GET /connectors/{name}/alerts — fetch alerts (GET variant)

Connector statuses: live | simulated | disabled | disconnected.
Never claims an integration works unless tested against the actual service.
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.connectors import (
    BaseConnector,
    ConnectorAlert,
    ConnectorStatus,
    defender_connector,
    firewall_connector,
    sentinel_connector,
    suricata_connector,
    sysmon_connector,
    wazuh_connector,
    zeek_connector,
)

router = APIRouter(prefix="/connectors", tags=["connector-operations"])

# Registry of available connectors
CONNECTOR_REGISTRY: dict[str, BaseConnector] = {
    "wazuh": wazuh_connector,
    "sysmon": sysmon_connector,
    "microsoft_sentinel": sentinel_connector,
    "microsoft_defender_xdr": defender_connector,
    "suricata": suricata_connector,
    "zeek": zeek_connector,
    "firewall": firewall_connector,
}


@router.get(
    "",
    summary="List all connectors with health status",
)
async def list_connectors():
    """Return health status for all configured connectors."""
    results = []
    for name, connector in CONNECTOR_REGISTRY.items():
        health = await connector.health()
        results.append(health.to_dict())
    return {
        "connectors": results,
        "total": len(results),
    }


@router.get(
    "/{connector_name}/health",
    response_model=ConnectorStatus,
    summary="Get health status for a specific connector",
)
async def get_connector_health(connector_name: str):
    connector = CONNECTOR_REGISTRY.get(connector_name)
    if not connector:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Connector '{connector_name}' not found",
        )
    return await connector.health()


@router.post(
    "/{connector_name}/connect",
    summary="Connect a connector",
)
async def connect_connector(connector_name: str):
    connector = CONNECTOR_REGISTRY.get(connector_name)
    if not connector:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Connector '{connector_name}' not found",
        )
    success = await connector.connect()
    return {
        "connector": connector_name,
        "connected": success,
        "status": (await connector.health()).status,
    }


@router.post(
    "/{connector_name}/disconnect",
    summary="Disconnect a connector",
)
async def disconnect_connector(connector_name: str):
    connector = CONNECTOR_REGISTRY.get(connector_name)
    if not connector:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Connector '{connector_name}' not found",
        )
    success = await connector.disconnect()
    return {
        "connector": connector_name,
        "disconnected": success,
        "status": (await connector.health()).status,
    }


@router.post(
    "/{connector_name}/fetch",
    summary="Fetch alerts from a connector",
)
async def fetch_connector_alerts(
    connector_name: str,
    limit: int = Query(default=100, ge=1, le=1000),
):
    """Fetch alerts from a specific connector.

    Returns ConnectorAlert objects. In simulation mode, alerts are
    clearly labeled with is_simulated=true.
    """
    connector = CONNECTOR_REGISTRY.get(connector_name)
    if not connector:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Connector '{connector_name}' not found",
        )

    if not connector.enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Connector '{connector_name}' is disabled",
        )

    alerts = await connector.fetch_alerts(limit=limit)
    return {
        "connector": connector_name,
        "alert_count": len(alerts),
        "alerts": [
            {
                "source_event_id": a.source_event_id,
                "source": a.source,
                "event_time": a.event_time.isoformat(),
                "severity": a.severity,
                "title": a.title,
                "description": a.description,
                "is_simulated": a.is_simulated,
                "raw_payload": a.raw_payload,
            }
            for a in alerts
        ],
    }


@router.get(
    "/{connector_name}/alerts",
    summary="Fetch alerts from a connector (GET variant)",
)
async def get_connector_alerts(
    connector_name: str,
    limit: int = Query(default=100, ge=1, le=1000),
):
    """GET variant of fetch alerts."""
    return await fetch_connector_alerts(connector_name, limit=limit)
