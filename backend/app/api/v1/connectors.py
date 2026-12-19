"""Connector health and operations API routes.

Manages the connector registry (wazuh, sysmon) and exposes:
- GET    /connectors                 - list all connectors with health
- GET    /connectors/{name}          - get connector health
- POST   /connectors/{name}/connect  - connect to source
- POST   /connectors/{name}/disconnect - disconnect
- POST   /connectors/{name}/fetch    - fetch alerts from source
- GET    /connectors/{name}/alerts   - fetch alerts (GET variant)
- CRUD   for connector_health records
"""

from datetime import datetime
from typing import Dict, Optional

from fastapi import APIRouter, HTTPException, Query

from app.api.router_factory import create_crud_router
from app.crud.base import CRUDBase
from app.connectors.base import BaseConnector
from app.connectors.defender import MicrosoftDefenderXDRConnector
from app.connectors.firewall import FirewallConnector
from app.connectors.sentinel import MicrosoftSentinelConnector
from app.connectors.suricata import SuricataConnector
from app.connectors.sysmon import SysmonConnector
from app.connectors.wazuh import WazuhConnector
from app.connectors.zeek import ZeekConnector
from app.models.connector import ConnectorHealth as ConnectorHealthModel
from app.schemas.connector import (
    ConnectorHealthCreate,
    ConnectorHealthListResponse,
    ConnectorHealthResponse,
    ConnectorHealthUpdate,
)

router = APIRouter(prefix="/connectors", tags=["connectors"])

# ---------------------------------------------------------------------------
# Connector registry (in-memory connector instances)
# ---------------------------------------------------------------------------

_connector_registry: Dict[str, BaseConnector] = {}


def _get_registry() -> Dict[str, BaseConnector]:
    if not _connector_registry:
        _connector_registry["wazuh"] = WazuhConnector(
            name="wazuh-manager-01", live_mode=False, enabled=True
        )
        _connector_registry["sysmon"] = SysmonConnector(
            name="sysmon-endpoints", live_mode=False, enabled=True,
            sample_logs_dir="sample-logs/sysmon",
        )
        _connector_registry["microsoft_sentinel"] = MicrosoftSentinelConnector(
            name="microsoft-sentinel", live_mode=False, enabled=True
        )
        _connector_registry["microsoft_defender_xdr"] = MicrosoftDefenderXDRConnector(
            name="microsoft-defender-xdr", live_mode=False, enabled=True
        )
        _connector_registry["suricata"] = SuricataConnector(
            name="suricata", live_mode=False, enabled=True
        )
        _connector_registry["zeek"] = ZeekConnector(
            name="zeek", live_mode=False, enabled=True
        )
        _connector_registry["firewall"] = FirewallConnector(
            name="firewall", live_mode=False, enabled=True
        )
    return _connector_registry


# ---------------------------------------------------------------------------
# CRUD routes for connector_health records
# ---------------------------------------------------------------------------

_crud = CRUDBase(ConnectorHealthModel)

_health_router = create_crud_router(
    prefix="/records",
    tags=["connector-records"],
    model_name="ConnectorHealth",
    crud=_crud,
    create_schema=ConnectorHealthCreate,
    update_schema=ConnectorHealthUpdate,
    response_schema=ConnectorHealthResponse,
    list_response=ConnectorHealthListResponse,
    search_fields=["connector", "status"],
)

router.include_router(_health_router)

# ---------------------------------------------------------------------------
# Connector operations
# ---------------------------------------------------------------------------


@router.get(
    "",
    response_model=list,
    summary="List all connectors with health status",
)
async def list_connectors():
    registry = _get_registry()
    return [conn.to_health_dict() for conn in registry.values()]


@router.get(
    "/{name}",
    response_model=dict,
    summary="Get connector health by name",
)
async def get_connector(name: str):
    registry = _get_registry()
    conn = registry.get(name)
    if not conn:
        raise HTTPException(status_code=404, detail=f"Connector '{name}' not found")
    return conn.to_health_dict()


@router.post(
    "/{name}/connect",
    response_model=dict,
    summary="Connect a connector to its source",
)
async def connect_connector(name: str):
    registry = _get_registry()
    conn = registry.get(name)
    if not conn:
        raise HTTPException(status_code=404, detail=f"Connector '{name}' not found")
    ok = await conn.connect()
    return {"name": name, "connected": ok, "health": conn.to_health_dict()}


@router.post(
    "/{name}/disconnect",
    response_model=dict,
    summary="Disconnect a connector from its source",
)
async def disconnect_connector(name: str):
    registry = _get_registry()
    conn = registry.get(name)
    if not conn:
        raise HTTPException(status_code=404, detail=f"Connector '{name}' not found")
    ok = await conn.disconnect()
    return {"name": name, "disconnected": ok, "health": conn.to_health_dict()}


@router.post(
    "/{name}/fetch",
    response_model=dict,
    summary="Fetch alerts from a connector",
)
async def fetch_connector_alerts(
    name: str,
    limit: int = Query(100, ge=1, le=1000),
    since: Optional[str] = Query(None, description="ISO8601 timestamp"),
):
    registry = _get_registry()
    conn = registry.get(name)
    if not conn:
        raise HTTPException(status_code=404, detail=f"Connector '{name}' not found")

    since_dt: Optional[datetime] = None
    if since:
        try:
            since_dt = datetime.fromisoformat(since.replace("Z", "+00:00"))
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid 'since' timestamp")

    alerts = await conn.fetch_alerts(limit=limit, since=since_dt)
    return {
        "name": name,
        "status": conn.status.value,
        "alerts": [
            {
                "alert_id": a.alert_id,
                "source": a.source,
                "connector": a.connector,
                "event_time": a.event_time.isoformat(),
                "severity": a.severity,
                "title": a.title,
                "description": a.description,
                "agent_id": a.agent_id,
                "agent_name": a.agent_name,
                "rule_id": a.rule_id,
                "mitre_technique_id": a.mitre_technique_id,
                "simulated": a.simulated,
            }
            for a in alerts
        ],
        "count": len(alerts),
    }


@router.get(
    "/{name}/alerts",
    response_model=dict,
    summary="Fetch alerts from a connector (GET variant)",
)
async def get_connector_alerts(
    name: str,
    limit: int = Query(100, ge=1, le=1000),
    since: Optional[str] = Query(None, description="ISO8601 timestamp"),
):
    return await fetch_connector_alerts(name=name, limit=limit, since=since)
