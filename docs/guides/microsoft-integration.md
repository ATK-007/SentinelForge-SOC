# Microsoft Sentinel & Defender XDR Integration Guide

**Component:** Microsoft Sentinel and Microsoft Defender XDR connectors  
**Status:** Implemented (simulation mode by default; live mode opt-in)  
**Live integration:** Disabled by default — never enabled without explicit credentials and testing

## Overview

SentinelForge includes two modular Microsoft connectors:

| Connector | Source | API | Capabilities |
|-----------|--------|-----|--------------|
| Microsoft Sentinel | `microsoft-sentinel` | Azure Security Insights (ARM) | Alert retrieval, incident retrieval/sync, health |
| Microsoft Defender XDR | `microsoft-defender-xdr` | api.securitycenter.microsoft.com | Alert retrieval, incident sync, advanced hunting (KQL), endpoint inventory, health |

Both connectors use **Azure AD OAuth2 client-credentials authentication** and support:
- Pagination (`$top`)
- Retries with exponential backoff
- HTTP 429 rate-limit handling (honors `Retry-After`)
- Synchronization checkpoints for incremental sync
- Structured error reporting
- Connector health monitoring

## Authentication

Both connectors authenticate via the Azure AD OAuth2 client-credentials flow:

```
POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token
```

Required app registration permissions (least privilege):

**Microsoft Sentinel (Azure Security Insights / ARM):**
- `https://management.azure.com/.default`
- Azure RBAC: `Microsoft.SecurityInsights/alerts/read`, `Microsoft.SecurityInsights/incidents/read` on the target resource group/workspace

**Microsoft Defender XDR:**
- `https://api.securitycenter.microsoft.com/.default`
- API permissions: `Alert.Read.All`, `Incident.Read.All`, `Machine.Read.All` (for endpoint inventory), `AdvancedHunting.Read.All` (for hunting queries)

Configure these in `.env`:

```env
# Microsoft Sentinel
MICROSOFT_TENANT_ID=<azure-ad-tenant-id>
MICROSOFT_CLIENT_ID=<app-registration-client-id>
MICROSOFT_CLIENT_SECRET=<client-secret>

Sentinel-specific (ARM):
SENTINEL_SUBSCRIPTION_ID=<azure-subscription-id>
SENTINEL_RESOURCE_GROUP=<resource-group>
SENTINEL_WORKSPACE_NAME=<log-analytics-workspace-name>

# Microsoft Defender XDR
DEFENDER_TENANT_ID=<azure-ad-tenant-id>
DEFENDER_CLIENT_ID=<app-registration-client-id>
DEFENDER_CLIENT_SECRET=<client-secret>
```

## Configuration

Enable live mode only after credentials are provisioned and tested:

```env
SIMULATION_MODE=true
LIVE_CONNECTORS_ENABLED=false

# Microsoft connectors (live mode)
ENABLE_SENTINEL=false
ENABLE_DEFENDER=false
```

When `ENABLE_SENTINEL=true` and `LIVE_CONNECTORS_ENABLED=true`, the Sentinel connector attempts a real token + API call against Azure. It reports `status: live` only on success; otherwise `status: disconnected`.

## Licensing

- **Microsoft Sentinel:** Requires an Azure Log Analytics workspace and Microsoft Sentinel solution enabled. Billing is based on data ingestion and analytics rules.
- **Microsoft Defender XDR:** Requires Microsoft Defender for Endpoint / Defender for Office 365 / Defender for Identity licenses (or Microsoft 365 E5 / security add-ons) and API access enabled.

These are **paid enterprise services**. SentinelForge works fully without them in Simulation Mode.

## Connector status

The connector health endpoint reports one of four statuses:

| Status | Meaning |
|--------|---------|
| `simulated` | Connector returns labeled synthetic data (default, no network calls) |
| `disabled` | Connector feature flag is off |
| `disconnected` | Live mode attempted but connection/auth failed |
| `live` | Real connection tested and succeeded against Microsoft cloud |

A connector is **never** marked `live` unless a real authentication and API call against the actual Microsoft service succeeds.

## API endpoints

```bash
# List all connectors with health
GET /api/v1/connectors

# Connector health
GET /api/v1/connectors/microsoft-sentinel
GET /api/v1/connectors/microsoft-defender-xdr

# Connect (attempts live connection if live_mode enabled)
POST /api/v1/connectors/microsoft-sentinel/connect

# Fetch alerts (simulated by default)
POST /api/v1/connectors/microsoft-sentinel/fetch?limit=50
POST /api/v1/connectors/microsoft-defender-xdr/fetch?limit=50

# Fetch incidents
POST /api/v1/connectors/microsoft-defender-xdr/fetch?limit=50

# Defender XDR advanced hunting (KQL, live mode only)
POST /api/v1/connectors/microsoft-defender-xdr/hunt
  Body: { "query": "DeviceProcessEvents | take 10", "timespan": "P1D" }

# Defender XDR endpoint inventory (live mode only)
GET /api/v1/connectors/microsoft-defender-xdr/endpoints
```

## Mock connectors (no Microsoft cloud access)

When `ENABLE_SENTINEL=false` / `ENABLE_DEFENDER=false` (the default), the connectors run in **simulation mode** and return clearly labeled synthetic alerts (`simulated=true`). This allows full demonstration and testing without any Microsoft cloud subscription or credentials.

## Security boundaries

- Never hardcode client secrets — use `.env` (gitignored) or a secret manager.
- Client secrets and tenant IDs are never logged.
- Live Microsoft integration is disabled by default.
- Do not query production Microsoft tenants from a development instance without authorization.
- All simulated alerts carry `simulated=true` and `source_connector=microsoft_sentinel` / `microsoft_defender_xdr`.

## Limitations

- Live integration is a framework; actual production use requires valid Azure app registrations, API permissions, and testing against real Microsoft tenants.
- Advanced hunting queries use the Defender XDR `/api/advancedqueries/run` endpoint (KQL).
- Sentinel alert retrieval uses the Azure ARM Security Insights API (`2022-07-01-preview`).
- Rate limits and throttling from Microsoft APIs are handled with retries; persistent 429s mark the connector `disconnected`.
