# API Reference

## Base URL
```
http://localhost:8000/api/v1
```

## Authentication

### Login
```http
POST /api/v1/auth/login
Content-Type: application/x-www-form-urlencoded

username=user@example.com&password=password123
```

Response:
```json
{
  "access_token": "eyJ...",
  "refresh_token": "eyJ...",
  "token_type": "bearer"
}
```

### Refresh Token
```http
POST /api/v1/auth/refresh
Content-Type: application/json

{
  "refresh_token": "eyJ..."
}
```

### Get Current User
```http
GET /api/v1/auth/me
Authorization: Bearer <access_token>
```

## Security Events

### List Events
```http
GET /api/v1/events?page=1&page_size=20&search=suspicious&sort_by=event_time&sort_order=desc
```

### Create Event
```http
POST /api/v1/events
Content-Type: application/json

{
  "event_id": "evt-001",
  "event_time": "2026-12-19T10:00:00Z",
  "source": "wazuh",
  "category": "authentication",
  "severity": "high",
  "severity_score": 8,
  "data": {...},
  "simulated": true
}
```

### Get Event
```http
GET /api/v1/events/{event_id}
```

### Update Event
```http
PATCH /api/v1/events/{event_id}
Content-Type: application/json

{
  "status": "investigated"
}
```

### Delete Event
```http
DELETE /api/v1/events/{event_id}
```

## Security Alerts

### List Alerts
```http
GET /api/v1/alerts?page=1&page_size=20&severity=high&status=new
```

### Create Alert
```http
POST /api/v1/alerts
Content-Type: application/json

{
  "alert_id": "alert-001",
  "rule_id": "DR-001",
  "severity": "high",
  "risk_score": 85,
  "status": "new",
  "title": "Suspicious PowerShell Activity",
  "description": "Suspicious PowerShell execution detected",
  "simulated": true
}
```

### Get Alert
```http
GET /api/v1/alerts/{alert_id}
```

### Update Alert
```http
PATCH /api/v1/alerts/{alert_id}
Content-Type: application/json

{
  "status": "under investigation",
  "severity": "critical"
}
```

### Delete Alert
```http
DELETE /api/v1/alerts/{alert_id}
```

## Incidents

### List Incidents
```http
GET /api/v1/incidents?page=1&page_size=20&status=new&severity=critical
```

### Create Incident
```http
POST /api/v1/incidents
Content-Type: application/json

{
  "incident_number": "INC-0001",
  "title": "Suspicious PowerShell Activity",
  "status": "new",
  "severity": "high",
  "assigned_to": "uuid-here",
  "description": "Suspicious PowerShell activity detected on endpoint",
  "root_cause": null,
  "mitre_technique_id": "T1059.001",
  "simulated": true
}
```

### Get Incident
```http
GET /api/v1/incidents/{incident_id}
```

### Update Incident
```http
PATCH /api/v1/incidents/{incident_id}
Content-Type: application/json

{
  "status": "under investigation",
  "severity": "critical",
  "assigned_to": "uuid-here",
  "description": "Updated incident description",
  "root_cause": "Root cause analysis",
  "mitre_technique_id": "T1059.001"
}
```

### Delete Incident
```http
DELETE /api/v1/incidents/{incident_id}
```

## Detection Rules

### List Detection Rules
```http
GET /api/v1/detection-rules?page=1&page_size=20&severity=high&rule_type=native
```

### Create Detection Rule
```http
POST /api/v1/detection-rules
Content-Type: application/json

{
  "rule_id": "DR-001",
  "name": "Suspicious PowerShell Execution",
  "description": "Detects suspicious PowerShell execution",
  "rule_type": "native",
  "content": "process_name: powershell.exe AND command_line: -EncodedCommand",
  "severity": "high",
  "enabled": true,
  "version": 1,
  "required_telemetry": "sysmon.process_create",
  "mitre_technique_id": "T1059.001",
  "investigation_guidance": "Investigate PowerShell execution context",
  "false_positive_considerations": "Legitimate administrative PowerShell usage",
  "config": {}
}
```

### Get Detection Rule
```http
GET /api/v1/detection-rules/{rule_id}
```

### Update Detection Rule
```http
PATCH /api/v1/detection-rules/{rule_id}
Content-Type: application/json

{
  "enabled": false,
  "version": 2
}
```

### Delete Detection Rule
```http
DELETE /api/v1/detection-rules/{rule_id}
```

## Threat Intelligence Indicators

### List Indicators
```http
GET /api/v1/indicators?page=1&page_size=20&indicator_type=ip&source=virustotal
```

### Create Indicator
```http
POST /api/v1/indicators
Content-Type: application/json

{
  "indicator": "198.51.100.23",
  "indicator_type": "ip",
  "source": "virustotal",
  "confidence": 85,
  "score": 85,
  "attribution": "APT29",
  "expires_at": "2026-12-20T10:00:00Z"
}
```

### Get Indicator
```http
GET /api/v1/indicators/{indicator_id}
```

### Update Indicator
```http
PATCH /api/v1/indicators/{indicator_id}
Content-Type: application/json

{
  "confidence": 90,
  "score": 90,
  "expires_at": "2026-12-21T10:00:00Z"
}
```

### Delete Indicator
```http
DELETE /api/v1/indicators/{indicator_id}
```

## MITRE ATT&CK

### List Techniques
```http
GET /api/v1/mitre?page=1&page_size=20&tactic=endpoint
```

### Create Technique
```http
POST /api/v1/mitre
Content-Type: application/json

{
  "technique_id": "T1059.001",
  "name": "PowerShell",
  "tactic": "execution",
  "technique_url": "https://attack.mitre.org/techniques/T1059/001/",
  "version": "12",
  "description": "Adversaries may abuse PowerShell commands and scripts for execution."
}
```

### Get Technique
```http
GET /api/v1/mitre/{technique_id}
```

### Update Technique
```http
PATCH /api/v1/mitre/{technique_id}
Content-Type: application/json

{
  "description": "Updated description"
}
```

### Delete Technique
```http
DELETE /api/v1/mitre/{technique_id}
```

## SLA Policies

### List SLA Policies
```http
GET /api/v1/sla?page=1&page_size=20&severity=critical
```

### Create SLA Policy
```http
POST /api/v1/sla
Content-Type: application/json

{
  "severity": "critical",
  "ack_minutes": 5,
  "investigation_minutes": 30
}
```

### Get SLA Policy
```http
GET /api/v1/sla/{sla_id}
```

### Update SLA Policy
```http
PATCH /api/v1/sla/{sla_id}
Content-Type: application/json

{
  "ack_minutes": 3,
  "investigation_minutes": 20
}
```

### Delete SLA Policy
```http
DELETE /api/v1/sla/{sla_id}
```

## SOAR Playbooks

### List Playbooks
```http
GET /api/v1/soar/playbooks?page=1&page_size=20
```

### Create Playbook
```http
POST /api/v1/soar/playbooks
Content-Type: application/json

{
  "name": "Malware Alert Enrichment",
  "description": "Enrich malware alerts with threat intelligence",
  "steps": [
    {"step_id": "step_1", "name": "Enrich file hash", "type": "enrich", "action": "enrich"},
    {"step_id": "step_2", "name": "Check reputation", "type": "enrich", "action": "enrich"}
  ],
  "enabled": true,
  "requires_approval": false
}
```

### Get Playbook
```http
GET /api/v1/soar/playbooks/{playbook_id}
```

### Update Playbook
```http
PATCH /api/v1/soar/playbooks/{playbook_id}
Content-Type: application/json

{
  "enabled": false,
  "version": 2
}
```

### Delete Playbook
```http
DELETE /api/v1/soar/playbooks/{playbook_id}
```

## SOAR Playbook Execution

### Execute Playbook
```http
POST /api/v1/soar/playbooks/{playbook_id}/execute
Content-Type: application/json

{
  "incident_id": "uuid-here"
}
```

### List Playbook Executions
```http
GET /api/v1/soar/playbooks/{playbook_id}/executions
```

## SOAR Approval Requests

### List Approval Requests
```http
GET /api/v1/soar/approvals?status=pending
```

### Get Approval Request
```http
GET /api/v1/soar/approvals/{approval_id}
```

### Approve/Reject Approval Request
```http
POST /api/v1/soar/approvals/{approval_id}/decide
Content-Type: application/json

{
  "status": "approved"
}
```

## Threat Intelligence Indicators

### List Indicators
```http
GET /api/v1/intelligence/indicators?page=1&page_size=20&indicator_type=ip&source=virustotal
```

### Create Indicator
```http
POST /api/v1/intelligence/indicators
Content-Type: application/json

{
  "indicator": "198.51.100.23",
  "indicator_type": "ip",
  "source": "virustotal",
  "confidence": 85,
  "score": 85,
  "attribution": "APT29",
  "expires_at": "2026-12-20T10:00:00Z"
}
```

### Get Indicator
```http
GET /api/v1/intelligence/indicators/{indicator_id}
```

### Update Indicator
```http
PATCH /api/v1/intelligence/indicators/{indicator_id}
Content-Type: application/json

{
  "confidence": 90,
  "score": 90,
  "expires_at": "2026-12-21T10:00:00Z"
}
```

### Delete Indicator
```http
DELETE /api/v1/intelligence/indicators/{indicator_id}
```

## Threat Hunting

### List Hunting Queries
```http
GET /api/v1/threat-hunting/queries
```

### Create Hunting Query
```http
POST /api/v1/threat-hunting/queries
Content-Type: application/json

{
  "name": "Suspicious PowerShell Activity",
  "description": "Detect suspicious PowerShell execution",
  "query_type": "kql",
  "query_text": "DeviceProcessEvents | where ProcessName == 'powershell.exe'",
  "enabled": true,
  "requires_approval": false
}
```

### Get Hunting Query
```http
GET /api/v1/threat-hunting/queries/{query_id}
```

### Create Hunting Hypothesis
```http
POST /api/v1/threat-hunting/hypotheses
Content-Type: application/json

{
  "title": "Suspicious PowerShell Activity",
  "description": "Detect suspicious PowerShell execution",
  "hypothesis_text": "Suspicious PowerShell execution detected on endpoint",
  "status": "open"
}
```

### Get Hypothesis
```http
GET /api/v1/threat-hunting/hypotheses/{hypothesis_id}
```

### List Hypotheses
```http
GET /api/v1/threat-hunting/hypotheses
```

## Connector Health

### List Connectors
```http
GET /api/v1/connectors
```

### Get Connector Health
```http
GET /api/v1/connectors/{connector}
```

### Connect Connector
```http
POST /api/v1/connectors/{name}/connect
```

### Disconnect Connector
```http
POST /api/v1/connectors/{name}/disconnect
```

### Fetch Alerts from Connector
```http
POST /api/v1/connectors/{name}/fetch
Content-Type: application/json

{
  "limit": 100,
  "since": "2026-12-19T08:00:00Z"
}
```

### Get Connector Alerts
```http
GET /api/v1/connectors/{name}/alerts?limit=100
```

## Connector Health Records

### List Connector Health Records
```http
GET /api/v1/connectors/records?page=1&page_size=20
```

### Create Connector Health Record
```http
POST /api/v1/connectors/records
Content-Type: application/json

{
  "connector": "wazuh",
  "status": "live",
  "last_sync": "2026-12-19T10:00:00Z",
  "error_message": null
}
```

### Get Connector Health Record
```http
GET /api/v1/connectors/records/{item_id}
```

### Update Connector Health Record
```http
PATCH /api/v1/connectors/records/{item_id}
Content-Type: application/json

{
  "status": "live",
  "last_sync": "2026-12-19T11:00:00Z",
  "error_message": null
}
```

### Delete Connector Health Record
```http
DELETE /api/v1/connectors/records/{item_id}
```

## Reports

### List Reports
```http
GET /api/v1/reports?page=1&page_size=20&report_type=incident
```

### Create Report
```http
POST /api/v1/reports
Content-Type: application/json

{
  "report_type": "incident",
  "title": "Incident Report INC-0001",
  "generated_by": "uuid-here",
  "format": "json",
  "file_path": "/reports/INC-0001.json"
}
```

### Get Report
```http
GET /api/v1/reports/{report_id}
```

### Update Report
```http
PATCH /api/v1/reports/{report_id}
Content-Type: application/json

{
  "file_path": "/api/v1/reports/{report_id}/file"
}
```

### Delete Report
```http
DELETE /api/v1/reports/{report_id}
```

## Error Responses

All API errors return a consistent error response:

```json
{
  "error": "error_code",
  "message": "Human readable error message",
  "details": {},
  "timestamp": "2026-12-19T10:00:00Z"
}
```

### Common Error Codes

| Error Code | HTTP Status | Description |
|------------|-------------|-------------|
| `validation_error` | 422 | Request validation failed |
| `not_found` | 404 | Resource not found |
| `unauthorized` | 401 | Authentication required |
| `forbidden` | 403 | Insufficient permissions |
| `rate_limited` | 429 | Too many requests |
| `internal_error` | 500 | Internal server error |

## Rate Limiting

| Endpoint | Limit | Window |
|----------|-------|--------|
| Authentication | 10 requests | 1 minute |
| General API | 100 requests | 1 minute |
| Ingestion | 100 requests | 1 minute |

## Authentication

All API endpoints (except login) require authentication using JWT Bearer tokens:

```http
Authorization: Bearer <access_token>
```

### Roles and Permissions

| Role | Permissions |
|------|-------------|
| SOC Analyst L1 | events:read, alerts:read, alerts:update:own, incidents:read, incidents:create, notes:create, hunting:read, intelligence:read |
| SOC Analyst L2 | events:read, alerts:read, alerts:update, incidents:read, incidents:update, incidents:escalate, notes:create, notes:update, evidence:create, hunting:read, hunting:create, intelligence:read |
| SOC Analyst L3 | events:read, alerts:read, alerts:update, incidents:read, incidents:update, incidents:escalate, incidents:close, notes:create, notes:update, evidence:create, evidence:update, hunting:read, hunting:create, hunting:execute, intelligence:read, detection:read, detection:update, soar:read, soar:execute |
| SOC Manager | events:read, alerts:read, alerts:update, incidents:read, incidents:update, incidents:escalate, incidents:close, notes:create, notes:update, evidence:create, evidence:update, evidence:delete, hunting:read, hunting:create, hunting:execute, intelligence:read, detection:read, detection:update, soar:read, soar:execute, soar:approve, sla:read, sla:update, reports:read, reports:create, users:read, connectors:read |
| Administrator | All permissions |
| Read-only Auditor | events:read, alerts:read, incidents:read, audit:read, reports:read, connectors:read |
