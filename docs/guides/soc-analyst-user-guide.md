# SOC Analyst User Guide

## Overview

SentinelForge is a comprehensive SOC platform that provides centralized threat monitoring, SIEM, EDR, detection engineering, automated incident response, and AI-assisted investigations.

This guide covers the day-to-day tasks of SOC analysts using SentinelForge.

## Getting Started

### Logging In

1. Navigate to `http://localhost:3000`
2. Enter your credentials
3. Click "Login"

### Dashboard Overview

The SOC Command Center dashboard provides:

- **Total Security Alerts**: Total number of security alerts
- **Active Incidents**: Number of active incidents
- **Critical Threats**: Number of critical threats
- **Monitored Endpoints**: Number of monitored endpoints
- **Connector Health**: Connector health status
- **Alert Trends**: Alert trends over time
- **Incident Severity Distribution**: Incident severity breakdown
- **Threat Categories**: Threat category distribution
- **MITRE ATT&CK Coverage**: MITRE ATT&CK coverage matrix
- **SLA Compliance**: SLA compliance percentage
- **MTTD/MTTR**: Mean time to detect/respond
- **False Positive Rate**: False positive percentage

## Event Management

### Viewing Security Events

1. Navigate to **Security Events** in the left navigation
2. Use filters to narrow down events
3. Click on an event to view details

### Filtering Events

Use the filter options to filter events by:
- Source
- Category
- Severity
- Time range

### Searching Events

Use the search box to search for specific events by:
- Event ID
- Source
- Category
- Severity

## Alert Management

### Viewing Alerts

1. Navigate to **Alert Management** in the left navigation
2. Use filters to narrow down alerts
3. Click on an alert to view details

### Alert States

- **New**: New alert, not yet reviewed
- **Assigned**: Assigned to an analyst
- **Under Investigation**: Being investigated
- **Escalated**: Escalated to higher level
- **Contained**: Contained
- **Remediated**: Remediated
- **Resolved**: Resolved
- **Closed**: Closed

### Assigning Alerts

1. Click on an alert to view details
2. Click **Assign**
3. Select an analyst from the dropdown
4. Click **Assign**

## Incident Management

### Creating Incidents

1. Navigate to **Incident Management** in the left navigation
2. Click **Create Incident**
3. Fill in the incident details
4. Click **Create**

### Incident Lifecycle

| Status | Description |
|--------|-------------|
| New | New incident, not yet assigned |
| Assigned | Assigned to an analyst |
| Under Investigation | Being investigated |
| Escalated | Escalated to higher level |
| Contained | Contained |
| Remediated | Remediated |
| Resolved | Resolved |
| Closed | Closed |

### Incident Assignment

1. Click on an incident to view details
2. Click **Assign**
3. Select an analyst from the dropdown
4. Click **Assign**

### Investigation Notes

1. Click on an incident to view details
2. Click **Add Note**
3. Enter your note
4. Click **Save**

### Evidence Collection

1. Click on an incident to view details
2. Click **Add Evidence**
3. Select the evidence file
4. Click **Upload**

## Threat Hunting

### Creating Hunting Queries

1. Navigate to **Threat Hunting** in the left navigation
2. Click **Create Query**
3. Fill in the query details
4. Click **Create**

### Executing Hunting Queries

1. Click on a hunting query to view details
2. Click **Execute**
3. Review the results

### Creating Hypotheses

1. Navigate to **Threat Hunting** in the left navigation
2. Click **Create Hypothesis**
3. Fill in the hypothesis details
4. Click **Create**

## AI Copilot

The AI SOC copilot provides AI-assisted investigation capabilities:

### Alert Summarization

1. Click on an alert to view details
2. Click **AI Copilot**
3. Select **Summarize Alert**
4. Review the AI-generated summary

### Incident Timeline Summarization

1. Click on an incident to view details
2. Click **AI Copilot**
3. Select **Summarize Timeline**
4. Review the AI-generated summary

### Severity Recommendations

1. Click on an alert to view details
2. Click **AI Copilot**
3. Select **Severity Recommendation**
4. Review the AI-generated recommendation

### MITRE ATT&CK Mapping Suggestions

1. Click on an alert to view details
2. Click **AI Copilot**
3. Select **MITRE ATT&CK Mapping**
4. Review the AI-generated suggestions

### KQL Query Generation

1. Click **AI Copilot** in the navigation
2. Select **KQL Query Generation**
3. Enter your query requirements
4. Review the generated KQL query

## Best Practices

### Incident Response

1. **Triage Quickly**: Assess alerts quickly to determine severity
2. **Assign Appropriately**: Assign incidents to analysts with appropriate skills
3. **Document Everything**: Document all investigation steps and findings
4. **Escalate When Needed**: Escalate incidents that require higher-level expertise
5. **Document Root Cause**: Document root cause for all resolved incidents

### Threat Hunting

1. **Start with Hypotheses**: Form hypotheses based on known threats
2. **Use Multiple Data Sources**: Correlate data from multiple sources
3. **Document Findings**: Document all findings, even negative results
4. **Share Findings**: Share findings with the team
5. **Update Detection Rules**: Update detection rules based on findings

### Incident Response

1. **Contain Quickly**: Contain threats quickly to prevent spread
2. **Collect Evidence**: Collect evidence for investigation
3. **Document Everything**: Document all investigation steps
4. **Communicate**: Keep stakeholders informed
5. **Learn from Incidents**: Use incidents to improve detection and response

## Support

For issues, please open a GitHub issue with:
- Description of the issue
- Steps to reproduce
- Screenshots (if applicable)
- Browser and version