# Threat Hunting Guide

## Overview

SentinelForge includes a professional threat hunting workspace that supports structured searches across normalized events, endpoints, users, processes, network activity, and threat intelligence indicators.

## Threat Hunting Workspace

### Creating Hunting Queries

1. Navigate to **Threat Hunting** in the left navigation
2. Click **Create Query**
3. Fill in query details:
   - Query name
   - Description
   - Query type (KQL, Sigma, native)
   - Query content
   - Tags
4. Click **Create**

### Executing Hunting Queries

1. Navigate to **Threat Hunting** in the left navigation
2. Click on a hunting query to view details
3. Click **Execute**
4. Review query results

### Saved Queries

Saved queries can be reused for repeated hunting sessions:

1. Navigate to **Threat Hunting**
2. Click on a saved query
3. Click **Execute**

### Search History

View search history to see previously executed searches:

1. Navigate to **Threat Hunting**
2. Click **Search History**
3. View search history

## Predefined Hunting Queries

SentinelForge includes 20+ documented defensive hunting queries:

### Endpoint Hunting

| Query | Description | MITRE ATT&CK |
|-------|-------------|--------------|
| Suspicious PowerShell Execution | Detects suspicious PowerShell execution | T1059.001 |
| Credential Dumping | Detects LSASS access for credential dumping | T1003 |
| Unauthorized Application | Detects unauthorized application installation | T1547 |
| Suspicious Process Execution | Detects suspicious process execution | T1059 |
| Security Software Disabled | Detects security software disabled | T1562 |

### Authentication Hunting

| Query | Description | MITRE ATT&CK |
|-------|-------------|--------------|
| Brute Force | Detects authentication brute force | T1110 |
| Password Spraying | Detects password spraying | T1110.003 |
| Account Lockout | Detects account lockout | T1110 |
| Privilege Change | Detects privilege change | T1098 |
| New Admin Account | Detects new admin account creation | T1136 |

### Network Hunting

| Query | Description | MITRE ATT&CK |
|-------|-------------|--------------|
| Suspicious DNS | Detects suspicious DNS queries | T1071 |
| Suspicious Network Connection | Detects suspicious network connections | T1071 |
| RDP Activity | Detects RDP connections | T1021.001 |
| SMB Access | Detects SMB access | T1021.002 |

### Network Hunting

| Query | Description | MITRE ATT&CK |
|-------|-------------|--------------|
| Suspicious DNS | Detects suspicious DNS queries | T1071 |
| Suspicious Network Connection | Detects suspicious network connections | T1071 |
| RDP Activity | Detects RDP connections | T1021.001 |

### Email Hunting

| Query | Description | MITRE ATT&CK |
|-------|-------------|--------------|
| Phishing Attachments | Detects phishing email attachments | T1566.001 |
| Phishing URLs | Detects phishing URL clicks | T1566.002 |

### Cloud Hunting

| Query | Description | MITRE ATT&CK |
|-------|-------------|--------------|
| Unusual Console Access | Detects unusual cloud console access | T1078 |
| Suspicious API Call | Detects suspicious API calls | T1078 |

## Creating Hunting Hypotheses

1. Navigate to **Threat Hunting** in the left navigation
2. Click **Create Hypothesis**
3. Fill in hypothesis details:
   - Title
   - Description
   - Hypothesis text
4. Click **Create**

### Testing Hypotheses

1. Navigate to **Threat Hunting** > **Hypotheses**
2. Click on a hypothesis to view details
3. Click **Test**
4. Review results

## Creating Incident from Hunting Findings

1. Navigate to **Threat Hunting**
2. Click on a hunting result
3. Click **Create Incident**
4. Fill in incident details
5. Click **Create**

## Best Practices

### Threat Hunting Best Practices

1. **Start with Hypotheses**: Form hypotheses based on known threats
2. **Use Multiple Data Sources**: Correlate data from multiple sources
3. **Document Findings**: Document all findings, even negative results
4. **Share Findings**: Share findings with the team
5. **Update Detection Rules**: Update detection rules based on findings

### Common Hunting Patterns

1. **Lateral Movement**: Look for lateral movement between endpoints
2. **Data Exfiltration**: Look for large data transfers
3. **Credential Dumping**: Look for LSASS access
4. **Persistence**: Look for persistence mechanisms
5. **Command and Control**: Look for C2 communication

## Saved Queries

Saved queries can be reused for repeated hunting:

1. Navigate to **Threat Hunting**
2. Click on a saved query
3. Click **Execute**

## Search History

View search history to see previously executed searches:

1. Navigate to **Threat Hunting**
2. Click **Search History**
3. View search history

## Best Practices

### Threat Hunting Best Practices

1. **Start with Hypotheses**: Form hypotheses based on known threats
2. **Use Multiple Data Sources**: Correlate data from multiple sources
3. **Document Findings**: Document all findings, even negative results
4. **Share Findings**: Share findings with the team
5. **Update Detection Rules**: Update detection rules based on findings