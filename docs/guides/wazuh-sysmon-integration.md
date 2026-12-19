# Wazuh and Sysmon Integration Guide

## Overview

SentinelForge integrates with Wazuh and Sysmon for endpoint security monitoring.

## Wazuh Integration

### Configuration

1. Navigate to **Connector Configuration** in the left navigation
2. Click **Add Connector**
3. Select **Wazuh** as connector type
4. Fill in configuration:
   - API URL
   - API key or username/password
   - Enabled: true
5. Click **Create**

### Authentication

Wazuh uses API key or username/password authentication:

1. Generate API key in Wazuh manager
2. Configure connector with API key or username/password
3. Test connection

### Supported Operations

- Alert retrieval with pagination
- Incremental synchronization
- Connection health monitoring
- Retry logic
- Duplicate prevention

### Example Configuration

```yaml
connector_name: wazuh-manager-01
api_url: https://wazuh-manager:55000
api_key: your-api-key
enabled: true
live_mode: false
```

### Wazuh Alert Mapping

Wazuh rule levels are mapped to SentinelForge severity:

| Wazuh Rule Level | SentinelForge Severity |
|------------------|------------------------|
| 0-2 | Low |
| 3-5 | Medium |
| 6-9 | High |
| 10-15 | Critical |

## Sysmon Integration

### Configuration

1. Navigate to **Connector Configuration** in the left navigation
2. Click **Add Connector**
3. Select **Sysmon** as connector type
4. Fill in configuration:
   - Sample logs directory
   - Enabled: true
5. Click **Create**

### Sysmon Parser Support

SentinelForge parsers support the following Sysmon event IDs:

| Event ID | Description | MITRE ATT&CK |
|----------|-------------|--------------|
| 1 | Process Creation | T1059 |
| 3 | Network Connection | T1071 |
| 11 | File Creation | T1562 |
| 13 | Registry Value Set | T1112 |
| 22 | DNS Query | T1071 |

### Sample Sysmon Configuration

```xml
<EventFiltering>
  <RuleGroup name="processcreation" groupRelation="or">
    <ImageCreate onmatch="include"/>
  </RuleGroup>
  <RuleGroup name="networkconnection" groupRelation="or">
    <NetworkConnect onmatch="include"/>
  </RuleGroup>
  <RuleGroup name="filecreation" groupRelation="or">
    <FileCreate onmatch="include"/>
  </RuleGroup>
  <RuleGroup name="registry" groupRelation="or">
    <RegistryValue set onmatch="include"/>
  </RuleGroup>
  <RuleGroup name="dns" groupRelation="or">
    <DnsQuery onmatch="include"/>
  </RuleGroup>
</EventFiltering>
```

### Supported Sysmon Event Types

| Event ID | Description | Fields Extracted |
|----------|-------------|------------------|
| Event ID 1 | Process Creation | Process name, path, command line, PID, parent PID, parent process, user, hash |
| Event ID 3 | Network Connection | Process name, path, source IP, source port, destination IP, destination port, protocol |
| Event ID 11 | File Creation | Process name, target filename, creation time |
| Event ID 13 | Registry Value Set | Process name, registry key, value name |
| Event ID 22 | DNS Query | Process name, query name, query type, response |

### Sysmon Lab Configuration

For a Windows lab environment:

1. Install Sysmon on Windows endpoints
2. Configure Sysmon with appropriate event capture
3. Export Sysmon logs to JSON format
4. Place logs in `sample-logs/sysmon/` directory
5. Configure Wazuh connector to read sample logs

## Troubleshooting Wazuh/Sysmon

| Issue | Solution |
|-------|----------|
| Connector disconnected | Check API URL and credentials |
| No alerts retrieved | Check Wazuh manager and rules |
| Malformed logs | Check log format and parsing |
| High latency | Check network and API limits |

## Security Considerations

- Never hardcode credentials
- Use environment variables for secrets
- Rotate API keys regularly
- Monitor connector health
- Review connector logs regularly

## Troubleshooting

| Issue | Solution |
|-------|----------|
| Authentication failed | Check API key or credentials |
| Connector disconnected | Check network connectivity |
| No alerts retrieved | Check connector permissions and filters |
| High latency | Check network and API limits |
| Malformed logs | Check log format and parsing |