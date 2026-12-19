# Detection Engineering Guide

## Overview

SentinelForge includes a modular detection engineering engine that supports Sigma rules, native detection rules, KQL queries, and YARA rules.

## Detection Rule Types

### Native Rules

Native detection rules use a simple condition language:

- Equality: `field: value`
- Comparison: `field: > value`, `field: < value`, `field: >= value`, `field: <= value`
- IN: `field: IN value1,value2,value3`
- Regex: `field: REGEX regex_pattern`
- EXISTS: `field: EXISTS`
- AND: `condition1 AND condition2`
- OR: `condition1 OR condition2`
- NOT: `NOT condition`

### Sigma Rules

Sigma rules use the Sigma rule format:

```yaml
title: Suspicious PowerShell Execution
id: DR-001
status: production
description: Detects suspicious PowerShell execution
rule_type: native
severity: high
content: |
  process_name: powershell.exe
  command_line:
    - -EncodedCommand
    - -enc
    - -ExecutionPolicy Bypass
required_telemetry: sysmon.process_create
mitre_technique_id: T1059.001
investigation_guidance: Investigate PowerShell execution context
false_positive_considerations: Legitimate administrative PowerShell usage
```

### KQL Queries

KQL queries for Microsoft Sentinel and Defender advanced hunting:

```kql
// Suspicious PowerShell Execution
DeviceProcessEvents
| where ProcessName == "powershell.exe"
| where CommandLine contains "-EncodedCommand" or CommandLine.contains("-enc")
| project Timestamp, DeviceName, UserName, FileName, CommandLine, ProcessId
| sort by Timestamp desc
```

### YARA Rules

YARA rules for file scanning:

```yara
rule Suspicious_PowerShell_EncodedCommand {
    meta:
        description = "Detects encoded PowerShell commands"
        severity = "high"
        mitre_attck = "T1059.001"
    strings:
        $encoded = "-EncodedCommand"
        $enc = "-enc"
        $bypass = "ExecutionPolicy Bypass"
    condition:
        any of ($encoded, $enc, $bypass)
}
```

## Creating Detection Rules

### Native Rules

1. Navigate to **Detection Rule Management**
2. Click **Create Rule**
3. Fill in rule details:
   - Rule ID
   - Name
   - Description
   - Rule type (native, sigma, kql, yara)
   - Content
   - Severity
   - Required telemetry
   - MITRE ATT&CK technique ID
   - Investigation guidance
   - False positive considerations
   - Config
4. Click **Create**

### Sigma Rules

1. Follow the same process as native rules
2. Set rule type to `sigma`
3. Provide Sigma rule content in the content field

### KQL Rules

1. Follow the same process as native rules
2. Set rule type to `kql`
3. Provide KQL query in the content field

### YARA Rules

1. Follow the same process as native rules
2. Set rule type to `yara`
3. Provide YARA rule content in the content field

## Rule Versioning

Detection rules support versioning:

1. Click on a detection rule to view details
2. Click **Edit**
3. Update the rule content
4. Increment the version number
5. Click **Update**

## Rule Enabling/Disabling

1. Click on a detection rule to view details
2. Toggle the **Enabled** switch
3. Click **Save**

## Detection Execution History

1. Navigate to **Detection Rule Management**
2. Click on a detection rule to view details
3. View detection execution history

## Detection Rule Validation

Each detection rule includes:

- Unique rule ID
- Description
- Severity
- Required telemetry
- MITRE ATT&CK mapping
- Investigation guidance
- False-positive considerations
- Positive and negative test fixtures

## Detection Rule Categories

| Category | Count | Examples |
|----------|-------|----------|
| Endpoint | 8 | PowerShell execution, credential dumping, LSASS access, unauthorized apps |
| Authentication | 6 | Brute force, password spraying, account lockout |
| Network | 6 | Suspicious outbound connections, DNS tunneling, RDP |
| File Integrity | 3 | System file modification, sensitive file access |
| Identity | 3 | Privilege change, new admin account, new user account |
| Email | 2 | Phishing attachments, phishing URL clicks |
| Cloud | 2 | Console access from unusual location, security group modification |
| Impact | 2 | Ransomware file modification patterns |
| Defense Evasion | 2 | Security software disabled, firewall rule disabled |

Total: 30+ detection rules

## Testing Detection Rules

### Positive Test Fixtures

Each detection rule includes positive test fixtures that should trigger the rule.

### Negative Test Fixtures

Each detection rule includes negative test fixtures that should not trigger the rule.

### Validating Rules

1. Navigate to **Detection Rule Management**
2. Click on a detection rule to view details
3. Review test fixtures
4. Run tests to validate the rule