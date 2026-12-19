# Sysmon Windows Lab Configuration

**Component:** Sysmon endpoint monitoring  
**Integration:** SentinelForge SysmonConnector (simulation mode by default)  
**Status:** Documented reference configuration — not applied to any real host

## Overview

This document describes a representative Sysmon configuration for a Windows lab
environment used to validate SentinelForge endpoint monitoring. Sysmon
(System Monitor) is a Windows system service and device driver that logs
process creation, network connections, file creation, registry changes, and
DNS activity to the Windows Event Log.

SentinelForge ingests these logs via the SysmonConnector, which parses Sysmon
XML events (Event IDs 1, 3, 11, 13, 22) into normalized security events.

## Sysmon installation (lab host)

1. Download Sysmon from Microsoft Sysinternals.
2. Install with a configuration XML:
   ```powershell
   sysmon64.exe -i sysmonconfig.xml -accepteula
   ```
3. Verify the service is running:
   ```powershell
   Get-Service Sysmon64
   ```
4. Confirm events appear in Event Viewer:
   `Applications and Services Logs → Microsoft → Windows → Sysmon → Operational`

## Representative Sysmon configuration (sysmonconfig.xml)

The config below captures the event types SentinelForge parses. It is a
starting point; tune exclusions for your lab to reduce noise.

```xml
<Sysmon schemaversion="4.80">
  <EventFiltering>
    <!-- Event ID 1: Process creation -->
    <RuleGroup name="processcreation" groupRelation="or">
      <ImageCreate onmatch="include"/>
    </RuleGroup>

    <!-- Event ID 3: Network connection -->
    <RuleGroup name="networkconnection" groupRelation="or">
      <NetworkConnect onmatch="include"/>
    </RuleGroup>

    <!-- Event ID 11: File creation -->
    <RuleGroup name="filecreation" groupRelation="or">
      <FileCreate onmatch="include"/>
    </RuleGroup>

    <!-- Event ID 13: Registry value set -->
    <RuleGroup name="registry" groupRelation="or">
      <RegistryValue set onmatch="include"/>
    </RuleGroup>

    <!-- Event ID 22: DNS query -->
    <RuleGroup name="dns" groupRelation="or">
      <DnsQuery onmatch="include"/>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
```

## Exporting Sysmon logs for SentinelForge

SentinelForge's SysmonConnector reads imported sample logs from
`sample-logs/sysmon/*.json` in simulation mode. To export real lab logs for
offline analysis:

```powershell
# Export Sysmon operational log to EVTX
wevtutil ee Microsoft-Windows-Sysmon/Operational sysmon.evtx

# Convert EVTX to JSON (using a tool such as evtx2json or similar)
# Then place the JSON under sample-logs/sysmon/ for ingestion
```

Only import logs from systems you own or have explicit authorization to monitor.

## Connecting a remote VM to SentinelForge (live mode)

Live mode is disabled by default. To connect a remote Windows VM:

1. Install Sysmon on the VM.
2. Forward Sysmon events to a central collector (Windows Event Forwarding,
   or a syslog/HTTP forwarder).
3. Set `ENABLE_SYSMON=true` and provide the collector endpoint via
   `SYSMON_VM_HOST` / `SYSMON_VM_PORT` in `.env`.
4. Set `LIVE_CONNECTORS_ENABLED=true` to allow live connector connections.
5. The connector will attempt to connect and will only report `status: live`
   after a successful real connection test.

## Security boundaries

- Do not capture traffic or logs from networks/hosts without explicit
  authorization.
- Live Sysmon integration is opt-in and disabled by default.
- Never mark a connector 'live' unless tested against the actual source.
- All sample logs in `sample-logs/` are synthetic and labeled `simulated=true`.

## Limitations

- Sysmon XML parsing covers Event IDs 1, 3, 11, 13, 22 only.
- Live remote-VM connection is a placeholder; actual WinRM/sysmon-forwarding
  integration must be implemented and tested before live mode is used.
- Resource-intensive live monitoring is optional and off by default.
