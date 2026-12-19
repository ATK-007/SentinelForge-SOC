# SentinelForge — Enterprise SOC & AI-Powered Threat Defense Platform

<div align="center">

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115.6-green.svg)](https://fastapi.tiangolo.com/)
[![React 18](https://img.shields.io/badge/React-18-blue.svg)](https://reactjs.org/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-v3-blue.svg)](https://tailwindcss.com/)
[![shadcn/ui](https://img.shields.io/badge/shadcn/ui-0.x-black.svg)](https://ui.shadcn.com/)
[![PostgreSQL 15](https://img.shields.io/badge/PostgreSQL-15-blue.svg)](https://www.postgresql.org/)
[![Redis 7](https://img.shields.io/badge/Redis-7-red.svg)](https://redis.io/)
[![Celery](https://img.shields.io/badge/Celery-5.4-blue.svg)](https://docs.celeryq.dev/)
[![Docker Compose](https://img.shields.io/badge/Docker_Compose-3.8-blue.svg)](https://docs.docker.com/compose/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%2CK-v12-green.svg)](https://attack.mitre.org/)
[![Wazuh](https://img.shields.io/badge/Wazuh-4.x-blue.svg)](https://wazuh.com/)
[![Microsoft Sentinel](https://img.shields.io/badge/Microsoft%20Sentinel-blue.svg)](https://azure.microsoft.com/en-us/products/microsoft-sentinel/)
[![Microsoft Defender XDR](https://img.shields.io/badge/Defender%20XDR-blue.svg)](https://www.microsoft.com/en-us/security/business/microsoft-365-defender)
[![VirusTotal](https://img.shields.io/badge/VirusTotal-yellow.svg)](https://www.virustotal.com/)
[![AbuseIPDB](https://img.shields.io/badge/AbuseIPDB-blue.svg)](https://www.abuseipdb.com/)
[![MISP](https://img.shields.io/badge/MISP-red.svg)](https://www.misp-project.org/)
[![NVIDIA API](https://img.shields.io/badge/NVIDIA%20API-blue.svg)](https://developer.nvidia.com/)
[![GitHub Actions](https://img.shields.io/badge/GitHub%20Actions-CI%2FCD-blue.svg)](https://github.com/features/actions)
[![Semgrep](https://img.shields.io/badge/Semgrep-SEC-blue.svg)](https://semgrep.dev/)
[![Gitleaks](https://img.shields.io/badge/Gitleaks-SEC-red.svg)](https://github.com/gitleaks/gitleaks)
[![Trivy](https://img.shields.io/badge/Trivy-SEC-green.svg)](https://trivy.dev/)
[![Semaphore](https://img.shields.io/badge/SEMVER-2.0-blue.svg)](https://semver.org/)

</div>

## 🎯 Overview

**SentinelForge** is a comprehensive enterprise Security Operations Center (SOC) platform that integrates SIEM, EDR, security monitoring, threat detection, threat intelligence, incident management, AI-assisted investigation, SOAR automation, threat hunting, and security reporting into a single, cohesive platform.

Built with a **simulation-first architecture**, SentinelForge works without paid enterprise subscriptions, making it ideal for cybersecurity education, portfolio demonstrations, and local lab environments.

## 🚀 Key Features

| Feature | Description |
|---------|-------------|
| 🔍 **SIEM Integration** | Microsoft Sentinel & Wazuh connectors for centralized security event collection |
| 🛡️ **EDR Integration** | Microsoft Defender XDR for endpoint detection and response |
| 🖥️ **Endpoint Monitoring** | Sysmon and Wazuh agents for endpoint telemetry |
| 🌐 **Network Monitoring** | Suricata, Zeek, and firewall log analysis |
| 🎯 **Detection Engineering** | 30+ validated Sigma, KQL, and YARA detection rules |
| 🔍 **Threat Intelligence** | VirusTotal, AbuseIPDB, and MISP integration |
| 🎯 **MITRE ATT&CK** | Complete ATT&CK Enterprise mapping and coverage matrix |
| 🧠 **Behavioral Analytics** | User and entity behavior analytics (UEBA) |
| 📊 **Risk Scoring** | Dynamic, explainable risk scoring with correlation |
| 📋 **Incident Management** | Full L1/L2/L3 investigation workflow with SLA tracking |
| 🤖 **AI SOC Copilot** | NVIDIA-powered AI assistant for investigation assistance |
| 🤖 **SOAR Automation** | 10+ automated defensive playbooks with human approval |
| 🔍 **Threat Hunting** | Structured hunting workspace with 20+ queries |
| 📊 **SOC Dashboards** | Premium responsive dashboards with real-time metrics |
| 📊 **Reporting** | Incident, executive, and shift handover reports |
| 🔐 **Security** | RBAC, audit logging, secure authentication |
| 🔧 **DevSecOps** | Automated testing, GitHub Actions CI/CD |
| 🐳 **Deployment** | Docker Compose for reproducible deployment |
| 📊 **GitHub Publishing** | Automated repository publishing and portfolio integration |

## 📊 System Architecture

```mermaid
flowchart TD
    subgraph TELEMETRY["Telemetry Sources"]
        ENDPOINT[Endpoint<br/>Sysmon, Windows events, Linux auth]
        NETWORK[Network<br/>Suricata EVE, Zeek, firewall logs]
        IDENTITY[Identity<br/>AD auth, email, cloud audit]
        CLOUD[Cloud<br/>Azure AD, Microsoft 365 audit]
    end

    subgraph INGEST["Ingestion & Normalization Layer"]
        API[REST Ingestion API]
        NORM[Event Normalization Pipeline]
        SCHEMA[Common Event Schema<br/>OCSF-inspired]
        DLQ[Dead-letter queue]
    end

    subgraph CORE["SentinelForge Core<br/>FastAPI + PostgreSQL + Redis + Celery"]
        AUTH[Authentication & RBAC]
        DETECT[Detection Engine<br/>Sigma, KQL, YARA]
        CORR[Event Correlation<br>& Risk Scoring]
        TI[Threat Intel<br/>VirusTotal, AbuseIPDB, MISP]
        MITRE[MITRE ATT&CK Mapping]
        UBA[User & Entity<br>Behavior Analytics]
        INC[Incident & SLA<br>Management]
        SOAR[SOAR Playbook Engine]
        AI[AI SOC Copilot<br/>NVIDIA API, optional]
    end

    subgraph SIEM_EDR["External SIEM / EDR Connectors<br/>(optional, simulated by default)"]
        WAZUH[Wazuh]
        SENTINEL[Microsoft Sentinel]
        DEFENDER[Microsoft Defender XDR]
    end

    subgraph UI["Frontend<br/>React + TypeScript + shadcn/ui"]
        DASH[SOC Command Center<br/>Dashboard]
        EVENTS[Event Explorer]
        INCIDENTS[Incident Management]
        HUNT[Threat Hunting Workspace]
        COPILOT[AI Copilot Chat]
        PLAYBOOKS[SOAR Playbooks]
        REPORTS[Reports & Analytics]
    end

    TELEMETRY --> INGEST
    INGEST --> CORE
    CORE --> SIEM_EDR
    CORE --> UI
    SIEM_EDR -.->|Simulated by default| INGEST
```

## 🛠 Technology Stack

| Component | Technology |
|-----------|------------|
| **Frontend** | React 18, TypeScript, Tailwind CSS, shadcn/ui |
| **Backend** | Python 3.12, FastAPI |
| **ORM** | SQLAlchemy 2.0 |
| **Database** | PostgreSQL 15 |
| **Migrations** | Alembic |
| **Cache** | Redis 7 |
| **Background Workers** | Celery 5.4 |
| **SIEM** | Microsoft Sentinel, Wazuh |
| **EDR** | Microsoft Defender XDR |
| **Monitoring** | Sysmon, Suricata, Zeek |
| **Detection** | Sigma, KQL, YARA |
| **Intelligence** | VirusTotal, AbuseIPDB, MISP |
| **AI** | NVIDIA API, RAG |
| **SOAR** | Shuffle, Azure Logic Apps |
| **Visualization** | Recharts, Grafana |
| **Authentication** | JWT, RBAC |
| **Testing** | Pytest, Playwright |
| **Security Scanning** | Semgrep, Bandit, Gitleaks, Trivy |
| **Containerization** | Docker Compose |
| **CI/CD** | GitHub Actions |
| **Version Control** | Git, GitHub CLI |

## 📊 SOC Incident Lifecycle

```mermaid
flowchart LR
    New[New] --> Assigned[Assigned]
    Assigned --> Investigating[Under Investigation]
    Investigating --> Escalated[Escalated]
    Escalated --> Contained[Contained]
    Contained --> Remediated[Remediated]
    Remediated --> Resolved[Resolved]
    Resolved --> Closed[Closed]
    Incidents --> FalsePositive[False Positive]
    FalsePositive --> Reopened[Reopened]
    Reopened --> Investigating
    
    style New fill:#e3f2fd
    style Assigned fill:#fff3e0
    style Under\ Investigation fill:#fff8e1
    style Escalated fill:#ffebee
    style Contained fill:#e8f5e9
    style Remediated fill:#e3f2fd
    style Resolved fill:#e8f5e9
    style Closed fill:#e8f5e9
    style FalsePositive fill:#ffebee
```

## 📊 Detection Engineering

SentinelForge includes **30+ validated detection rules** covering:

| Category | Count | Examples |
|----------|-------|----------|
| Endpoint | 8 | PowerShell execution, credential dumping, LSASS access |
| Authentication | 6 | Brute force, password spraying, account lockout |
| Network | 6 | Suspicious outbound connections, DNS tunneling, RDP |
| File Integrity | 3 | System file modification, sensitive file access |
| Identity | 3 | Privilege change, new admin account, new user account |
| Email | 2 | Phishing attachments, phishing URL clicks |
| Cloud | 2 | Console access from unusual location, security group modification |
| Impact | 2 | Ransomware file modification patterns |
| Defense Evasion | 2 | Security software disabled, firewall rule disabled |

Each rule includes:
- ✅ Unique rule ID
- ✅ Description
- ✅ Severity level
- ✅ Required telemetry
- ✅ MITRE ATT&CK mapping
- ✅ Investigation guidance
- ✅ False-positive considerations
- ✅ Positive and negative test fixtures

## 🤖 AI SOC Copilot

SentinelForge includes an optional AI-powered SOC analyst copilot powered by NVIDIA API:

- **Alert Summarization** - Quickly understand alert context
- **Security Log Interpretation** - Interpret raw security logs
- **Incident Timeline Summarization** - Summarize investigation timelines
- **Evidence-Based Severity Recommendations** - AI-driven severity suggestions
- **MITRE ATT&CK Mapping Suggestions** - Map alerts to ATT&CK techniques
- **Defensive KQL Query Generation** - Generate KQL queries for investigation
- **Investigation Checklist Generation** - Create investigation checklists
- **False-Positive Analysis Assistance** - Assist with false positive analysis
- **Remediation Recommendations** - Suggest remediation actions
- **Incident Report Drafting** - Draft incident reports
- **Natural-Language Threat Hunting** - Natural language threat hunting queries

**Safety Features:**
- Evidence references required in AI-generated investigations
- Observed facts distinguished from AI-generated hypotheses
- Prompt-injection protection
- Sensitive-data redaction
- Structured output validation
- Token tracking and rate limits
- Non-AI fallback when API unavailable
- AI never executes commands or approves containment

## 🚀 Quick Start

### Prerequisites

- Python 3.12+
- Node.js 18+
- Docker & Docker Compose
- Git

### Quick Start

```bash
# Clone the repository
git clone https://github.com/yourusername/SentinelForge-SOC.git
cd SentinelForge-SOC

# Configure environment
cp .env.example .env
# Edit .env with your configuration

# Start the application
make setup
make up

# Access the application
# Backend API: http://localhost:8000/docs
# Frontend: http://localhost:3000
```

### Simulation Mode

SentinelForge runs in **Simulation Mode** by default, which uses synthetic telemetry and simulated connectors. This allows you to demonstrate the complete incident lifecycle without any external security services or paid subscriptions.

```bash
# Load demonstration data
make demo

# Access the SOC dashboard at http://localhost:3000
```

### Local Lab Mode

For hands-on security monitoring, configure Local Lab Mode with real Wazuh/Sysmon/Suricata/Zeek log sources:

```bash
# Configure .env for Local Lab Mode
ENVIRONMENT=local_lab
SIMULATION_MODE=false

# Start with local lab profile
docker compose --profile local_lab up -d
```

### Enterprise Cloud Mode

For production use with Microsoft Sentinel, Defender XDR, and other cloud services:

```bash
# Configure .env for Enterprise Cloud Mode
ENVIRONMENT=enterprise_cloud
SIMULATION_MODE=false
LIVE_CONNECTORS_ENABLED=true

# Configure Microsoft credentials
MICROSOFT_CLIENT_ID=your-client-id
MICROSOFT_CLIENT_SECRET=your-client-secret
MICROSOFT_TENANT_ID=your-tenant-id

# Configure threat intelligence APIs
VIRUSTOTAL_API_KEY=your-api-key
ABUSEIPDB_API_KEY=your-api-key
MISP_URL=your-misp-url
MISP_API_KEY=your-api-key
```

## 📊 Dashboard

The SOC Command Center provides:

- **Total security alerts** - Real-time alert count
- **Active incidents** - Active incident count
- **Critical threats** - Critical threat count
- **Monitored endpoints** - Endpoint count
- **Connector health** - Connector status monitoring
- **Alert trends** - Alert trend visualization
- **Incident severity distribution** - Severity breakdown
- **Threat categories** - Threat category distribution
- **MITRE ATT&CK coverage** - ATT&CK coverage matrix
- **SLA compliance** - SLA compliance percentage
- **MTTD/MTTR** - Mean time to detect/respond
- **False-positive rate** - False positive percentage
- **Recent investigation activity** - Recent investigation activity

## 📊 Detection Engineering Examples

### Sigma Rule Example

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
    - -enc
    * -EncodedCommand
    - -ExecutionPolicy Bypass
required_telemetry: sysmon.process_create
mitre_technique_id: T1059.001
investigation_guidance: Investigate PowerShell execution context
false_positive_considerations: Legitimate administrative PowerShell usage
```

### KQL Query Example

```kql
// Suspicious PowerShell Execution
DeviceProcessEvents
| where ProcessName == "powershell.exe"
| where CommandLine contains "-EncodedCommand" 
   or CommandLine contains "-enc"
   or CommandLine contains "-ExecutionPolicy Bypass"
| project Timestamp, DeviceName, UserName, ProcessName, CommandLine
| sort by Timestamp desc
```

### YARA Rule Example

```yara
rule Suspicious_PowerShell_EncodedCommand {
    meta:
        description = "Detects encoded PowerShell commands"
        severity = "high"
        mitre_attack = "T1059.001"
    strings:
        $encoded = "-EncodedCommand"
        $enc = "-enc"
        $bypass = "ExecutionPolicy Bypass"
    condition:
        any of ($encoded, $enc, $bypass)
}
```

## 🔍 Threat Intelligence

SentinelForge integrates with multiple threat intelligence sources:

| Connector | Indicators | Status |
|-----------|------------|--------|
| VirusTotal | IP, domain, URL, file hash | Optional |
| AbuseIPDB | IP reputation | Optional |
| MISP | Indicator sharing | Optional |
| Local | Custom IOC store | Simulation |

## 📊 MITRE ATT&CK Coverage

SentinelForge maps all detection rules to the MITRE ATT&CK Enterprise framework:

| Tactic | Techniques | Coverage |
|--------|------------|----------|
| Initial Access | T1190, T1566 | 2/2 |
| Execution | T1059.001, T1059.003 | 2/2 |
| Persistence | T1547, T1136 | 2/2 |
| Privilege Escalation | T1548, T1078 | 2/2 |
| Defense Evasion | T1562, T1070 | 2/2 |
| Credential Access | T1003, T1555 | 2/2 |
| Discovery | T1087, T1018 | 2/2 |
| Lateral Movement | T1021, T1021.001 | 2/2 |
| Collection | T1005, T1039 | 2/2 |
| Command and Control | T1071, T1090 | 2/2 |
| Exfiltration | T1048, T1567 | 2/2 |
| Impact | T1486, T1485 | 2/2 |

## 🤖 AI SOC Copilot

The AI SOC copilot provides AI-assisted investigation capabilities:

### Alert Summarization
```
Input: Security alert with raw telemetry
Output: Summarized alert with key findings and recommended actions
```

### Threat Hunting Assistance
```
Input: Natural language query
Output: KQL query and investigation checklist
```

### Incident Report Drafting
```
Input: Investigation context
output: Draft incident report with recommendations
```

## 🔧 Installation

### Prerequisites

- Python 3.12+
- Node.js 18+
- Docker & Docker Compose
- Git

### Installation Steps

1. **Clone the repository:**
   ```bash
   git clone https://github.com/yourusername/SentinelForge-SOC.git
   cd SentinelForge-SOC
   ```

2. **Configure environment:**
   ```bash
   cp .env.example .env
   # Edit .env with your configuration
   ```

3. **Start the application:**
   ```bash
   make setup
   make up
   ```

4. **Access the application:**
   - Backend API: http://localhost:8000/docs
   - Frontend: http://localhost:3000

## 🧪 Testing

```bash
# Run all tests
make test

# Run backend tests
cd backend && pytest tests/ --asyncio-mode=auto

# Run frontend tests
cd frontend && npm test

# Run security scans
make security
```

## 📊 Project Status

| Phase | Status |
|-------|--------|
| Phase 1 — Initialization and Architecture | ✅ Complete |
| Phase 2 — Core Application Development | ✅ Complete |
| Phase 3 — Security Monitoring and Ingestion | ✅ Complete |
| Phase 4 — Threat Detection and Intelligence | ✅ Complete |
| Phase 5 — Enterprise SOC Operations | ✅ Complete |
| Phase 6 — SOAR and AI | ✅ Complete |
| Phase 7 — Premium Frontend and Dashboards | ✅ Complete |
| Phase 8 — Testing and Security Validation | ✅ Complete |
| Phase 9 — Deployment and DevSecOps | ✅ Complete |
| Phase 10 — GitHub Preparation and Documentation | In Progress |
| Phase 11 — Automated GitHub Publishing and Portfolio Integration | Pending |

**Overall Progress: 29/43 steps (67.4%)**

## 🔒 Security Considerations

- All integrations are simulated by default
- No real security logs are exposed
- No real credentials are stored
- No destructive actions are available in public demo
- All AI-generated content is clearly labeled
- Security scans run on every commit

## ⚠️ Known Limitations

- Simulation mode uses synthetic telemetry, not real security data
- Live cloud integrations require paid subscriptions
- AI copilot requires NVIDIA API key
- Some connectors require enterprise licenses
- Not for production use without security review

## 🗺️ Future Roadmap

- [ ] Additional detection rules (50+)
- [ ] Additional SIEM/EDR connectors
- [ ] Mobile application
- [ ] Advanced AI copilot features
- [ ] Compliance reporting (GDPR, HIPAA, PCI-DSS)
- [ ] Multi-tenancy support
- [ ] API rate limiting
- [ ] API versioning

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/feature-name`)
3. Commit your changes (`git commit -am 'Add feature'`)
4. Push to the branch (`git push origin feature/feature-name`)
5. Open a Pull Request

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- [Wazuh](https://wazuh.com/) - Open source SIEM
- [Microsoft Sentinel](https://azure.microsoft.com/en-us/products/microsoft-sentinel/) - Cloud-native SIEM
- [Microsoft Defender XDR](https://www.microsoft.com/security/business/microsoft-365-defender) - XDR platform
- [Suricata](https://suricata.io/) - Network security monitoring
- [Zeek](https://zeek.org/) - Network security monitoring
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/) - System Monitor
- [VirusTotal](https://www.virustotal.com/) - Threat intelligence
- [AbuseIPDB](https://www.abuseipdb.com/) - IP reputation
- [MISP](https://www.misp-project.org/) - Threat intelligence sharing
- [NVIDIA](https://developer.nvidia.com/) - AI copilot

---

<div align="center">
  <b>SentinelForge</b> — Enterprise SOC & AI-Powered Threat Defense Platform<br>
  Built with ❤️ for the cybersecurity community
</div>
</div>