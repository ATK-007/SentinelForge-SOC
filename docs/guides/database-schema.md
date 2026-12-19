# Database Schema

## Overview

SentinelForge uses PostgreSQL as its primary database with SQLAlchemy ORM and Alembic migrations.

## Database Entities

### Users
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| email | String(255) | User email (unique) |
| username | String(100) | Username (unique) |
| password_hash | String(255) | Hashed password |
| full_name | String(255) | User full name |
| role_id | UUID | Foreign key to roles |
| is_active | Boolean | Account active status |
| is_superuser | Boolean | Superuser flag |
| last_login | DateTime | Last login timestamp |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### Roles
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| name | String(50) | Role name (unique) |
| description | Text | Role description |
| permissions | Text | JSON permissions string |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### Assets
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| hostname | String(255) | Asset hostname |
| ip_address | String(64) | Asset IP address |
| os | String(100) | Operating system |
| asset_type | String(50) | Asset type |
| criticality | String(20) | Asset criticality |
| owner | String(255) | Asset owner |
| last_seen | DateTime | Last seen timestamp |
| is_active | Boolean | Asset active status |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### Endpoints
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| agent_id | String(255) | Agent ID (unique) |
| hostname | String(255) | Endpoint hostname |
| os | String(100) | Operating system |
| agent_version | String(50) | Agent version |
| health_status | String(50) | Agent health status |
| last_seen | DateTime | Last seen timestamp |
| is_active | Boolean | Endpoint active status |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### Security Events
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| event_id | String(255) | Source event ID |
| event_time | DateTime | Event timestamp |
| ingest_time | DateTime | Ingestion timestamp |
| source | String(50) | Event source |
| source_connector | String(100) | Source connector |
| category | String(50) | Event category |
| severity | String(20) | Event severity |
| severity_score | Integer | Severity score |
| data | JSONB | Normalized event data |
| asset_id | UUID | Foreign key to assets |
| raw_reference | Text | Original event reference |
| simulated | Boolean | Simulation flag |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### Security Alerts
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| alert_id | String(100) | Alert ID (unique) |
| rule_id | String(100) | Detection rule ID |
| severity | String(20) | Alert severity |
| risk_score | Integer | Risk score |
| status | String(30) | Alert status |
| title | String(255) | Alert title |
| description | Text | Alert description |
| mitre_technique_id | String(50) | MITRE technique ID |
| first_seen | DateTime | First seen timestamp |
| last_seen | DateTime | Last seen timestamp |
| incident_id | UUID | Foreign key to incidents |
| simulated | Boolean | Simulation flag |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### Detection Rules
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| rule_id | String(100) | Rule ID (unique) |
| name | String(255) | Rule name |
| description | Text | Rule description |
| rule_type | String(20) | Rule type (native, sigma, kql, yara) |
| content | Text | Rule content |
| severity | String(20) | Rule severity |
| enabled | Boolean | Rule enabled status |
| version | Integer | Rule version |
| required_telemetry | Text | Required telemetry |
| mitre_technique_id | String(50) | MITRE technique ID |
| investigation_guidance | Text | Investigation guidance |
| false_positive_considerations | Text | False positive considerations |
| config | JSONB | Rule configuration |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### Incidents
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| incident_number | String(50) | Incident number (unique) |
| title | String(255) | Incident title |
| status | String(40) | Incident status |
| severity | String(20) | Incident severity |
| assigned_to | UUID | Foreign key to users |
| description | Text | Incident description |
| root_cause | Text | Root cause |
| mitre_technique_id | String(50) | MITRE technique ID |
| created_at | DateTime | Creation timestamp |
| closed_at | DateTime | Closure timestamp |
| simulated | Boolean | Simulation flag |

### Investigation Timelines
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| incident_id | UUID | Foreign key to incidents |
| event_time | DateTime | Event timestamp |
| actor | String(255) | Action actor |
| action | Text | Action description |
| details | Text | Action details |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### Analyst Notes
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| incident_id | UUID | Foreign key to incidents |
| user_id | UUID | Foreign key to users |
| content | Text | Note content |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### Evidence Records
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| incident_id | UUID | Foreign key to incidents |
| file_path | String(500) | Evidence file path |
| file_hash | String(128) | File hash |
| collected_by | UUID | Foreign key to users |
| collected_at | DateTime | Collection timestamp |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### Threat Indicators
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| indicator | String(500) | Indicator value |
| indicator_type | String(30) | Indicator type |
| source | String(100) | Intelligence source |
| confidence | Integer | Confidence score (0-100) |
| score | Integer | Reputation score (0-100) |
| attribution | String(255) | Threat attribution |
| expires_at | DateTime | Expiration timestamp |
| data | Text | Raw indicator data |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### MITRE Techniques
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| technique_id | String(50) | Technique ID (unique) |
| name | String(255) | Technique name |
| tactic | String(100) | ATT&CK tactic |
| technique_url | String(500) | Technique URL |
| version | String(50) | ATT&CK version |
| description | Text | Technique description |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### SLA Policies
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| severity | String(20) | Severity level |
| ack_minutes | Integer | Acknowledgment minutes |
| investigation_minutes | Integer | Investigation minutes |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### Escalations
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| incident_id | UUID | Foreign key to incidents |
| level | String(20) | Escalation level |
| reason | Text | Escalation reason |
| triggered_by | UUID | Foreign key to users |
| triggered_at | DateTime | Trigger timestamp |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### SOAR Playbooks
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| name | String(255) | Playbook name |
| description | Text | Playbook description |
| steps | JSONB | Playbook steps |
| enabled | Boolean | Playbook enabled status |
| requires_approval | Boolean | Approval required flag |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### SOAR Executions
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| playbook_id | UUID | Foreign key to soar_playbooks |
| incident_id | UUID | Foreign key to incidents |
| status | String(30) | Execution status |
| result | Text | Execution result |
| executed_at | DateTime | Execution timestamp |

### Approval Requests
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| incident_id | UUID | Foreign key to incidents |
| action | String(255) | Action requiring approval |
| approver_id | UUID | Foreign key to users |
| status | String(30) | Approval status |
| requested_at | DateTime | Request timestamp |
| decided_at | DateTime | Decision timestamp |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### Audit Logs
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| user_id | UUID | Foreign key to users |
| action | String(100) | Audit action |
| resource | String(100) | Resource type |
| resource_id | String(100) | Resource ID |
| details | Text | Audit details |
| ip_address | String(64) | Source IP address |
| timestamp | DateTime | Event timestamp |

### Reports
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| report_type | String(50) | Report type |
| title | String(255) | Report title |
| generated_by | UUID | Foreign key to users |
| format | String(20) | Report format |
| file_path | String(500) | Report file path |
| generated_at | DateTime | Generation timestamp |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### Connector Health
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| connector | String(100) | Connector name |
| status | String(30) | Connector status |
| last_sync | DateTime | Last sync timestamp |
| error_message | Text | Error message |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

### Dead Letter Queue
| Column | Type | Description |
|--------|------|-------------|
| id | UUID | Primary key |
| fingerprint | String(64) | Event fingerprint |
| source | String(50) | Event source |
| error_message | Text | Error message |
| event_data | JSONB | Event data |
| retry_count | Integer | Retry count |
| last_retry_at | DateTime | Last retry timestamp |
| resolved | Boolean | Resolution status |
| created_at | DateTime | Creation timestamp |
| updated_at | DateTime | Last update timestamp |

## Indexes

### Primary Indexes
- All tables: Primary key on `id`
- `security_events`: Index on `event_id`, `event_time`, `source`, `severity`
- `security_alerts`: Index on `alert_id`, `rule_id`, `severity`, `status`
- `incidents`: Index on `incident_number`, `status`, `severity`, `created_at`
- `detection_rules`: Index on `rule_id`, `severity`, `rule_type`
- `threat_indicators`: Index on `indicator`, `indicator_type`, `source`, `expires_at`
- `mitre_techniques`: Index on `technique_id`, `tactic`
- `sla_policies`: Index on `severity`
- `soar_playbooks`: Index on `name`
- `audit_logs`: Index on `action`, `timestamp`
- `connector_health`: Index on `connector`, `status`
- `dead_letter_queue`: Index on `fingerprint`

### Foreign Key Constraints
- `security_events.asset_id` → `assets.id`
- `security_alerts.incident_id` → `incidents.id`
- `security_alerts.rule_id` → `detection_rules.rule_id`
- `investigation_timelines.incident_id` → `incidents.id`
- `analyst_notes.incident_id` → `incidents.id`
- `analyst_notes.user_id` → `users.id`
- `evidence_records.incident_id` → `incidents.id`
- `evidence_records.collected_by` → `users.id`
- `escalations.incident_id` → `incidents.id`
- `escalations.triggered_by` → `users.id`
- `approval_requests.incident_id` → `incidents.id`
- `approval_requests.approver_id` → `users.id`
- `audit_logs.user_id` → `users.id`
- `users.role_id` → `roles.id`