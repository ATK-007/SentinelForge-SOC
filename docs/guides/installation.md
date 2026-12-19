# SentinelForge Installation Guide

## Overview

SentinelForge can be deployed in three operating modes:

1. **Simulation Mode** (default) - Fully synthetic telemetry, no external services required
2. **Local Lab Mode** - Real Wazuh/Sysmon/Suricata/Zeek connectors against local log sources
3. **Enterprise Cloud Mode** - Live Microsoft Sentinel/Defender XDR/VirusTotal/AbuseIPDB/MISP connectors

## Prerequisites

### System Requirements

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| OS | macOS 10.15+, Linux, Windows 10+ | macOS 12+, Linux, Windows 11 |
| Processor | 2 cores | 4+ cores |
| RAM | 4 GB | 8 GB+ |
| Disk | 20 GB | 50 GB+ |
| Docker | 20.10+ | 20.10+ |
| Docker Compose | 2.0+ | 2.0+ |

### Software Dependencies

- Git
- Python 3.12+ (for development)
- Node.js 18+ (for frontend development)
- Docker & Docker Compose

## Installation

### Option 1: Docker Compose (Recommended)

```bash
# Clone the repository
git clone https://github.com/yourusername/SentinelForge-SOC.git
cd SentinelForge-SOC

# Copy environment template
cp .env.example .env

# Edit configuration (optional)
nano .env

# Start the application
make setup
make up

# Verify services are running
docker compose ps

# Access the application
# Backend API: http://localhost:8000/docs
# Frontend: http://localhost:3000
```

### Option 2: Manual Installation (Development)

#### Backend

```bash
# Create virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r backend/requirements.txt

# Configure environment
cp .env.example .env
# Edit .env with your configuration

# Run database migrations
alembic upgrade head

# Start the backend
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

#### Frontend

```bash
cd frontend
npm install
npm run dev
```

## Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| APP_NAME | Application name | SentinelForge |
| ENVIRONMENT | Operating mode | simulation |
| SIMULATION_MODE | Enable simulation mode | true |
| LIVE_CONNECTORS_ENABLED | Enable live connectors | false |
| DATABASE_URL | PostgreSQL connection URL | postgresql+asyncpg://... |
| REDIS_URL | Redis connection URL | redis://localhost:6379/0 |
| SECRET_KEY | Application secret key | change-me |
| NVIDIA_API_KEY | NVIDIA API key for AI copilot | (optional) |

### Operating Modes

#### Simulation Mode (Default)

All telemetry is synthetic. No external services required.

```env
ENVIRONMENT=simulation
SIMULATION_MODE=true
LIVE_CONNECTORS_ENABLED=false
```

#### Local Lab Mode

Uses real log sources (Wazuh, Sysmon, Suricata, Zeek) without cloud services.

```env
ENVIRONMENT=local_lab
SIMULATION_MODE=false
LIVE_CONNECTORS_ENABLED=false
```

#### Enterprise Cloud Mode

Uses live cloud services (Microsoft Sentinel, Defender XDR, VirusTotal, etc.).

```env
ENVIRONMENT=enterprise_cloud
SIMULATION_MODE=false
LIVE_CONNECTORS_ENABLED=true
MICROSOFT_CLIENT_ID=your-client-id
MICROSOFT_CLIENT_SECRET=your-client-secret
MICROSOFT_TENANT_ID=your-tenant-id
VIRUSTOTAL_API_KEY=your-api-key
ABUSEIPDB_API_KEY=your-api-key
MISP_URL=your-misp-url
MISP_API_KEY=your-api-key
```

## Verification

After starting the application:

1. **Backend API**: http://localhost:8000/docs
2. **Frontend**: http://localhost:3000
3. **Health check**: http://localhost:8000/api/v1/health
4. **Database**: PostgreSQL on localhost:5432
5. **Redis**: Redis on localhost:6379

## Troubleshooting

| Issue | Solution |
|-------|----------|
| Docker Compose fails | Ensure Docker is running |
| Backend fails to start | Check PostgreSQL and Redis are running |
| Frontend fails to load | Check backend is running on port 8000 |
| Health check fails | Check service logs: `docker compose logs` |

## Support

For issues, please open a GitHub issue with:
- Operating system and version
- Docker and Docker Compose versions
- Error messages
- Steps to reproduce