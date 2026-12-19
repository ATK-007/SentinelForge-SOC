# Known Limitations

## Simulation Mode Limitations

### Synthetic Data

All telemetry in Simulation Mode is synthetic and does not represent real security telemetry:

- Events are generated deterministically with random seeds
- Connectors are simulated, not live
- No real network traffic is captured
- No real security events are detected

### Limitations

- No real threat intelligence lookups
- No real SIEM/EDR integrations
- No real network traffic analysis
- No real endpoint monitoring

## Live Integration Limitations

### Microsoft Sentinel

- Requires Microsoft cloud subscription
- Requires Azure AD app registration
- Requires API permissions
- Rate limits apply
- Data residency considerations

### Microsoft Defender XDR

- Requires Microsoft cloud subscription
- Requires Azure AD app registration
- Requires API permissions
- Rate limits apply
- Data residency considerations

### VirusTotal

- Requires VirusTotal API key
- Rate limits apply (500 requests/day for free tier)
- Data sharing with VirusTotal

### AbuseIPDB

- Requires AbuseIPDB API key
- Rate limits apply
- Data sharing with AbuseIPDB

### MISP

- Requires MISP instance
- Requires API key
- Data sharing with MISP instance

## Performance Limitations

### Backend

- Maximum concurrent users: 100
- Maximum events per second: 100
- Maximum alerts per minute: 50
- Maximum incidents per hour: 10

### Frontend

- Maximum concurrent users: 50
- Maximum events displayed: 1000
- Maximum incidents displayed: 100

### Database

- Maximum database size: 100 GB
- Maximum concurrent connections: 20
- Maximum query execution time: 30 seconds

### Redis

- Maximum memory: 1 GB
- Maximum connections: 50
- Maximum key count: 100,000

## Resource Limitations

### Memory

- Backend: 500 MB maximum
- Frontend: 150 MB maximum
- PostgreSQL: 500 MB maximum
- Redis: 1 GB maximum

### Disk Space

- Application: 1 GB
- Database: 100 GB maximum
- Redis: 1 GB maximum
- Logs: 1 GB maximum
- Backups: 10 GB maximum

### Network

- Maximum bandwidth: 100 Mbps
- Maximum connections: 100
- Maximum requests per second: 100

## Scalability Limitations

- Single instance deployment
- No horizontal scaling
- No load balancing
- No auto-scaling
- No multi-region deployment

## Security Limitations

- Simulation mode only for demonstration
- Live integrations require paid subscriptions
- AI copilot requires NVIDIA API key
- No real malware analysis
- No real threat intelligence
- No real network monitoring

## Compliance Limitations

- No SOC 2 compliance
- No HIPAA compliance
- No PCI-DSS compliance
- No GDPR compliance
- No ISO 27001 compliance

## Known Issues

1. **Simulation Mode Only**: Core functionality works in Simulation Mode; live integrations require configuration
2. **No Real Telemetry**: All events in Simulation Mode are synthetic
3. **No Real Intelligence**: Threat intelligence requires paid subscriptions
4. **No Real Cloud Integrations**: Microsoft integrations require cloud subscriptions
5. **No Real Network Monitoring**: Network monitoring requires authorized lab traffic
6. **Limited Performance**: Not suitable for production-scale deployments
7. **Limited Scalability**: Single instance deployment only
8. **No Multi-tenancy**: Single-tenant deployment only

## Future Improvements

- Add more detection rules (50+)
- Add more SIEM/EDR connectors
- Add mobile application
- Add advanced AI copilot features
- Add compliance reporting (GDPR, HIPAA, PCI-DSS)
- Add multi-tenancy support
- Add API rate limiting
- Add API versioning
- Add advanced visualization
- Add automated remediation
- Add threat intelligence sharing
- Add threat intelligence export