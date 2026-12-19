# Administrator Guide

## Overview

This guide covers administrator tasks for SentinelForge, including user management, connector configuration, system configuration, and security.

## User Management

### Creating Users

1. Navigate to **User Management** in the left navigation
2. Click **Create User**
3. Fill in user details:
   - Email
   - Username
   - Password
   - Full name
   - Role
   - Is active
4. Click **Create**

### Managing Users

1. Navigate to **User Management**
2. Click on a user to view details
3. Edit user details as needed
4. Click **Save**

### Role Management

1. Navigate to **User Management** > **Roles**
2. View existing roles
3. Click **Create Role** to create a new role
4. Fill in role details:
   - Name
   - Description
   - Permissions (JSON)
5. Click **Create**

### Role Permissions

| Role | Permissions |
|------|-------------|
| SOC Analyst L1 | events:read, alerts:read, alerts:update:own, incidents:read, incidents:create, notes:create, hunting:read, intelligence:read |
| SOC Analyst L2 | events:read, alerts:read, alerts:update, incidents:read, incidents:update, incidents:escalate, notes:create, notes:update, evidence:create, hunting:read, hunting:create, intelligence:read |
| SOC Analyst L3 | events:read, alerts:read, alerts:update, incidents:read, incidents:update, incidents:escalate, incidents:close, notes:create, notes:update, evidence:create, evidence:update, hunting:read, hunting:create, hunting:execute, intelligence:read, detection:read, detection:update, soar:read, soar:execute |
| SOC Manager | events:read, alerts:read, alerts:update, incidents:read, incidents:update, incidents:escalate, incidents:close, notes:create, notes:update, evidence:create, evidence:update, evidence:delete, hunting:read, hunting:create, hunting:execute, intelligence:read, detection:read, detection:update, soar:read, soar:execute, soar:approve, sla:read, sla:update, reports:read, reports:create, users:read, connectors:read |
| Administrator | All permissions |
| Read-only Auditor | events:read, alerts:read, incidents:read, audit:read, reports:read, connectors:read |

## Connector Configuration

### Adding Connectors

1. Navigate to **Connector Configuration** in the left navigation
2. Click **Add Connector**
3. Fill in connector details:
   - Connector name
   - Connector type
   - Configuration
4. Click **Create**

### Configuring Wazuh

1. Navigate to **Connector Configuration**
2. Click **Add Connector**
3. Select **Wazuh** as connector type
4. Fill in Wazuh configuration:
   - API URL
   - API key or username/password
   - Enabled: true
5. Click **Create**

### Configuring Microsoft Sentinel

1. Navigate to **Connector Configuration**
2. Click **Add Connector**
3. Select **Microsoft Sentinel** as connector type
4. Fill in Sentinel configuration:
   - Tenant ID
   - Client ID
   - Client secret
   - Subscription ID
   - Resource group
   - Workspace name
5. Click **Create**

### Configuring Microsoft Defender XDR

1. Navigate to **Connector Configuration**
2. Click **Add Connector**
3. Select **Microsoft Defender XDR** as connector type
4. Fill in Defender XDR configuration:
   - Tenant ID
   - Client ID
   - Client secret
5. Click **Create**

## System Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| APP_NAME | Application name | SentinelForge |
| ENVIRONMENT | Operating mode | simulation |
| SIMULATION_MODE | Enable simulation mode | true |
| LIVE_CONNECTORS_ENABLED | Enable live connectors | false |
| DATABASE_URL | PostgreSQL URL | postgresql+asyncpg://... |
| REDIS_URL | Redis URL | redis://localhost:6379/0 |
| SECRET_KEY | Application secret | change-me |
| NVIDIA_API_KEY | NVIDIA API key | (optional) |

### Changing Configuration

1. Edit `.env` file
2. Restart the application:
   ```bash
   docker compose restart
   ```

## User Management

### Creating Users

1. Navigate to **User Management**
2. Click **Create User**
3. Fill in user details
4. Click **Create**

### Managing Users

1. Navigate to **User Management**
2. Click on a user to view details
3. Edit user details
4. Click **Save**

### Deleting Users

1. Navigate to **User Management**
2. Click on a user
3. Click **Delete**
4. Confirm deletion

## System Monitoring

### Viewing Connector Health

1. Navigate to **Connector Configuration**
2. View connector health status

### Viewing System Logs

1. Navigate to **User Management** > **Audit Logs**
2. View audit logs

## Backup and Recovery

### Database Backup

```bash
docker exec sentinelforge-db pg_dump -U sentinelforge sentinelforge > backup.sql
```

### Database Restore

```bash
docker exec -i sentinelforge-db psql -U sentinelforge sentinelforge < backup.sql
```

## Security Best Practices

1. **Change Default Passwords**: Change all default passwords
2. **Use Strong Passwords**: Use strong passwords for all accounts
3. **Enable RBAC**: Use role-based access control
4. **Regular Backups**: Regularly backup the database
5. **Monitor Logs**: Regularly review audit logs
6. **Update Regularly**: Keep the application updated