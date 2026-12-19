# Microsoft Integration Guide

## Overview

SentinelForge integrates with Microsoft Sentinel and Microsoft Defender XDR for centralized security monitoring and incident response.

## Microsoft Sentinel Integration

### Configuration

1. Navigate to **Connector Configuration** in the left navigation
2. Click **Add Connector**
3. Select **Microsoft Sentinel** as connector type
4. Fill in configuration:
   - Tenant ID
   - Client ID
   - Client secret
   - Subscription ID
   - Resource group
   - Workspace name
5. Click **Create**

### Authentication

Microsoft Sentinel uses Azure AD OAuth2 client-credentials authentication:

1. Register an application in Azure AD
2. Grant API permissions:
   - Microsoft Security Insights (Microsoft Sentinel)
   - Microsoft Graph (for user information)
3. Create a client secret
4. Configure the connector with tenant ID, client ID, and client secret

### Supported Operations

- Security alert retrieval
- Incident retrieval and synchronization
- Connector health monitoring

### Example Configuration

```yaml
connector_name: microsoft-sentinel
tenant_id: your-tenant-id
client_id: your-client-id
client_secret: your-client-secret
subscription_id: your-subscription-id
resource_group: your-resource-group
workspace_name: your-workspace-name
enabled: true
live_mode: false
```

## Microsoft Defender XDR Integration

### Configuration

1. Navigate to **Connector Configuration** in the left navigation
2. Click **Add Connector**
3. Select **Microsoft Defender XDR** as connector type
4. Fill in configuration:
   - Tenant ID
   - Client ID
   - Client secret
5. Click **Create**

### Authentication

Microsoft Defender XDR uses Azure AD OAuth2 client-credentials authentication:

1. Register an application in Azure AD
2. Grant API permissions:
   - Microsoft Defender XDR API
   - Microsoft Graph API (for user information)
3. Create a client secret
4. Configure the connector with tenant ID, client ID, and client secret

### Supported Operations

- Security alert retrieval
- Incident retrieval and synchronization
- Advanced hunting queries
- Endpoint inventory
- Connector health monitoring

### Example Configuration

```yaml
connector_name: microsoft-defender-xdr
tenant_id: your-tenant-id
client_id: your-client-id
client_secret: your-client-secret
enabled: true
live_mode: false
```

## Microsoft Integration Best Practices

1. **Use Least Privilege**: Grant only necessary permissions
2. **Rotate Secrets**: Regularly rotate client secrets
3. **Monitor Connector Health**: Monitor connector health status
4. **Review Logs**: Review connector logs regularly
5. **Test Connectors**: Test connectors regularly

## Troubleshooting Microsoft Integrations

| Issue | Solution |
|-------|----------|
| Authentication failed | Check client ID, client secret, and tenant ID |
| Connector disconnected | Check network connectivity and credentials |
| No alerts retrieved | Check connector permissions and filters |
| High latency | Check network latency and API rate limits |

## Security Considerations

- Never hardcode credentials
- Use environment variables for secrets
- Rotate secrets regularly
- Monitor connector health
- Review connector logs regularly

## Troubleshooting

| Issue | Solution |
|-------|----------|
| Authentication failed | Check credentials and permissions |
| Connector disconnected | Check network connectivity |
| No data retrieved | Check connector configuration |
| High latency | Check network and API limits |