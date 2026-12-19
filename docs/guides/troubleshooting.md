# Troubleshooting Guide

## Overview

This guide covers common issues and solutions for SentinelForge.

## Common Issues

### Application Won't Start

**Symptoms**: Application fails to start or crashes immediately.

**Possible Causes**:
- Docker not running
- PostgreSQL or Redis not running
- Configuration errors
- Missing dependencies

**Solutions**:
1. Check Docker is running: `docker ps`
2. Check Docker Compose services: `docker compose ps`
3. Check logs: `docker compose logs`
4. Verify environment variables in `.env`
5. Restart services: `docker compose restart`

### Backend API Not Responding

**Symptoms**: Backend API returns errors or doesn't respond.

**Possible Causes**:
- Backend not running
- Database connection failure
- Redis connection failure
- Application error

**Solutions**:
1. Check backend logs: `docker logs sentinelforge-backend`
2. Check database connectivity: `curl http://localhost:8000/api/v1/health/db`
3. Check Redis connectivity: `curl http://localhost:8000/api/v1/health/redis`
4. Restart backend: `docker compose restart backend`

### Frontend Not Loading

**Symptoms**: Frontend doesn't load or shows errors.

**Possible Causes**:
- Frontend not running
- Backend not reachable
- Build errors
- Browser cache issues

**Solutions**:
1. Check frontend logs: `docker logs sentinelforge-frontend`
2. Check backend is running: `curl http://localhost:8000/`
3. Clear browser cache
4. Rebuild frontend: `docker compose build frontend`

### Docker Compose Issues

**Symptoms**: Docker Compose commands fail.

**Possible Causes**:
- Docker not running
- Docker Compose not installed
- Port conflicts
- Configuration errors

**Solutions**:
1. Check Docker is running: `docker ps`
2. Check Docker Compose version: `docker compose version`
3. Check for port conflicts: `docker compose config`
4. Check logs: `docker compose logs`

## Common Error Messages

### "Connection refused"

**Cause**: Service not running or wrong port.

**Solution**:
1. Check service status: `docker compose ps`
2. Check port configuration in `.env`
3. Restart services: `docker compose restart`

### "Authentication failed"

**Symptoms**: Login fails with authentication error.

**Possible Causes**:
- Wrong credentials
- User not found
- Account disabled

**Solutions**:
1. Verify credentials
2. Check user exists in database
3. Check user is active
4. Reset password if needed

### "Permission denied"

**Symptoms**: Access denied to resources.

**Possible Causes**:
- Insufficient permissions
- Role not assigned correctly
- Resource not found

**Solutions**:
1. Check user role and permissions
2. Check resource exists
3. Contact administrator

### "Connection refused"

**Symptoms**: Cannot connect to service.

**Possible Causes**:
- Service not running
- Wrong port
- Firewall blocking

**Solutions**:
1. Check service status: `docker compose ps`
2. Check port configuration
3. Check firewall settings
4. Restart service: `docker compose restart <service>`

## Debugging Tips

### Enable Debug Mode

Set `DEBUG=true` in `.env` for detailed logging.

### View Logs

```bash
# All services
docker compose logs

# Specific service
docker compose logs backend
docker compose logs frontend
docker compose logs db
docker compose logs redis

# Follow logs
docker compose logs -f
```

### Check Service Health

```bash
# Application health
curl http://localhost:8000/api/v1/health

# Database health
curl http://localhost:8000/api/v1/health/db

# Redis health
curl http://localhost:8000/api/v1/health/redis
```

### Common Docker Commands

```bash
# Start services
docker compose up -d

# Stop services
docker compose down

# Restart services
docker compose restart

# View logs
docker compose logs -f

# View running containers
docker compose ps

# Execute command in container
docker compose exec backend bash

# Execute command in database
docker compose exec db psql -U sentinelforge -d sentinelforge
```

## Getting Help

If you cannot resolve an issue:

1. Check existing GitHub issues
2. Create a new issue with:
   - Description of the problem
   - Steps to reproduce
   - Error messages
   - Screenshots (if applicable)
   - Logs
   - Environment details
3. Contact maintainers