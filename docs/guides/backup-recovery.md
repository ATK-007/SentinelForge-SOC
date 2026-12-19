# Backup and Recovery Guide

## Overview

This guide covers backup and recovery procedures for SentinelForge.

## Database Backup

### PostgreSQL Backup

```bash
# Full backup
docker exec sentinelforge-db pg_dump -U sentinelforge sentinelforge > backup.sql

# Compressed backup
docker exec sentinelforge-db pg_dump -U sentinelforge sentinelforge | gzip > backup.sql.gz

# Schema only
docker exec sentinelforge-db pg_dump -U sentinelforge --schema-only sentinelforge > schema.sql

# Data only
docker exec sentinelforge-db pg_dump -U sentinelforge --data-only sentinelforge > data.sql
```

### Restore from Backup

```bash
# Restore from SQL file
docker exec -i sentinelforge-db psql -U sentinelforge sentinelforge < backup.sql

# Restore from compressed backup
gunzip -c backup.sql.gz | docker exec -i sentinelforge-db psql -U sentinelforge sentinelforge
```

## Redis Backup

### Redis Backup

```bash
# Create backup
docker exec sentinelforge-redis redis-cli BGSAVE

# Copy backup file
docker cp sentinelforge-redis:/data/dump.rdb ./redis-backup.rdb

# Restore backup
docker cp ./redis-backup.rdb sentinelforge-redis:/data/dump.rdb
docker exec sentinelforge-redis redis-cli DEBUG RELOAD
```

## Complete Backup Script

```bash
#!/bin/bash
# backup.sh - Complete SentinelForge backup

BACKUP_DIR="./backups/$(date +%Y%m%d_%H%M%S)"
mkdir -p $BACKUP_DIR

# Backup PostgreSQL
docker exec sentinelforge-db pg_dump -U sentinelforge sentinelforge > $BACKUP_DIR/database.sql

# Backup Redis
docker exec sentinelforge-redis redis-cli BGSAVE
docker cp sentinelforge-redis:/data/dump.rdb $BACKUP_DIR/redis.rdb

# Backup configuration
cp .env $BACKUP_DIR/.env
cp docker-compose.yml $BACKUP_DIR/docker-compose.yml

# Create archive
tar -czf $BACKUP_DIR.tar.gz $BACKUP_DIR
rm -rf $BACKUP_DIR

echo "Backup completed: $BACKUP_DIR.tar.gz"
```

### Restore from Backup

```bash
#!/bin/bash
# restore.sh - Restore SentinelForge from backup

BACKUP_FILE=$1

if [ -z "$BACKUP_FILE" ]; then
    echo "Usage: $0 <backup-file.tar.gz>"
    exit 1
fi

# Extract backup
tar -xzf $BACKUP_FILE
BACKUP_DIR=$(basename $BACKUP_FILE .tar.gz)

# Restore PostgreSQL
docker exec -i sentinelforge-db psql -U sentinelforge sentinelforge < $BACKUP_DIR/database.sql

# Restore Redis
docker cp $BACKUP_DIR/redis.rdb sentinelforge-redis:/data/dump.rdb
docker exec sentinelforge-redis redis-cli DEBUG RELOAD

# Restore configuration
cp $BACKUP_DIR/.env .env
cp $BACKUP_DIR/docker-compose.yml docker-compose.yml

echo "Restore completed from $BACKUP_FILE"
```

## Backup Schedule

### Daily Backup

```bash
# Add to crontab
0 2 * * * /path/to/backup.sh
```

### Weekly Backup

```bash
# Add to crontab
0 1 * * 0 /path/to/backup.sh
```

### Monthly Backup

```bash
# Add to crontab
0 1 1 * * /path/to/backup.sh
```

## Disaster Recovery

### Complete Loss of Data

1. Restore database from backup
2. Restore Redis from backup
3. Restore configuration files
4. Restart services
5. Verify application functionality

### Corrupted Database

1. Stop application: `docker compose down`
2. Restore database from backup
3. Start application: `docker compose up -d`
4. Verify application functionality

### Corrupted Redis

1. Stop Redis: `docker compose stop redis`
2. Restore Redis from backup
3. Start Redis: `docker compose start redis`
4. Verify Redis functionality

## Backup Best Practices

1. **Regular Backups**: Schedule regular backups
2. **Test Restores**: Test restore procedures regularly
3. **Offsite Storage**: Store backups offsite
4. **Encryption**: Encrypt backup files
5. **Access Control**: Restrict access to backup files
6. **Documentation**: Document backup and recovery procedures

## Monitoring

### Monitor Backups

```bash
# Check backup success
ls -la backups/
ls -lh backups/*.tar.gz
```

### Monitor Disk Space

```bash
# Check disk space
df -h

# Check backup directory size
du -sh backups/
```

## Troubleshooting

### Backup Fails

**Symptoms**: Backup fails or is incomplete.

**Possible Causes**:
- Insufficient disk space
- Permission issues
- Database connection failure

**Solutions**:
1. Check disk space
2. Check permissions
3. Check database connectivity
4. Check backup script logs

### Restore Fails

**Symptoms**: Restore fails or is incomplete.

**Possible Causes**:
- Corrupted backup file
- Incompatible version
- Missing dependencies

**Solutions**:
1. Check backup file integrity
2. Check version compatibility
3. Check dependencies
4. Check restore script logs