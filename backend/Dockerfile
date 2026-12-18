# SentinelForge backend Dockerfile
# Multi-stage not needed for dev; optimized for local macOS development.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# System dependencies (minimal; avoid unnecessary packages)
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        libpq-dev \
        curl \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

# Copy application code
COPY ./app ./app
COPY ./alembic.ini ./alembic.ini 2>/dev/null || true
COPY ./alembic ./alembic 2>/dev/null || true

# Non-root user for security
RUN useradd --create-home --shell /bin/bash sentinelforge && \
    chown -R sentinelforge:sentinelforge /app
USER sentinelforge

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
