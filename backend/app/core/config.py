"""Application configuration using pydantic-settings.

All configuration is sourced from environment variables. Never hardcode secrets.
Copy .env.example to .env and fill in values for your environment.
"""

from functools import lru_cache
from typing import List, Optional

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # --- Application ---
    APP_NAME: str = "SentinelForge"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False
    ENVIRONMENT: str = "simulation"  # simulation | local_lab | enterprise_cloud

    # --- Server ---
    HOST: str = "127.0.0.1"
    PORT: int = 8000

    # --- Security ---
    SECRET_KEY: str = "change-me-in-production"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # CORS (comma-separated in .env; parse with cors_origins_list())
    BACKEND_CORS_ORIGINS: str = "http://localhost:3000,http://127.0.0.1:3000"

    def cors_origins_list(self) -> List[str]:
        return [item.strip() for item in self.BACKEND_CORS_ORIGINS.split(",") if item.strip()]

    # --- Database ---
    DATABASE_URL: str = "postgresql+asyncpg://sentinelforge:sentinelforge@localhost:5432/sentinelforge"
    DATABASE_SYNC_URL: str = "postgresql+psycopg2://sentinelforge:sentinelforge@localhost:5432/sentinelforge"

    # --- Redis / Celery ---
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/1"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/2"

    # --- Optional integrations (disabled by default) ---
    WAZUH_API_URL: Optional[str] = None
    WAZUH_API_KEY: Optional[str] = None
    MICROSOFT_CLIENT_ID: Optional[str] = None
    MICROSOFT_CLIENT_SECRET: Optional[str] = None
    MICROSOFT_TENANT_ID: Optional[str] = None
    VIRUSTOTAL_API_KEY: Optional[str] = None
    ABUSEIPDB_API_KEY: Optional[str] = None
    MISP_URL: Optional[str] = None
    MISP_API_KEY: Optional[str] = None
    NVIDIA_API_KEY: Optional[str] = None
    NVIDIA_API_BASE_URL: Optional[str] = "https://integrate.api.nvidia.com/v1"

    # --- Feature flags ---
    SIMULATION_MODE: bool = True
    LIVE_CONNECTORS_ENABLED: bool = False
    AI_COPILOT_ENABLED: bool = False
    NETWORK_MONITORING_ENABLED: bool = False

    # --- Data retention (days) ---
    EVENT_RETENTION_DAYS: int = 90
    INCIDENT_RETENTION_DAYS: int = 365
    AUDIT_LOG_RETENTION_DAYS: int = 365

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = True
        extra = "ignore"


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
