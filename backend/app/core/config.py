"""Application configuration loaded from environment variables.

Never hardcode secrets. All values come from environment variables with
safe defaults for local development / Simulation Mode.
"""

from functools import lru_cache
from typing import List, Optional

from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # Application
    APP_NAME: str = "SentinelForge"
    APP_VERSION: str = "1.0.0-dev"
    ENVIRONMENT: str = Field(default="development", description="development|staging|production")
    DEBUG: bool = Field(default=False)
    SENTINELFORGE_MODE: str = Field(
        default="simulation",
        description="simulation|local_lab|enterprise_cloud",
    )

    # API
    API_V1_STR: str = "/api/v1"
    BACKEND_CORS_ORIGINS: List[str] = Field(default=["http://localhost:5173", "http://localhost:3000"])

    # Security (never commit real values; see .env.example)
    SECRET_KEY: str = Field(default="dev-secret-change-me", description="JWT signing key")
    JWT_SECRET_KEY: str = Field(default="dev-jwt-secret-change-me", description="JWT secret")
    JWT_ALGORITHM: str = Field(default="HS256")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=30)
    REFRESH_TOKEN_EXPIRE_DAYS: int = Field(default=7)

    # Database
    DATABASE_URL: str = Field(
        default="postgresql+asyncpg://sentinelforge:sentinelforge@localhost:5432/sentinelforge",
        description="SQLAlchemy async database URL",
    )
    DATABASE_TEST_URL: Optional[str] = Field(default=None)

    # Redis / Celery
    REDIS_URL: str = Field(default="redis://localhost:6379/0")
    CELERY_BROKER_URL: str = Field(default="redis://localhost:6379/1")
    CELERY_RESULT_BACKEND: str = Field(default="redis://localhost:6379/2")

    # Simulation / demo
    SIMULATION_MODE: bool = Field(default=True)
    SIMULATION_EVENTS_PER_MINUTE: int = Field(default=60)
    SIMULATION_SEED: Optional[int] = Field(default=42)

    # Optional external integrations (disabled by default)
    ENABLED_CONNECTORS: str = Field(default="")
    ENABLE_WAZUH: bool = Field(default=False)
    ENABLE_SENTINEL: bool = Field(default=False)
    ENABLE_DEFENDER: bool = Field(default=False)
    ENABLE_SURICATA: bool = Field(default=False)
    ENABLE_ZEEK: bool = Field(default=False)
    ENABLE_SYSMON: bool = Field(default=False)
    ENABLE_FIREWALL: bool = Field(default=False)
    ENABLE_VIRUSTOTAL: bool = Field(default=False)
    ENABLE_ABUSEIPDB: bool = Field(default=False)
    ENABLE_MISP: bool = Field(default=False)

    # Threat intelligence (optional, credentials never committed)
    VIRUSTOTAL_API_KEY: Optional[str] = Field(default=None)
    ABUSEIPDB_API_KEY: Optional[str] = Field(default=None)
    MISP_URL: Optional[str] = Field(default=None)
    MISP_API_KEY: Optional[str] = Field(default=None)

    # NVIDIA AI (optional)
    NVIDIA_API_KEY: Optional[str] = Field(default=None)
    NVIDIA_BASE_URL: Optional[str] = Field(default=None)

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = True
        extra = "ignore"


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
