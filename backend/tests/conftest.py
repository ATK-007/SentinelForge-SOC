"""Pytest configuration and async fixtures for SentinelForge backend tests.

Tests run against the live Docker Compose PostgreSQL/Redis (started via `make up`
or `docker compose up -d db redis`). The Alembic migration is applied to a fresh
test schema before each test session.
"""

import asyncio
from typing import AsyncGenerator

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.main import create_app, DEFAULT_ROLES
from app.core.database import AsyncSessionLocal
from app.models.user import Role
from app.middleware.security import reset_rate_limit_store


@pytest.fixture(autouse=True)
def _reset_rate_limits():
    """Reset the in-memory rate-limit store before each test for isolation."""
    reset_rate_limit_store()
    yield
    reset_rate_limit_store()


TEST_DATABASE_URL = "postgresql+asyncpg://sentinelforge:sentinelforge@localhost:5432/sentinelforge"


@pytest.fixture(scope="session")
def event_loop():
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest.fixture(scope="session")
def app():
    return create_app()


@pytest.fixture
async def client(app) -> AsyncGenerator[AsyncClient, None]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        yield session


@pytest.fixture
async def seed_default_roles(db_session):
    """Seed the six default RBAC roles (idempotent) for auth tests."""
    for role_data in DEFAULT_ROLES:
        result = await db_session.execute(
            Role.__table__.select().where(Role.name == role_data["name"])  # type: ignore[attr-defined]
        )
        if result.scalar_one_or_none() is None:
            db_session.add(Role(**role_data))
    await db_session.commit()
    yield
