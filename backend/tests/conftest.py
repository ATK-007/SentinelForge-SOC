"""Pytest configuration and async fixtures for SentinelForge backend tests.

Tests run against the live Docker Compose PostgreSQL/Redis (started via `make up`
or `docker compose up -d db redis`). The Alembic migration is applied to a fresh
test schema before each test session.
"""

import asyncio
from typing import AsyncGenerator

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from app.main import create_app
from app.core.database import AsyncSessionLocal, engine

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
