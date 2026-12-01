"""Shared pytest fixtures for real PostgreSQL and Redis integration tests."""

import secrets
from collections.abc import AsyncGenerator

import httpx
import pytest_asyncio
from cryptography.fernet import Fernet
from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.config import Settings, get_settings
from app.db.session import get_db_session
from app.main import create_app
from app.security.secrets import SecretCipher


@pytest_asyncio.fixture
async def db_engine() -> AsyncGenerator[AsyncEngine, None]:
    """Provide a NullPool async engine per test to avoid cross-loop pool issues."""
    settings = get_settings()
    engine = create_async_engine(settings.database_url, poolclass=NullPool)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest_asyncio.fixture
async def db_session(db_engine: AsyncEngine) -> AsyncGenerator[AsyncSession, None]:
    """Provide a clean database session and truncate tables after each test."""
    session_factory = async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    async with session_factory() as session:
        await session.execute(
            text(
                "TRUNCATE TABLE outbox_messages, delivery_replays, delivery_attempts, "
                "deliveries, events, webhook_endpoints RESTART IDENTITY CASCADE"
            )
        )
        await session.commit()
        yield session
        await session.rollback()
        await session.execute(
            text(
                "TRUNCATE TABLE outbox_messages, delivery_replays, delivery_attempts, "
                "deliveries, events, webhook_endpoints RESTART IDENTITY CASCADE"
            )
        )
        await session.commit()


@pytest_asyncio.fixture
async def redis_client() -> AsyncGenerator[Redis, None]:
    """Provide a Redis client flushed before/after each test."""
    settings = get_settings()
    client = Redis.from_url(settings.redis_url, decode_responses=True)
    await client.flushdb()
    try:
        yield client
    finally:
        await client.flushdb()
        await client.aclose()


@pytest_asyncio.fixture
async def api_client(
    db_engine: AsyncEngine,
    db_session: AsyncSession,
    redis_client: Redis,
) -> AsyncGenerator[httpx.AsyncClient, None]:
    """Provide an ASGI AsyncClient wired to real PostgreSQL and Redis."""
    test_app = create_app()
    session_factory = async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )

    async def override_get_db_session() -> AsyncGenerator[AsyncSession, None]:
        async with session_factory() as session:
            yield session

    settings = Settings()
    if not settings.secret_encryption_key:
        settings.secret_encryption_key = Fernet.generate_key().decode()
    test_app.dependency_overrides[get_db_session] = override_get_db_session
    test_app.state.settings = settings
    test_app.state.secret_cipher = SecretCipher(settings.secret_encryption_key)
    test_app.state.csrf_secret = settings.dashboard_csrf_secret or secrets.token_urlsafe(32)
    test_app.state.redis = redis_client

    transport = httpx.ASGITransport(app=test_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client
