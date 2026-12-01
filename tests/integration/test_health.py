"""Integration tests for API, PostgreSQL, and Redis health endpoints."""

import httpx
import pytest

from app.main import create_app


@pytest.mark.asyncio
async def test_health_live_returns_ok(api_client: httpx.AsyncClient) -> None:
    """Verify API liveness endpoint responds with 200 OK."""
    response = await api_client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "api"}


@pytest.mark.asyncio
async def test_health_db_returns_ok(api_client: httpx.AsyncClient) -> None:
    """Verify PostgreSQL health check endpoint reports ok."""
    response = await api_client.get("/health/db")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "ok"}


@pytest.mark.asyncio
async def test_health_redis_returns_ok(api_client: httpx.AsyncClient) -> None:
    """Verify Redis health check endpoint reports ok."""
    response = await api_client.get("/health/redis")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "redis": "ok"}


@pytest.mark.asyncio
async def test_health_overall_returns_ok(api_client: httpx.AsyncClient) -> None:
    """Verify combined /health endpoint reports all dependencies healthy."""
    response = await api_client.get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "api": "ok",
        "database": "ok",
        "redis": "ok",
    }


@pytest.mark.asyncio
async def test_health_returns_503_when_redis_unreachable() -> None:
    """Verify /health/redis returns 503 when Redis cannot be reached."""
    from redis.asyncio import Redis

    from app.config import get_settings

    test_app = create_app()
    test_app.state.settings = get_settings()
    broken_redis = Redis.from_url("redis://localhost:6399/0", decode_responses=True)
    test_app.state.redis = broken_redis

    transport = httpx.ASGITransport(app=test_app)
    try:
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            response = await client.get("/health/redis")
            assert response.status_code == 503
            assert response.json() == {"status": "unhealthy", "redis": "unreachable"}
    finally:
        await broken_redis.aclose()
