"""Health check endpoints for API, PostgreSQL, and Redis."""

from fastapi import APIRouter, Depends, Request, Response, status
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import check_database_health, get_db_session
from app.queue.redis_queue import check_redis_health

router = APIRouter(prefix="/health", tags=["health"])


def get_redis_client(request: Request) -> Redis:
    """Retrieve the shared Redis client stored on application state."""
    return request.app.state.redis


@router.get("/live")
async def health_live() -> dict[str, str]:
    """Liveness probe for the API process."""
    return {"status": "ok", "service": "api"}


@router.get("/db")
async def health_database(
    response: Response,
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, str]:
    """Readiness probe verifying PostgreSQL connectivity."""
    healthy = await check_database_health(session)
    if not healthy:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "unhealthy", "database": "unreachable"}
    return {"status": "ok", "database": "ok"}


@router.get("/redis")
async def health_redis(
    response: Response,
    redis_client: Redis = Depends(get_redis_client),
) -> dict[str, str]:
    """Readiness probe verifying Redis connectivity."""
    healthy = await check_redis_health(redis_client)
    if not healthy:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "unhealthy", "redis": "unreachable"}
    return {"status": "ok", "redis": "ok"}


@router.get("")
async def health_overall(
    response: Response,
    session: AsyncSession = Depends(get_db_session),
    redis_client: Redis = Depends(get_redis_client),
) -> dict[str, str]:
    """Combined health check for API, PostgreSQL, and Redis."""
    db_ok = await check_database_health(session)
    redis_ok = await check_redis_health(redis_client)

    overall = "ok" if (db_ok and redis_ok) else "degraded"
    if overall != "ok":
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return {
        "status": overall,
        "api": "ok",
        "database": "ok" if db_ok else "unreachable",
        "redis": "ok" if redis_ok else "unreachable",
    }
