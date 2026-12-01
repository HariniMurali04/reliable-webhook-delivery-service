"""FastAPI application entrypoint."""

import logging
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.api.deliveries import router as deliveries_router
from app.api.endpoints import router as endpoints_router
from app.api.events import router as events_router
from app.api.health import router as health_router
from app.config import get_settings
from app.dashboard.routes import router as dashboard_router
from app.db.session import engine
from app.queue.redis_queue import create_redis_client
from app.security.secrets import SecretCipher

logger = logging.getLogger(__name__)
STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Manage startup and shutdown of shared DB, Redis, and crypto resources."""
    settings = get_settings()
    app.state.settings = settings
    app.state.secret_cipher = SecretCipher(settings.secret_encryption_key)
    if settings.app_env.lower() == "production" and not settings.dashboard_csrf_secret:
        logger.warning(
            "DASHBOARD_CSRF_SECRET is not set in production; generating ephemeral CSRF secret."
        )
    app.state.csrf_secret = settings.dashboard_csrf_secret or secrets.token_urlsafe(32)
    app.state.redis = create_redis_client(settings.redis_url)
    try:
        yield
    finally:
        await app.state.redis.aclose()
        await engine.dispose()


def create_app() -> FastAPI:
    """Construct and configure the FastAPI application."""
    settings = get_settings()
    application = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        lifespan=lifespan,
    )
    application.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    application.include_router(health_router)
    application.include_router(endpoints_router)
    application.include_router(events_router)
    application.include_router(deliveries_router)
    application.include_router(dashboard_router)
    return application


app = create_app()
