"""FastAPI routes for idempotent event ingestion."""

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.db.session import get_db_session
from app.schemas.event import EventCreate, EventIngestResponse
from app.services.event_service import (
    EventService,
    IdempotencyConflictError,
    IdempotencyMismatchError,
    PayloadTooLargeError,
)

router = APIRouter(tags=["events"])


def get_redis_client(request: Request) -> Redis:
    """Retrieve shared Redis client from app state."""
    return request.app.state.redis


def get_app_settings(request: Request) -> Settings:
    """Retrieve application settings from app state."""
    return request.app.state.settings


def get_event_service(
    session: AsyncSession = Depends(get_db_session),
    redis_client: Redis = Depends(get_redis_client),
    settings: Settings = Depends(get_app_settings),
) -> EventService:
    """Construct EventService dependency."""
    return EventService(
        session=session,
        redis_client=redis_client,
        settings=settings,
    )


@router.post(
    "/events",
    response_model=EventIngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
@router.post(
    "/api/v1/events",
    response_model=EventIngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def ingest_event(
    payload: EventCreate,
    response: Response,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    service: EventService = Depends(get_event_service),
) -> EventIngestResponse:
    """Ingest a domain event idempotently and queue deliveries asynchronously."""
    try:
        result, is_duplicate = await service.ingest_event(
            payload,
            header_idempotency_key=idempotency_key,
        )
    except IdempotencyConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except (IdempotencyMismatchError, PayloadTooLargeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    if is_duplicate:
        response.status_code = status.HTTP_200_OK
    return result
