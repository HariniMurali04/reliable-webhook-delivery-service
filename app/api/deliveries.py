"""FastAPI routes for deliveries, dead-letter queue listing, and replay."""

import uuid

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.db.session import get_db_session
from app.schemas.delivery import (
    BulkReplayRequest,
    BulkReplayResponse,
    DeliveryDetailResponse,
    DeliveryListResponse,
    ReplayRequest,
    ReplayResultResponse,
)
from app.services.delivery_service import DeliveryService, ReplayConflictError

router = APIRouter(prefix="/api/v1", tags=["deliveries"])


def get_delivery_service(
    request: Request,
    session: AsyncSession = Depends(get_db_session),
) -> DeliveryService:
    """Construct DeliveryService dependency."""
    redis_client: Redis = request.app.state.redis
    settings: Settings = request.app.state.settings
    return DeliveryService(session=session, redis_client=redis_client, settings=settings)


@router.get("/deliveries", response_model=DeliveryListResponse)
async def list_deliveries(
    status_filter: str | None = Query(default=None, alias="status"),
    endpoint_id: uuid.UUID | None = Query(default=None),
    event_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    service: DeliveryService = Depends(get_delivery_service),
) -> DeliveryListResponse:
    """List webhook deliveries with optional filters."""
    items, total = await service.list_deliveries(
        status_filter=status_filter,
        endpoint_id=endpoint_id,
        event_id=event_id,
        limit=limit,
        offset=offset,
    )
    return DeliveryListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/deliveries/{delivery_id}", response_model=DeliveryDetailResponse)
async def get_delivery_detail(
    delivery_id: uuid.UUID,
    service: DeliveryService = Depends(get_delivery_service),
) -> DeliveryDetailResponse:
    """Retrieve a delivery with event payload, attempt history, and replay audit records."""
    detail = await service.get_delivery_detail(delivery_id)
    if detail is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Delivery not found.",
        )
    return detail


@router.get("/dlq", response_model=DeliveryListResponse)
async def list_dlq_deliveries(
    endpoint_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    service: DeliveryService = Depends(get_delivery_service),
) -> DeliveryListResponse:
    """List failed/dead-lettered deliveries."""
    items, total = await service.list_dlq(
        endpoint_id=endpoint_id,
        limit=limit,
        offset=offset,
    )
    return DeliveryListResponse(items=items, total=total, limit=limit, offset=offset)


@router.post("/dlq/{delivery_id}/replay", response_model=ReplayResultResponse)
@router.post("/deliveries/{delivery_id}/replay", response_model=ReplayResultResponse)
async def replay_single_delivery(
    delivery_id: uuid.UUID,
    body: ReplayRequest | None = Body(default=None),
    service: DeliveryService = Depends(get_delivery_service),
) -> ReplayResultResponse:
    """Replay a single failed delivery with full audit trail."""
    req = body or ReplayRequest()
    try:
        result = await service.replay_delivery(
            delivery_id,
            reason=req.reason,
            triggered_by=req.triggered_by,
            additional_attempts=req.additional_attempts,
        )
    except ReplayConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Delivery not found.",
        )
    return result


@router.post("/dlq/replay-batch", response_model=BulkReplayResponse)
@router.post("/dlq/replay", response_model=BulkReplayResponse)
async def replay_dlq_bulk(
    body: BulkReplayRequest | None = Body(default=None),
    service: DeliveryService = Depends(get_delivery_service),
) -> BulkReplayResponse:
    """Replay eligible failed deliveries in bulk, skipping disabled endpoints."""
    req = body or BulkReplayRequest()
    return await service.replay_bulk(
        endpoint_id=req.endpoint_id,
        limit=req.limit,
        reason=req.reason,
        triggered_by=req.triggered_by,
        additional_attempts=req.additional_attempts,
    )
