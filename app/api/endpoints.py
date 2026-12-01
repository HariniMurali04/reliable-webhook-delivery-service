"""FastAPI routes for webhook endpoint management."""

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.db.session import get_db_session
from app.schemas.endpoint import (
    EndpointCreate,
    EndpointCreateResponse,
    EndpointListResponse,
    EndpointResponse,
    EndpointUpdate,
)
from app.security.secrets import SecretCipher
from app.security.ssrf import HostResolver, SSRFValidationError
from app.services.endpoint_service import EndpointService

router = APIRouter(prefix="/api/v1/endpoints", tags=["endpoints"])


def get_app_settings(request: Request) -> Settings:
    """Return active application settings from app state."""
    return request.app.state.settings


def get_secret_cipher(request: Request) -> SecretCipher:
    """Return SecretCipher from app state."""
    return request.app.state.secret_cipher


def get_host_resolver(request: Request) -> HostResolver | None:
    """Return optional custom DNS resolver (used in tests) or None for system DNS."""
    return getattr(request.app.state, "host_resolver", None)


def get_endpoint_service(
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_app_settings),
    cipher: SecretCipher = Depends(get_secret_cipher),
    resolver: HostResolver | None = Depends(get_host_resolver),
) -> EndpointService:
    """Construct EndpointService dependency."""
    return EndpointService(
        session=session,
        cipher=cipher,
        settings=settings,
        resolver=resolver,
    )


@router.post(
    "",
    response_model=EndpointCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_endpoint(
    payload: EndpointCreate,
    service: EndpointService = Depends(get_endpoint_service),
) -> EndpointCreateResponse:
    """Register a new webhook endpoint and return its signing secret once."""
    try:
        endpoint, raw_secret = await service.create_endpoint(payload)
    except SSRFValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    base = EndpointResponse.model_validate(endpoint)
    return EndpointCreateResponse(**base.model_dump(), secret=raw_secret)


@router.get("", response_model=EndpointListResponse)
async def list_endpoints(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    service: EndpointService = Depends(get_endpoint_service),
) -> EndpointListResponse:
    """List registered webhook endpoints without exposing plaintext secrets."""
    items, total = await service.list_endpoints(limit=limit, offset=offset)
    return EndpointListResponse(
        items=[EndpointResponse.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/{endpoint_id}", response_model=EndpointResponse)
async def get_endpoint(
    endpoint_id: uuid.UUID,
    service: EndpointService = Depends(get_endpoint_service),
) -> EndpointResponse:
    """Retrieve a single webhook endpoint by ID."""
    endpoint = await service.get_endpoint(endpoint_id)
    if endpoint is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Webhook endpoint not found.",
        )
    return EndpointResponse.model_validate(endpoint)


@router.patch("/{endpoint_id}", response_model=EndpointResponse)
async def update_endpoint(
    endpoint_id: uuid.UUID,
    payload: EndpointUpdate,
    service: EndpointService = Depends(get_endpoint_service),
) -> EndpointResponse:
    """Update an existing webhook endpoint, re-validating its URL if modified."""
    try:
        endpoint = await service.update_endpoint(endpoint_id, payload)
    except SSRFValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    if endpoint is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Webhook endpoint not found.",
        )
    return EndpointResponse.model_validate(endpoint)


@router.delete("/{endpoint_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_endpoint(
    endpoint_id: uuid.UUID,
    service: EndpointService = Depends(get_endpoint_service),
) -> Response:
    """Delete a webhook endpoint."""
    deleted = await service.delete_endpoint(endpoint_id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Webhook endpoint not found.",
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{endpoint_id}/rotate-secret", response_model=EndpointCreateResponse)
async def rotate_endpoint_secret(
    endpoint_id: uuid.UUID,
    service: EndpointService = Depends(get_endpoint_service),
) -> EndpointCreateResponse:
    """Rotate signing secret for an endpoint and return the new secret once."""
    result = await service.rotate_secret(endpoint_id)
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Webhook endpoint not found.",
        )
    endpoint, raw_secret = result
    base = EndpointResponse.model_validate(endpoint)
    return EndpointCreateResponse(**base.model_dump(), secret=raw_secret)


@router.post("/{endpoint_id}/enable", response_model=EndpointResponse)
@router.post("/{endpoint_id}/reset-circuit", response_model=EndpointResponse)
async def reset_endpoint_circuit(
    endpoint_id: uuid.UUID,
    service: EndpointService = Depends(get_endpoint_service),
) -> EndpointResponse:
    """Re-enable a disabled endpoint and reset its circuit breaker."""
    endpoint = await service.reset_circuit(endpoint_id)
    if endpoint is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Webhook endpoint not found.",
        )
    return EndpointResponse.model_validate(endpoint)
