"""Pydantic schemas for delivery tracking, dead-letter queue, and replay audit."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class DeliveryAttemptResponse(BaseModel):
    """Serialized representation of a single webhook delivery attempt."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    attempt_number: int
    status: str
    http_status_code: int | None
    response_body: str | None
    error_message: str | None
    duration_ms: int | None
    created_at: datetime


class DeliveryReplayResponse(BaseModel):
    """Audit record for a DLQ replay action."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    previous_status: str
    previous_attempt_count: int
    new_max_attempts: int
    reason: str | None
    triggered_by: str
    created_at: datetime


class DeliveryResponse(BaseModel):
    """Summary representation of a webhook delivery."""

    id: uuid.UUID
    event_id: uuid.UUID
    endpoint_id: uuid.UUID
    event_type: str
    endpoint_name: str
    endpoint_url: str
    status: str
    attempt_count: int
    max_attempts: int
    next_retry_at: datetime | None
    last_error: str | None
    delivered_at: datetime | None
    dead_lettered_at: datetime | None
    created_at: datetime
    updated_at: datetime


class DeliveryDetailResponse(DeliveryResponse):
    """Full delivery detail including event payload, attempts, and replay audit trail."""

    event_payload: dict[str, Any]
    attempts: list[DeliveryAttemptResponse]
    replays: list[DeliveryReplayResponse]


class DeliveryListResponse(BaseModel):
    """Paginated list of deliveries or DLQ items."""

    items: list[DeliveryResponse]
    total: int
    limit: int
    offset: int


class ReplayRequest(BaseModel):
    """Optional audit metadata for single delivery replay."""

    reason: str | None = Field(default=None, max_length=255)
    triggered_by: str = Field(default="api", min_length=1, max_length=120)
    additional_attempts: int | None = Field(default=None, ge=1, le=20)


class BulkReplayRequest(ReplayRequest):
    """Parameters for bulk replay of eligible failed deliveries."""

    endpoint_id: uuid.UUID | None = Field(default=None)
    limit: int = Field(default=50, ge=1, le=200)


class ReplayResultResponse(BaseModel):
    """Outcome of replaying a single failed delivery."""

    delivery_id: uuid.UUID
    replay_id: uuid.UUID
    status: str
    new_max_attempts: int
    queued: bool


class BulkReplayResponse(BaseModel):
    """Outcome of a bulk DLQ replay operation."""

    replayed_count: int
    skipped_disabled_count: int
    replayed_delivery_ids: list[uuid.UUID]
    queued: bool
