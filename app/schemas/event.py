"""Pydantic schemas for idempotent event ingestion."""

import re
import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator

EVENT_TYPE_PATTERN = re.compile(r"^[A-Za-z0-9._:-]+$")


class EventCreate(BaseModel):
    """Incoming domain event payload for webhook delivery."""

    event_type: str = Field(..., min_length=1, max_length=120)
    payload: dict[str, Any] = Field(...)
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=255)

    @field_validator("event_type")
    @classmethod
    def validate_event_type(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("event_type must not be blank.")
        if not EVENT_TYPE_PATTERN.match(stripped):
            raise ValueError(
                "event_type may only contain letters, digits, '.', '_', ':', and '-'."
            )
        return stripped

    @field_validator("idempotency_key")
    @classmethod
    def validate_idempotency_key(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            raise ValueError("idempotency_key must not be blank when provided.")
        return stripped


class EventIngestResponse(BaseModel):
    """Response returned by event ingestion API."""

    event_id: uuid.UUID
    event_type: str
    idempotency_key: str | None
    deduplicated: bool
    deliveries_created: int
    delivery_ids: list[uuid.UUID]
    queued: bool
    created_at: datetime
