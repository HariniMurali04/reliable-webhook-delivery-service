"""Pydantic schemas for webhook endpoint management."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _normalize_events(events: list[str]) -> list[str]:
    """Validate and deduplicate subscribed event names while preserving order."""
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in events:
        value = item.strip()
        if not value:
            raise ValueError("Subscribed event names must be non-empty strings.")
        if len(value) > 120:
            raise ValueError("Subscribed event names must be at most 120 characters.")
        if value not in seen:
            seen.add(value)
            cleaned.append(value)
    if not cleaned:
        raise ValueError("At least one subscribed event is required.")
    return cleaned


class EndpointCreate(BaseModel):
    """Request payload for registering a new webhook endpoint."""

    name: str = Field(..., min_length=1, max_length=120)
    url: str = Field(..., min_length=1, max_length=2048)
    subscribed_events: list[str] = Field(default_factory=lambda: ["*"], min_length=1)
    is_active: bool = Field(default=True)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Endpoint name must not be blank.")
        return stripped

    @field_validator("subscribed_events")
    @classmethod
    def validate_events(cls, value: list[str]) -> list[str]:
        return _normalize_events(value)


class EndpointUpdate(BaseModel):
    """Request payload for partially updating an existing webhook endpoint."""

    name: str | None = Field(default=None, min_length=1, max_length=120)
    url: str | None = Field(default=None, min_length=1, max_length=2048)
    subscribed_events: list[str] | None = Field(default=None, min_length=1)
    is_active: bool | None = Field(default=None)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            raise ValueError("Endpoint name must not be blank.")
        return stripped

    @field_validator("subscribed_events")
    @classmethod
    def validate_events(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        return _normalize_events(value)


class EndpointResponse(BaseModel):
    """Public representation of a webhook endpoint (never includes full secret)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    url: str
    secret_hint: str
    subscribed_events: list[str]
    is_active: bool
    circuit_state: str
    consecutive_failures: int
    circuit_opened_at: datetime | None
    disabled_reason: str | None
    created_at: datetime
    updated_at: datetime


class EndpointCreateResponse(EndpointResponse):
    """One-time creation/rotation response including the plaintext signing secret."""

    secret: str


class EndpointListResponse(BaseModel):
    """Paginated list of webhook endpoints."""

    items: list[EndpointResponse]
    total: int
    limit: int
    offset: int
