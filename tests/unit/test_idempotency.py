"""Unit tests for event idempotency hashing, key resolution, and input validation."""

import pytest
from pydantic import ValidationError

from app.schemas.endpoint import EndpointCreate, EndpointUpdate
from app.schemas.event import EventCreate
from app.services.event_service import (
    EventService,
    IdempotencyMismatchError,
    compute_payload_hash,
)


def test_compute_payload_hash_is_canonical_and_sensitive_to_changes() -> None:
    """Equivalent JSON dicts produce identical hashes regardless of key order."""
    hash_a = compute_payload_hash(
        "order.created",
        {"b": 2, "a": {"z": True, "y": "café"}},
    )
    hash_b = compute_payload_hash(
        "order.created",
        {"a": {"y": "café", "z": True}, "b": 2},
    )
    assert hash_a == hash_b
    assert len(hash_a) == 64

    # Changing event_type or payload value changes the hash
    assert (
        compute_payload_hash(
            "order.updated",
            {"b": 2, "a": {"z": True, "y": "café"}},
        )
        != hash_a
    )
    assert (
        compute_payload_hash(
            "order.created",
            {"b": 3, "a": {"z": True, "y": "café"}},
        )
        != hash_a
    )


def test_resolve_idempotency_key_handles_header_body_matching_and_conflicts() -> None:
    """Header and body idempotency keys resolve consistently and reject mismatches."""
    assert (
        EventService._resolve_idempotency_key(body_key="k1", header_key=None) == "k1"
    )
    assert (
        EventService._resolve_idempotency_key(body_key=None, header_key=" k2 ") == "k2"
    )
    assert (
        EventService._resolve_idempotency_key(body_key="k3", header_key="k3") == "k3"
    )
    assert (
        EventService._resolve_idempotency_key(body_key=None, header_key=None) is None
    )

    with pytest.raises(IdempotencyMismatchError, match="must not be blank"):
        EventService._resolve_idempotency_key(body_key=None, header_key="   ")

    with pytest.raises(IdempotencyMismatchError, match="does not match"):
        EventService._resolve_idempotency_key(body_key="k1", header_key="k2")


def test_event_create_and_endpoint_schema_input_validation() -> None:
    """Pydantic schemas reject blank names, invalid event_type chars, and empty event lists."""
    with pytest.raises(ValidationError):
        EventCreate(event_type="   ", payload={"ok": True})

    with pytest.raises(ValidationError):
        EventCreate(event_type="bad event!", payload={"ok": True})

    with pytest.raises(ValidationError):
        EventCreate(event_type="order.created", payload={"ok": True}, idempotency_key="   ")

    with pytest.raises(ValidationError):
        EndpointCreate(name="   ", url="https://93.184.216.34/hook")

    with pytest.raises(ValidationError):
        EndpointCreate(
            name="Valid",
            url="https://93.184.216.34/hook",
            subscribed_events=["   "],
        )

    ep = EndpointCreate(
        name="  Billing  ",
        url="https://93.184.216.34/hook",
        subscribed_events=["order.created", "order.created", " invoice.paid "],
    )
    assert ep.name == "Billing"
    assert ep.subscribed_events == ["order.created", "invoice.paid"]

    ep_update = EndpointUpdate(name="  Updated ", subscribed_events=["a", "a"])
    assert ep_update.name == "Updated"
    assert ep_update.subscribed_events == ["a"]
