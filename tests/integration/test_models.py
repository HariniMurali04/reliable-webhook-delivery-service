"""Integration tests for PostgreSQL ORM models, constraints, and relationships."""

import uuid

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.db.models import (
    AttemptStatus,
    CircuitState,
    Delivery,
    DeliveryAttempt,
    DeliveryStatus,
    Event,
    WebhookEndpoint,
)


@pytest.mark.asyncio
async def test_create_endpoint_event_delivery_and_attempt_relationships(
    db_session: AsyncSession,
) -> None:
    """Verify full relational chain and defaults across all four tables."""
    endpoint = WebhookEndpoint(
        name="Orders Consumer",
        url="https://example.com/webhooks/orders",
        encrypted_secret="enc:" + "a" * 64,
        secret_hint="whsec_****aaaa",
        subscribed_events=["order.created"],
    )
    event = Event(
        event_type="order.created",
        idempotency_key="idem-order-1001",
        payload={"order_id": 1001, "amount": 49.99},
        payload_hash="b" * 64,
    )
    db_session.add_all([endpoint, event])
    await db_session.flush()

    delivery = Delivery(
        event_id=event.id,
        endpoint_id=endpoint.id,
    )
    db_session.add(delivery)
    await db_session.flush()

    attempt = DeliveryAttempt(
        delivery_id=delivery.id,
        attempt_number=1,
        status=AttemptStatus.SUCCESS.value,
        http_status_code=200,
        response_body='{"ok": true}',
        duration_ms=42,
    )
    db_session.add(attempt)
    await db_session.commit()

    stmt = (
        select(Delivery)
        .where(Delivery.id == delivery.id)
        .options(
            selectinload(Delivery.event),
            selectinload(Delivery.endpoint),
            selectinload(Delivery.attempts),
        )
    )
    loaded = (await db_session.execute(stmt)).scalar_one()

    assert loaded.status == DeliveryStatus.PENDING.value
    assert loaded.attempt_count == 0
    assert loaded.max_attempts == 6
    assert loaded.endpoint.circuit_state == CircuitState.CLOSED.value
    assert loaded.endpoint.is_active is True
    assert loaded.event.idempotency_key == "idem-order-1001"
    assert len(loaded.attempts) == 1
    assert loaded.attempts[0].http_status_code == 200
    assert loaded.created_at is not None
    assert loaded.updated_at is not None


@pytest.mark.asyncio
async def test_event_idempotency_key_must_be_unique(db_session: AsyncSession) -> None:
    """Verify database enforces unique idempotency_key on events."""
    first = Event(
        event_type="user.signup",
        idempotency_key="dup-key-1",
        payload={"user_id": 1},
        payload_hash="c" * 64,
    )
    second = Event(
        event_type="user.signup",
        idempotency_key="dup-key-1",
        payload={"user_id": 1},
        payload_hash="c" * 64,
    )
    db_session.add(first)
    await db_session.commit()

    db_session.add(second)
    with pytest.raises(IntegrityError):
        await db_session.commit()
    await db_session.rollback()


@pytest.mark.asyncio
async def test_delivery_unique_event_endpoint_constraint(
    db_session: AsyncSession,
) -> None:
    """Verify at most one Delivery row can exist per (event_id, endpoint_id)."""
    endpoint = WebhookEndpoint(
        name="Billing",
        url="https://example.com/billing",
        encrypted_secret="enc:" + "d" * 64,
        secret_hint="whsec_****dddd",
    )
    event = Event(
        event_type="invoice.paid",
        idempotency_key="inv-1",
        payload={"invoice_id": "inv-1"},
        payload_hash="e" * 64,
    )
    db_session.add_all([endpoint, event])
    await db_session.flush()

    db_session.add(Delivery(event_id=event.id, endpoint_id=endpoint.id))
    await db_session.commit()

    db_session.add(Delivery(event_id=event.id, endpoint_id=endpoint.id))
    with pytest.raises(IntegrityError):
        await db_session.commit()
    await db_session.rollback()


@pytest.mark.asyncio
async def test_delivery_invalid_status_rejected_by_check_constraint(
    db_session: AsyncSession,
) -> None:
    """Verify PostgreSQL check constraint blocks invalid delivery statuses."""
    endpoint = WebhookEndpoint(
        name="Status Check",
        url="https://example.com/status",
        encrypted_secret="enc:" + "f" * 64,
        secret_hint="whsec_****ffff",
    )
    event = Event(
        event_type="ping",
        idempotency_key=f"ping-{uuid.uuid4()}",
        payload={},
        payload_hash="0" * 64,
    )
    db_session.add_all([endpoint, event])
    await db_session.flush()

    bad_delivery = Delivery(
        event_id=event.id,
        endpoint_id=endpoint.id,
        status="unknown_status",
    )
    db_session.add(bad_delivery)
    with pytest.raises(IntegrityError):
        await db_session.commit()
    await db_session.rollback()
