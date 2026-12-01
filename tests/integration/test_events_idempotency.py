"""Integration tests for event ingestion, idempotency, concurrency, and outbox recovery."""

import asyncio
import uuid

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    Delivery,
    DeliveryStatus,
    Event,
    OutboxMessage,
    OutboxStatus,
)
from app.queue.redis_queue import READY_QUEUE_KEY, ready_queue_length
from app.services.outbox_service import OutboxService


async def _create_endpoint(
    api_client: httpx.AsyncClient,
    *,
    name: str,
    url: str,
    subscribed_events: list[str],
    is_active: bool = True,
) -> str:
    resp = await api_client.post(
        "/api/v1/endpoints",
        json={
            "name": name,
            "url": url,
            "subscribed_events": subscribed_events,
            "is_active": is_active,
        },
    )
    assert resp.status_code == 201
    return str(resp.json()["id"])


@pytest.mark.asyncio
async def test_normal_event_creation_persists_and_queues_without_http_delivery(
    api_client: httpx.AsyncClient,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """POST /events persists event, creates pending delivery, and queues ID in Redis."""
    endpoint_id = await _create_endpoint(
        api_client,
        name="Orders Consumer",
        url="https://93.184.216.34/webhooks/orders",
        subscribed_events=["order.created"],
    )

    resp = await api_client.post(
        "/events",
        headers={"Idempotency-Key": "order-evt-100"},
        json={
            "event_type": "order.created",
            "payload": {"order_id": 100, "total": 99.5},
        },
    )
    assert resp.status_code == 202
    data = resp.json()
    assert data["event_type"] == "order.created"
    assert data["idempotency_key"] == "order-evt-100"
    assert data["deduplicated"] is False
    assert data["deliveries_created"] == 1
    assert data["queued"] is True
    assert len(data["delivery_ids"]) == 1

    delivery_id = data["delivery_ids"][0]
    delivery = (
        await db_session.execute(
            select(Delivery).where(Delivery.id == uuid.UUID(delivery_id))
        )
    ).scalar_one()
    assert str(delivery.endpoint_id) == endpoint_id
    assert delivery.status == DeliveryStatus.PENDING.value
    assert delivery.attempt_count == 0

    outbox = (
        await db_session.execute(
            select(OutboxMessage).where(OutboxMessage.aggregate_id == delivery.id)
        )
    ).scalar_one()
    assert outbox.status == OutboxStatus.PUBLISHED.value
    assert outbox.published_at is not None

    assert await ready_queue_length(redis_client) == 1
    queued_id = await redis_client.lindex(READY_QUEUE_KEY, 0)
    assert queued_id == delivery_id


@pytest.mark.asyncio
async def test_event_with_no_matching_subscribers(
    api_client: httpx.AsyncClient,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """Events with no matching active endpoints save the event and queue zero deliveries."""
    await _create_endpoint(
        api_client,
        name="Invoice Only",
        url="https://93.184.216.34/invoices",
        subscribed_events=["invoice.paid"],
        is_active=True,
    )
    await _create_endpoint(
        api_client,
        name="Disabled Wildcard",
        url="https://1.1.1.1/all",
        subscribed_events=["*"],
        is_active=False,
    )

    resp = await api_client.post(
        "/events",
        json={
            "event_type": "order.created",
            "payload": {"order_id": 200},
        },
    )
    assert resp.status_code == 202
    data = resp.json()
    assert data["deliveries_created"] == 0
    assert data["delivery_ids"] == []
    assert data["queued"] is True
    assert data["idempotency_key"] is None

    event_count = (await db_session.execute(select(func.count()).select_from(Event))).scalar_one()
    delivery_count = (
        await db_session.execute(select(func.count()).select_from(Delivery))
    ).scalar_one()
    assert event_count == 1
    assert delivery_count == 0
    assert await ready_queue_length(redis_client) == 0


@pytest.mark.asyncio
async def test_event_fans_out_to_multiple_matching_subscribers(
    api_client: httpx.AsyncClient,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """Matching exact and wildcard enabled endpoints each receive one delivery."""
    ep1 = await _create_endpoint(
        api_client,
        name="Exact Match",
        url="https://93.184.216.34/exact",
        subscribed_events=["payment.succeeded"],
        is_active=True,
    )
    ep2 = await _create_endpoint(
        api_client,
        name="Wildcard Match",
        url="https://1.1.1.1/wildcard",
        subscribed_events=["*"],
        is_active=True,
    )
    await _create_endpoint(
        api_client,
        name="Other Event",
        url="https://8.8.8.8/other",
        subscribed_events=["payment.failed"],
        is_active=True,
    )
    await _create_endpoint(
        api_client,
        name="Disabled Exact",
        url="https://93.184.216.34/disabled",
        subscribed_events=["payment.succeeded"],
        is_active=False,
    )

    resp = await api_client.post(
        "/api/v1/events",
        json={
            "event_type": "payment.succeeded",
            "payload": {"payment_id": "pay_123"},
            "idempotency_key": "pay-123",
        },
    )
    assert resp.status_code == 202
    data = resp.json()
    assert data["deliveries_created"] == 2
    assert len(data["delivery_ids"]) == 2
    assert await ready_queue_length(redis_client) == 2

    deliveries = list((await db_session.execute(select(Delivery))).scalars().all())
    assert {str(d.endpoint_id) for d in deliveries} == {ep1, ep2}


@pytest.mark.asyncio
async def test_duplicate_idempotency_key_returns_original_and_rejects_conflict(
    api_client: httpx.AsyncClient,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """Duplicate key with same payload returns 200; different payload returns 409."""
    await _create_endpoint(
        api_client,
        name="Subscriber",
        url="https://93.184.216.34/sub",
        subscribed_events=["*"],
    )

    first = await api_client.post(
        "/events",
        json={
            "event_type": "user.created",
            "payload": {"user_id": 42, "plan": "pro"},
            "idempotency_key": "user-42",
        },
    )
    assert first.status_code == 202
    first_data = first.json()
    assert first_data["deduplicated"] is False

    # Same idempotency_key + same payload (even with different key order) -> 200 deduplicated
    second = await api_client.post(
        "/events",
        headers={"Idempotency-Key": "user-42"},
        json={
            "event_type": "user.created",
            "payload": {"plan": "pro", "user_id": 42},
        },
    )
    assert second.status_code == 200
    second_data = second.json()
    assert second_data["deduplicated"] is True
    assert second_data["event_id"] == first_data["event_id"]
    assert second_data["deliveries_created"] == 0
    assert second_data["delivery_ids"] == first_data["delivery_ids"]

    # Same idempotency_key + different payload -> 409 Conflict
    conflict = await api_client.post(
        "/events",
        json={
            "event_type": "user.created",
            "payload": {"user_id": 42, "plan": "enterprise"},
            "idempotency_key": "user-42",
        },
    )
    assert conflict.status_code == 409

    # Mismatched header and body keys -> 422
    mismatch = await api_client.post(
        "/events",
        headers={"Idempotency-Key": "header-key"},
        json={
            "event_type": "user.created",
            "payload": {"user_id": 99},
            "idempotency_key": "body-key",
        },
    )
    assert mismatch.status_code == 422

    # Still only 1 Event, 1 Delivery, and 1 Redis item
    assert (await db_session.execute(select(func.count()).select_from(Event))).scalar_one() == 1
    assert (
        await db_session.execute(select(func.count()).select_from(Delivery))
    ).scalar_one() == 1
    assert await ready_queue_length(redis_client) == 1


@pytest.mark.asyncio
async def test_concurrent_duplicate_requests_create_only_one_event_and_delivery(
    api_client: httpx.AsyncClient,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """Concurrent requests sharing an idempotency key must safely deduplicate."""
    await _create_endpoint(
        api_client,
        name="Concurrent Target",
        url="https://93.184.216.34/concurrent",
        subscribed_events=["checkout.completed"],
    )

    async def send_once() -> httpx.Response:
        return await api_client.post(
            "/events",
            json={
                "event_type": "checkout.completed",
                "payload": {"cart_id": "cart-777", "amount": 120},
                "idempotency_key": "concurrent-checkout-777",
            },
        )

    responses = await asyncio.gather(*(send_once() for _ in range(8)))

    status_codes = [r.status_code for r in responses]
    assert status_codes.count(202) == 1
    assert status_codes.count(200) == 7

    event_ids = {r.json()["event_id"] for r in responses}
    assert len(event_ids) == 1

    created_counts = [r.json()["deliveries_created"] for r in responses]
    assert sorted(created_counts) == [0, 0, 0, 0, 0, 0, 0, 1]

    assert (await db_session.execute(select(func.count()).select_from(Event))).scalar_one() == 1
    assert (
        await db_session.execute(select(func.count()).select_from(Delivery))
    ).scalar_one() == 1
    assert await ready_queue_length(redis_client) == 1


@pytest.mark.asyncio
async def test_redis_failure_preserves_outbox_and_recovers_on_flush(
    api_client: httpx.AsyncClient,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """When Redis is down, committed events persist in outbox and flush when Redis recovers."""
    await _create_endpoint(
        api_client,
        name="Outbox Target",
        url="https://93.184.216.34/outbox",
        subscribed_events=["shipment.dispatched"],
    )

    app = api_client._transport.app  # type: ignore[attr-defined]
    broken_redis = Redis.from_url(
        "redis://localhost:6399/0",
        decode_responses=True,
        socket_connect_timeout=0.3,
    )
    app.state.redis = broken_redis
    try:
        resp = await api_client.post(
            "/events",
            json={
                "event_type": "shipment.dispatched",
                "payload": {"tracking": "TRK-999"},
                "idempotency_key": "ship-999",
            },
        )
        assert resp.status_code == 202
        data = resp.json()
        assert data["deliveries_created"] == 1
        assert data["queued"] is False
    finally:
        app.state.redis = redis_client
        await broken_redis.aclose()

    # Verify outbox row is still pending with failure recorded
    outbox = (await db_session.execute(select(OutboxMessage))).scalar_one()
    assert outbox.status == OutboxStatus.PENDING.value
    assert outbox.attempts >= 1
    assert outbox.last_error is not None
    assert await ready_queue_length(redis_client) == 0

    # Simulate Redis recovery and outbox relay flush
    relay = OutboxService(db_session, redis_client)
    published = await relay.flush_pending()
    assert published == 1

    await db_session.refresh(outbox)
    assert outbox.status == OutboxStatus.PUBLISHED.value
    assert outbox.last_error is None
    assert await ready_queue_length(redis_client) == 1
    assert await redis_client.lindex(READY_QUEUE_KEY, 0) == data["delivery_ids"][0]
