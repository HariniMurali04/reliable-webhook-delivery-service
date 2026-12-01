"""Integration tests for Redis retry ZSET scheduling, Lua promotion, and max attempts."""

import asyncio
import time
import uuid

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.config import Settings
from app.db.models import Delivery, DeliveryAttempt, DeliveryStatus
from app.queue.redis_queue import (
    READY_QUEUE_KEY,
    RETRY_QUEUE_KEY,
    promote_due_retries,
    ready_queue_length,
    schedule_retry_delivery,
    scheduled_retry_count,
)
from worker.worker import WebhookWorker


def _make_session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


async def _setup_delivery(
    api_client: httpx.AsyncClient,
    *,
    event_type: str,
) -> str:
    ep_resp = await api_client.post(
        "/api/v1/endpoints",
        json={
            "name": f"Target {event_type}",
            "url": "https://93.184.216.34/retry-target",
            "subscribed_events": [event_type],
        },
    )
    assert ep_resp.status_code == 201

    evt_resp = await api_client.post(
        "/events",
        json={
            "event_type": event_type,
            "payload": {"test": True},
            "idempotency_key": f"idem-{uuid.uuid4()}",
        },
    )
    assert evt_resp.status_code == 202
    return str(evt_resp.json()["delivery_ids"][0])


@pytest.mark.asyncio
async def test_scheduler_moves_only_due_deliveries_and_prevents_duplicates(
    redis_client: Redis,
) -> None:
    """Scheduler moves due ZSET items to ready queue and blocks duplicate retry scheduling."""
    now = 1_700_000_000.0
    due_id = str(uuid.uuid4())
    future_id = str(uuid.uuid4())

    # Scheduling same (delivery_id, attempt_number=1) twice only succeeds once
    first_sched = await schedule_retry_delivery(
        redis_client,
        due_id,
        now - 5.0,
        attempt_number=1,
    )
    duplicate_sched = await schedule_retry_delivery(
        redis_client,
        due_id,
        now + 999.0,
        attempt_number=1,
    )
    assert first_sched is True
    assert duplicate_sched is False
    assert await redis_client.zscore(RETRY_QUEUE_KEY, due_id) == pytest.approx(now - 5.0)

    # Future retry stays untouched when promoting at `now`
    assert (
        await schedule_retry_delivery(
            redis_client,
            future_id,
            now + 60.0,
            attempt_number=1,
        )
        is True
    )
    assert await scheduled_retry_count(redis_client) == 2

    # Concurrent promotion calls only move due_id once
    res_a, res_b = await asyncio.gather(
        promote_due_retries(redis_client, now_epoch=now),
        promote_due_retries(redis_client, now_epoch=now),
    )
    all_promoted = res_a + res_b
    assert all_promoted == [due_id]
    assert await ready_queue_length(redis_client) == 1
    assert await scheduled_retry_count(redis_client) == 1
    assert await redis_client.zscore(RETRY_QUEUE_KEY, future_id) == pytest.approx(now + 60.0)


@pytest.mark.asyncio
async def test_end_to_end_short_retry_schedule_recovers_on_third_attempt(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """Short configurable delays let a failing delivery retry via ZSET and succeed."""
    app = api_client._transport.app  # type: ignore[attr-defined]
    app.state.settings.max_delivery_attempts = 6
    delivery_id = await _setup_delivery(api_client, event_type="retry.recover")

    call_count = 0

    def flaky_handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        if call_count < 3:
            return httpx.Response(503, text=f"fail #{call_count}")
        return httpx.Response(200, text="recovered")

    short_settings = Settings(
        database_url=app.state.settings.database_url,
        redis_url=app.state.settings.redis_url,
        secret_encryption_key=app.state.settings.secret_encryption_key,
        max_delivery_attempts=6,
        retry_schedule_seconds="0.05,0.05,0.05,0.05,0.05",
        retry_jitter_ratio=0.0,
    )
    worker = WebhookWorker(
        _make_session_factory(db_engine),
        redis_client,
        short_settings,
        transport=httpx.MockTransport(flaky_handler),
    )

    # Attempt 1 -> 503 -> retrying (scheduled in ZSET)
    assert await worker.run_once(pop_timeout=1) == DeliveryStatus.RETRYING.value
    assert await scheduled_retry_count(redis_client) == 1

    await asyncio.sleep(0.08)
    # Attempt 2 (promoted by run_once) -> 503 -> retrying
    assert await worker.run_once(pop_timeout=1) == DeliveryStatus.RETRYING.value
    assert await scheduled_retry_count(redis_client) == 1

    await asyncio.sleep(0.08)
    # Attempt 3 (promoted by run_once) -> 200 -> succeeded
    assert await worker.run_once(pop_timeout=1) == DeliveryStatus.SUCCEEDED.value
    assert await scheduled_retry_count(redis_client) == 0
    assert await ready_queue_length(redis_client) == 0

    delivery = (
        await db_session.execute(select(Delivery).where(Delivery.id == uuid.UUID(delivery_id)))
    ).scalar_one()
    assert delivery.status == DeliveryStatus.SUCCEEDED.value
    assert delivery.attempt_count == 3

    attempts = list(
        (
            await db_session.execute(
                select(DeliveryAttempt)
                .where(DeliveryAttempt.delivery_id == delivery.id)
                .order_by(DeliveryAttempt.attempt_number.asc())
            )
        )
        .scalars()
        .all()
    )
    assert [a.http_status_code for a in attempts] == [503, 503, 200]


@pytest.mark.asyncio
async def test_exhausting_maximum_attempts_stops_retrying_and_marks_failed(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """After 6 failed attempts, delivery stops retrying and transitions to failed."""
    app = api_client._transport.app  # type: ignore[attr-defined]
    app.state.settings.max_delivery_attempts = 6
    delivery_id = await _setup_delivery(api_client, event_type="retry.exhaust")

    short_settings = Settings(
        database_url=app.state.settings.database_url,
        redis_url=app.state.settings.redis_url,
        secret_encryption_key=app.state.settings.secret_encryption_key,
        max_delivery_attempts=6,
        retry_schedule_seconds="0.01,0.01,0.01,0.01,0.01",
        retry_jitter_ratio=0.0,
    )
    worker = WebhookWorker(
        _make_session_factory(db_engine),
        redis_client,
        short_settings,
        transport=httpx.MockTransport(lambda req: httpx.Response(502, text="bad gateway")),
    )

    outcomes: list[str | None] = []
    for _ in range(6):
        outcomes.append(await worker.run_once(pop_timeout=1))
        await asyncio.sleep(0.03)

    assert outcomes == [
        DeliveryStatus.RETRYING.value,
        DeliveryStatus.RETRYING.value,
        DeliveryStatus.RETRYING.value,
        DeliveryStatus.RETRYING.value,
        DeliveryStatus.RETRYING.value,
        DeliveryStatus.FAILED.value,
    ]
    assert await scheduled_retry_count(redis_client) == 0
    assert await ready_queue_length(redis_client) == 0

    delivery = (
        await db_session.execute(select(Delivery).where(Delivery.id == uuid.UUID(delivery_id)))
    ).scalar_one()
    assert delivery.status == DeliveryStatus.FAILED.value
    assert delivery.attempt_count == 6
    assert delivery.next_retry_at is None
    assert "max attempts exhausted" in (delivery.last_error or "")


@pytest.mark.asyncio
async def test_429_retry_after_is_capped_by_safe_limit_in_worker(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    redis_client: Redis,
) -> None:
    """Excessively large 429 Retry-After headers are clamped to retry_after_max_seconds."""
    app = api_client._transport.app  # type: ignore[attr-defined]
    delivery_id = await _setup_delivery(api_client, event_type="retry.cap")

    capped_settings = Settings(
        database_url=app.state.settings.database_url,
        redis_url=app.state.settings.redis_url,
        secret_encryption_key=app.state.settings.secret_encryption_key,
        retry_after_max_seconds=120,
    )
    worker = WebhookWorker(
        _make_session_factory(db_engine),
        redis_client,
        capped_settings,
        transport=httpx.MockTransport(
            lambda req: httpx.Response(429, headers={"Retry-After": "999999"})
        ),
    )

    before = time.time()
    assert await worker.run_once(pop_timeout=1) == DeliveryStatus.RETRYING.value
    score = await redis_client.zscore(RETRY_QUEUE_KEY, delivery_id)
    assert score is not None
    assert 115.0 <= (score - before) <= 125.0
    assert await redis_client.llen(READY_QUEUE_KEY) == 0
