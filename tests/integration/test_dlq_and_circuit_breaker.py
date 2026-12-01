"""Integration tests for Dead-Letter Queue, auditable replay, and Circuit Breaker."""

import asyncio
import uuid

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.config import Settings
from app.db.models import (
    CircuitState,
    Delivery,
    DeliveryAttempt,
    DeliveryReplay,
    DeliveryStatus,
    WebhookEndpoint,
)
from app.queue.redis_queue import dlq_length, list_dlq_ids
from worker.worker import WebhookWorker


def _make_session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


async def _create_endpoint_and_ingest(
    api_client: httpx.AsyncClient,
    *,
    name: str,
    event_type: str,
    url: str = "https://93.184.216.34/dlq-target",
) -> tuple[str, str]:
    ep_resp = await api_client.post(
        "/api/v1/endpoints",
        json={"name": name, "url": url, "subscribed_events": [event_type]},
    )
    assert ep_resp.status_code == 201
    endpoint_id = str(ep_resp.json()["id"])

    evt_resp = await api_client.post(
        "/events",
        json={
            "event_type": event_type,
            "payload": {"order_id": 42, "status": "pending"},
            "idempotency_key": f"idem-{uuid.uuid4()}",
        },
    )
    assert evt_resp.status_code == 202
    return endpoint_id, str(evt_resp.json()["delivery_ids"][0])


@pytest.mark.asyncio
async def test_retry_exhaustion_moves_to_dlq_and_individual_replay_preserves_history(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """Exhausted delivery enters DLQ; replay preserves all attempts and records audit trail."""
    app = api_client._transport.app  # type: ignore[attr-defined]
    endpoint_id, delivery_id = await _create_endpoint_and_ingest(
        api_client,
        name="Flaky Receiver",
        event_type="order.dlq",
    )

    should_fail = True

    def handler(request: httpx.Request) -> httpx.Response:
        if should_fail:
            return httpx.Response(503, text="downstream unavailable")
        return httpx.Response(200, text='{"ok": true}')

    short_settings = Settings(
        database_url=app.state.settings.database_url,
        redis_url=app.state.settings.redis_url,
        secret_encryption_key=app.state.settings.secret_encryption_key,
        max_delivery_attempts=6,
        retry_schedule_seconds="0.01,0.01,0.01,0.01,0.01",
        retry_jitter_ratio=0.0,
        circuit_failure_threshold=20,
    )
    worker = WebhookWorker(
        _make_session_factory(db_engine),
        redis_client,
        short_settings,
        transport=httpx.MockTransport(handler),
    )

    # Exhaust all 6 attempts
    for _ in range(6):
        await worker.run_once(pop_timeout=1)
        await asyncio.sleep(0.02)

    # Verify DLQ state in PostgreSQL, Redis, and REST API
    assert await dlq_length(redis_client) == 1
    assert await list_dlq_ids(redis_client) == [delivery_id]

    dlq_resp = await api_client.get(f"/api/v1/dlq?endpoint_id={endpoint_id}")
    assert dlq_resp.status_code == 200
    assert dlq_resp.json()["total"] == 1
    assert dlq_resp.json()["items"][0]["id"] == delivery_id
    assert dlq_resp.json()["items"][0]["status"] == DeliveryStatus.FAILED.value
    assert dlq_resp.json()["items"][0]["dead_lettered_at"] is not None

    # Now receiver recovers; replay single delivery with audit metadata
    should_fail = False
    replay_resp = await api_client.post(
        f"/api/v1/dlq/{delivery_id}/replay",
        json={
            "reason": "Downstream recovered after deploy",
            "triggered_by": "oncall-engineer",
            "additional_attempts": 3,
        },
    )
    assert replay_resp.status_code == 200
    replay_data = replay_resp.json()
    assert replay_data["delivery_id"] == delivery_id
    assert replay_data["status"] == DeliveryStatus.PENDING.value
    assert replay_data["new_max_attempts"] == 9
    assert replay_data["queued"] is True
    assert await dlq_length(redis_client) == 0

    # Worker processes replayed delivery as attempt #7
    outcome = await worker.run_once(pop_timeout=1)
    assert outcome == DeliveryStatus.SUCCEEDED.value

    # Verify full delivery history + replay audit preserved via API and DB
    detail_resp = await api_client.get(f"/api/v1/deliveries/{delivery_id}")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["status"] == DeliveryStatus.SUCCEEDED.value
    assert detail["attempt_count"] == 7
    assert detail["event_payload"] == {"order_id": 42, "status": "pending"}
    assert [a["attempt_number"] for a in detail["attempts"]] == [1, 2, 3, 4, 5, 6, 7]
    assert [a["http_status_code"] for a in detail["attempts"]] == [
        503,
        503,
        503,
        503,
        503,
        503,
        200,
    ]
    assert len(detail["replays"]) == 1
    assert detail["replays"][0]["previous_status"] == "failed"
    assert detail["replays"][0]["previous_attempt_count"] == 6
    assert detail["replays"][0]["new_max_attempts"] == 9
    assert detail["replays"][0]["reason"] == "Downstream recovered after deploy"
    assert detail["replays"][0]["triggered_by"] == "oncall-engineer"

    # Replaying an already-succeeded delivery returns 409 Conflict
    conflict_resp = await api_client.post(f"/api/v1/dlq/{delivery_id}/replay")
    assert conflict_resp.status_code == 409

    # Confirm DB rows match
    attempts = list(
        (
            await db_session.execute(
                select(DeliveryAttempt).where(
                    DeliveryAttempt.delivery_id == uuid.UUID(delivery_id)
                )
            )
        )
        .scalars()
        .all()
    )
    assert len(attempts) == 7
    replays = list(
        (
            await db_session.execute(
                select(DeliveryReplay).where(
                    DeliveryReplay.delivery_id == uuid.UUID(delivery_id)
                )
            )
        )
        .scalars()
        .all()
    )
    assert len(replays) == 1


@pytest.mark.asyncio
async def test_bulk_replay_replays_only_eligible_deliveries_and_skips_disabled(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """Bulk replay enqueues failed deliveries for active endpoints and skips disabled ones."""
    app = api_client._transport.app  # type: ignore[attr-defined]
    active_ep_id, d1 = await _create_endpoint_and_ingest(
        api_client, name="Active EP", event_type="bulk.active"
    )
    evt2 = await api_client.post(
        "/events",
        json={
            "event_type": "bulk.active",
            "payload": {"seq": 2},
            "idempotency_key": f"idem-{uuid.uuid4()}",
        },
    )
    d2 = str(evt2.json()["delivery_ids"][0])

    disabled_ep_id, d_disabled = await _create_endpoint_and_ingest(
        api_client, name="Disabled EP", event_type="bulk.disabled"
    )

    fail_permanently = True

    def handler(request: httpx.Request) -> httpx.Response:
        if fail_permanently:
            return httpx.Response(404, text="not found")
        return httpx.Response(200, text="ok")

    worker = WebhookWorker(
        _make_session_factory(db_engine),
        redis_client,
        app.state.settings,
        transport=httpx.MockTransport(handler),
    )

    # All 3 deliveries fail permanently (404) and enter DLQ
    for _ in range(3):
        await worker.run_once(pop_timeout=1)

    assert await dlq_length(redis_client) == 3

    # Disable the second endpoint
    patch_resp = await api_client.patch(
        f"/api/v1/endpoints/{disabled_ep_id}",
        json={"is_active": False},
    )
    assert patch_resp.status_code == 200

    # Individual replay against disabled endpoint must be rejected with 409
    assert (await api_client.post(f"/api/v1/dlq/{d_disabled}/replay")).status_code == 409

    # Bulk replay processes the 2 active-endpoint deliveries and skips the disabled one
    fail_permanently = False
    bulk_resp = await api_client.post(
        "/api/v1/dlq/replay-batch",
        json={"reason": "Endpoint fixed", "triggered_by": "ops"},
    )
    assert bulk_resp.status_code == 200
    bulk_data = bulk_resp.json()
    assert bulk_data["replayed_count"] == 2
    assert bulk_data["skipped_disabled_count"] == 1
    assert set(bulk_data["replayed_delivery_ids"]) == {d1, d2}
    assert bulk_data["queued"] is True

    # Process the 2 replayed deliveries
    assert await worker.run_once(pop_timeout=1) == DeliveryStatus.SUCCEEDED.value
    assert await worker.run_once(pop_timeout=1) == DeliveryStatus.SUCCEEDED.value

    # Disabled endpoint's delivery remains in DLQ
    assert await dlq_length(redis_client) == 1
    assert await list_dlq_ids(redis_client) == [d_disabled]
    remaining_dlq = await api_client.get("/api/v1/dlq")
    assert remaining_dlq.json()["total"] == 1
    assert remaining_dlq.json()["items"][0]["endpoint_id"] == disabled_ep_id


@pytest.mark.asyncio
async def test_circuit_breaker_trips_at_20_resets_on_success_and_reactivates(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """Verify isolated errors don't trip, success resets counter, 20th trips, enable restores."""
    app = api_client._transport.app  # type: ignore[attr-defined]
    ep_resp = await api_client.post(
        "/api/v1/endpoints",
        json={
            "name": "Circuit Endpoint",
            "url": "https://93.184.216.34/cb",
            "subscribed_events": ["cb.test"],
        },
    )
    assert ep_resp.status_code == 201
    endpoint_id = str(ep_resp.json()["id"])

    mode = {"fail": True}

    def handler(request: httpx.Request) -> httpx.Response:
        if mode["fail"]:
            return httpx.Response(410, text="gone")
        return httpx.Response(200, text="ok")

    cb_settings = Settings(
        database_url=app.state.settings.database_url,
        redis_url=app.state.settings.redis_url,
        secret_encryption_key=app.state.settings.secret_encryption_key,
        circuit_failure_threshold=20,
    )
    worker = WebhookWorker(
        _make_session_factory(db_engine),
        redis_client,
        cb_settings,
        transport=httpx.MockTransport(handler),
    )

    async def send_and_process(seq: int) -> str:
        evt = await api_client.post(
            "/events",
            json={
                "event_type": "cb.test",
                "payload": {"seq": seq},
                "idempotency_key": f"cb-{seq}-{uuid.uuid4()}",
            },
        )
        assert evt.status_code == 202
        assert evt.json()["deliveries_created"] == 1
        result = await worker.run_once(pop_timeout=1)
        assert result is not None
        return result

    # 1 isolated error does not disable endpoint
    assert await send_and_process(1) == DeliveryStatus.FAILED.value
    ep_after_one = (await api_client.get(f"/api/v1/endpoints/{endpoint_id}")).json()
    assert ep_after_one["is_active"] is True
    assert ep_after_one["consecutive_failures"] == 1
    assert ep_after_one["circuit_state"] == CircuitState.CLOSED.value

    # Successful delivery resets consecutive failure count back to 0
    mode["fail"] = False
    assert await send_and_process(2) == DeliveryStatus.SUCCEEDED.value
    ep_after_ok = (await api_client.get(f"/api/v1/endpoints/{endpoint_id}")).json()
    assert ep_after_ok["is_active"] is True
    assert ep_after_ok["consecutive_failures"] == 0

    # 19 consecutive failures keep endpoint active
    mode["fail"] = True
    for i in range(1, 20):
        assert await send_and_process(100 + i) == DeliveryStatus.FAILED.value

    ep_at_19 = (await api_client.get(f"/api/v1/endpoints/{endpoint_id}")).json()
    assert ep_at_19["is_active"] is True
    assert ep_at_19["consecutive_failures"] == 19
    assert ep_at_19["circuit_state"] == CircuitState.CLOSED.value

    # 20th consecutive failure trips circuit breaker and disables endpoint
    assert await send_and_process(200) == DeliveryStatus.FAILED.value
    ep_at_20 = (await api_client.get(f"/api/v1/endpoints/{endpoint_id}")).json()
    assert ep_at_20["is_active"] is False
    assert ep_at_20["consecutive_failures"] == 20
    assert ep_at_20["circuit_state"] == CircuitState.OPEN.value
    assert ep_at_20["circuit_opened_at"] is not None
    assert "20 consecutive failures" in ep_at_20["disabled_reason"]

    # Disabled endpoint receives no new deliveries on subsequent events
    new_evt = await api_client.post(
        "/events",
        json={"event_type": "cb.test", "payload": {"seq": 999}},
    )
    assert new_evt.status_code == 202
    assert new_evt.json()["deliveries_created"] == 0

    # Manual reactivation API restores active state and clears reason/timestamp
    enable_resp = await api_client.post(f"/api/v1/endpoints/{endpoint_id}/enable")
    assert enable_resp.status_code == 200
    reactivated = enable_resp.json()
    assert reactivated["is_active"] is True
    assert reactivated["circuit_state"] == CircuitState.CLOSED.value
    assert reactivated["consecutive_failures"] == 0
    assert reactivated["circuit_opened_at"] is None
    assert reactivated["disabled_reason"] is None

    # Confirm DB reflects reactivated endpoint
    db_ep = (
        await db_session.execute(
            select(WebhookEndpoint).where(WebhookEndpoint.id == uuid.UUID(endpoint_id))
        )
    ).scalar_one()
    assert db_ep.is_active is True
    assert db_ep.consecutive_failures == 0

    # And new events route to it again
    mode["fail"] = False
    assert await send_and_process(1000) == DeliveryStatus.SUCCEEDED.value
    # Sanity check: at least the failed deliveries exist in DB
    total_deliveries = list((await db_session.execute(select(Delivery))).scalars().all())
    assert len(total_deliveries) == 23


@pytest.mark.asyncio
async def test_circuit_breaker_automatic_half_open_probe_reopen_and_recovery(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """Open -> half_open after timeout -> failed probe reopens -> successful probe closes."""
    app = api_client._transport.app  # type: ignore[attr-defined]
    orig_timeout = app.state.settings.circuit_recovery_timeout_seconds
    app.state.settings.circuit_recovery_timeout_seconds = 1

    try:
        ep_resp = await api_client.post(
            "/api/v1/endpoints",
            json={
                "name": "Auto Recovery Endpoint",
                "url": "https://93.184.216.34/auto-cb",
                "subscribed_events": ["cb.auto"],
            },
        )
        assert ep_resp.status_code == 201
        endpoint_id = str(ep_resp.json()["id"])

        mode = {"status": 410}

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(mode["status"], text=f"status-{mode['status']}")

        cb_settings = Settings(
            database_url=app.state.settings.database_url,
            redis_url=app.state.settings.redis_url,
            secret_encryption_key=app.state.settings.secret_encryption_key,
            circuit_failure_threshold=20,
            circuit_recovery_timeout_seconds=1,
            retry_schedule_seconds="0.01,0.01,0.01,0.01,0.01",
            retry_jitter_ratio=0.0,
        )
        worker = WebhookWorker(
            _make_session_factory(db_engine),
            redis_client,
            cb_settings,
            transport=httpx.MockTransport(handler),
        )

        # Trip circuit with 20 consecutive failures
        for idx in range(20):
            evt = await api_client.post(
                "/events",
                json={
                    "event_type": "cb.auto",
                    "payload": {"seq": idx},
                    "idempotency_key": f"auto-trip-{idx}-{uuid.uuid4()}",
                },
            )
            assert evt.status_code == 202
            assert evt.json()["deliveries_created"] == 1
            assert await worker.run_once(pop_timeout=1) == DeliveryStatus.FAILED.value

        opened = (await api_client.get(f"/api/v1/endpoints/{endpoint_id}")).json()
        assert opened["circuit_state"] == CircuitState.OPEN.value
        assert opened["is_active"] is False
        first_opened_at = opened["circuit_opened_at"]
        assert first_opened_at is not None

        # Before 1s cooldown elapses -> blocked
        blocked_evt = await api_client.post(
            "/events",
            json={"event_type": "cb.auto", "payload": {"seq": 100}},
        )
        assert blocked_evt.json()["deliveries_created"] == 0

        # Wait past 1s recovery timeout -> probe fails (500) -> circuit reopens
        await asyncio.sleep(1.15)
        mode["status"] = 500
        probe_fail_evt = await api_client.post(
            "/events",
            json={"event_type": "cb.auto", "payload": {"seq": 101}},
        )
        assert probe_fail_evt.status_code == 202
        assert probe_fail_evt.json()["deliveries_created"] == 1
        assert await worker.run_once(pop_timeout=1) == DeliveryStatus.RETRYING.value

        reopened = (await api_client.get(f"/api/v1/endpoints/{endpoint_id}")).json()
        assert reopened["circuit_state"] == CircuitState.OPEN.value
        assert reopened["is_active"] is False
        assert reopened["circuit_opened_at"] > first_opened_at
        assert "failed half-open probe" in reopened["disabled_reason"]

        # Wait past restarted 1s recovery timeout -> receiver healthy (200) -> probe closes circuit
        await asyncio.sleep(1.15)
        mode["status"] = 200
        probe_ok_evt = await api_client.post(
            "/events",
            json={"event_type": "cb.auto", "payload": {"seq": 102}},
        )
        assert probe_ok_evt.status_code == 202
        assert probe_ok_evt.json()["deliveries_created"] == 1
        # Drain queued deliveries (the retried seq 101 and/or seq 102)
        for _ in range(3):
            res = await worker.run_once(pop_timeout=1)
            if res is None:
                break

        closed = (await api_client.get(f"/api/v1/endpoints/{endpoint_id}")).json()
        assert closed["circuit_state"] == CircuitState.CLOSED.value
        assert closed["is_active"] is True
        assert closed["consecutive_failures"] == 0
        assert closed["circuit_opened_at"] is None
        assert closed["disabled_reason"] is None

        # Subsequent normal delivery succeeds immediately
        post_recovery = await api_client.post(
            "/events",
            json={"event_type": "cb.auto", "payload": {"seq": 103}},
        )
        assert post_recovery.json()["deliveries_created"] == 1
        assert await worker.run_once(pop_timeout=1) == DeliveryStatus.SUCCEEDED.value
    finally:
        app.state.settings.circuit_recovery_timeout_seconds = orig_timeout


@pytest.mark.asyncio
async def test_concurrent_workers_permit_only_single_half_open_probe_and_defer_others(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """Only one probe runs in half_open while concurrent workers defer extra deliveries."""
    from datetime import UTC, datetime, timedelta

    from worker.recovery import recover_expired_leases

    app = api_client._transport.app  # type: ignore[attr-defined]
    orig_timeout = app.state.settings.circuit_recovery_timeout_seconds
    app.state.settings.circuit_recovery_timeout_seconds = 1

    try:
        ep_resp = await api_client.post(
            "/api/v1/endpoints",
            json={
                "name": "Concurrent Half-Open EP",
                "url": "https://93.184.216.34/concurrent-cb",
                "subscribed_events": ["cb.concurrent"],
            },
        )
        assert ep_resp.status_code == 201
        endpoint_id = uuid.UUID(ep_resp.json()["id"])

        # Put endpoint into open state past its recovery timeout
        db_ep = (
            await db_session.execute(
                select(WebhookEndpoint).where(WebhookEndpoint.id == endpoint_id)
            )
        ).scalar_one()
        db_ep.is_active = False
        db_ep.circuit_state = CircuitState.OPEN.value
        db_ep.consecutive_failures = 20
        db_ep.circuit_opened_at = datetime.now(UTC) - timedelta(seconds=10)
        db_ep.disabled_reason = "Circuit breaker opened after 20 consecutive failures"
        await db_session.commit()

        evt1 = await api_client.post(
            "/events",
            json={"event_type": "cb.concurrent", "payload": {"n": 1}},
        )
        evt2 = await api_client.post(
            "/events",
            json={"event_type": "cb.concurrent", "payload": {"n": 2}},
        )
        d1 = evt1.json()["delivery_ids"][0]
        d2 = evt2.json()["delivery_ids"][0]

        probe_started = asyncio.Event()
        release_probe = asyncio.Event()
        http_calls = 0

        class ProbeBarrierTransport(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                nonlocal http_calls
                http_calls += 1
                probe_started.set()
                await release_probe.wait()
                return httpx.Response(200, text="probe-ok")

        settings = Settings(
            database_url=app.state.settings.database_url,
            redis_url=app.state.settings.redis_url,
            secret_encryption_key=app.state.settings.secret_encryption_key,
            circuit_recovery_timeout_seconds=1,
        )
        factory = _make_session_factory(db_engine)
        worker_1 = WebhookWorker(
            factory,
            redis_client,
            settings,
            worker_id="probe-w1",
            transport=ProbeBarrierTransport(),
        )
        worker_2 = WebhookWorker(
            factory,
            redis_client,
            settings,
            worker_id="probe-w2",
            transport=httpx.MockTransport(lambda req: httpx.Response(200, text="normal-ok")),
        )

        # Worker 1 starts the probe for d1 and pauses mid-HTTP
        task_1 = asyncio.create_task(worker_1.process_delivery(d1))
        await probe_started.wait()

        db_session.expire_all()
        mid_ep = (
            await db_session.execute(
                select(WebhookEndpoint).where(WebhookEndpoint.id == endpoint_id)
            )
        ).scalar_one()
        assert mid_ep.circuit_state == CircuitState.HALF_OPEN.value
        assert str(mid_ep.circuit_probe_delivery_id) == d1
        assert http_calls == 1

        # Concurrent worker 2 trying d2 while d1 is probing must defer without HTTP call
        assert await worker_2.process_delivery(d2) == "deferred_half_open"
        assert http_calls == 1

        # Release probe -> succeeds and closes circuit
        release_probe.set()
        assert await task_1 == DeliveryStatus.SUCCEEDED.value

        db_session.expire_all()
        closed_ep = (
            await db_session.execute(
                select(WebhookEndpoint).where(WebhookEndpoint.id == endpoint_id)
            )
        ).scalar_one()
        assert closed_ep.circuit_state == CircuitState.CLOSED.value
        assert closed_ep.is_active is True
        assert closed_ep.circuit_probe_delivery_id is None

        # Promote deferred d2 after 1s delay (drain ready queue since d1/d2 were ingested)
        await asyncio.sleep(1.1)
        outcomes = [
            await worker_2.run_once(pop_timeout=1) for _ in range(3)
        ]
        assert DeliveryStatus.SUCCEEDED.value in outcomes
        db_session.expire_all()
        d2_row = (
            await db_session.execute(select(Delivery).where(Delivery.id == uuid.UUID(d2)))
        ).scalar_one()
        assert d2_row.status == DeliveryStatus.SUCCEEDED.value

        # Also verify recover_expired_leases clears stale circuit_probe_delivery_id
        db_ep2 = (
            await db_session.execute(
                select(WebhookEndpoint).where(WebhookEndpoint.id == endpoint_id)
            )
        ).scalar_one()
        db_ep2.circuit_state = CircuitState.HALF_OPEN.value
        db_ep2.circuit_probe_delivery_id = uuid.UUID(d1)
        d1_row = (
            await db_session.execute(select(Delivery).where(Delivery.id == uuid.UUID(d1)))
        ).scalar_one()
        d1_row.status = DeliveryStatus.IN_PROGRESS.value
        d1_row.lease_owner = "crashed-probe-worker"
        d1_row.lease_expires_at = datetime.now(UTC) - timedelta(seconds=5)
        await db_session.commit()

        recovered = await recover_expired_leases(factory, redis_client)
        assert recovered == [uuid.UUID(d1)]
        db_session.expire_all()
        cleared_ep = (
            await db_session.execute(
                select(WebhookEndpoint).where(WebhookEndpoint.id == endpoint_id)
            )
        ).scalar_one()
        assert cleared_ep.circuit_probe_delivery_id is None
    finally:
        app.state.settings.circuit_recovery_timeout_seconds = orig_timeout
