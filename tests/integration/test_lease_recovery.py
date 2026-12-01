"""Real integration tests for worker lease claiming, crash recovery, fencing, and dedup."""

import asyncio
import ipaddress
import os
import socket
import subprocess
import sys
import threading
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import uvicorn
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.config import Settings
from app.db.models import (
    AttemptStatus,
    Delivery,
    DeliveryAttempt,
    DeliveryStatus,
    WebhookEndpoint,
)
from receiver.sample_receiver import create_receiver_app
from worker.recovery import recover_expired_leases
from worker.worker import WebhookWorker


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _make_session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


async def _register_and_ingest(
    api_client: httpx.AsyncClient,
    *,
    url: str,
    event_type: str,
    dev_mode: bool = False,
) -> tuple[str, str, str]:
    app = api_client._transport.app  # type: ignore[attr-defined]
    orig_dev = app.state.settings.dev_mode
    app.state.settings.dev_mode = dev_mode

    async def local_resolver(hostname: str, port: int):
        return [ipaddress.ip_address("127.0.0.1")]

    if dev_mode:
        app.state.host_resolver = local_resolver

    try:
        ep_resp = await api_client.post(
            "/api/v1/endpoints",
            json={
                "name": f"Lease EP {event_type}",
                "url": url,
                "subscribed_events": [event_type],
            },
        )
        assert ep_resp.status_code == 201, ep_resp.text
        ep_data = ep_resp.json()

        evt_resp = await api_client.post(
            "/events",
            json={
                "event_type": event_type,
                "payload": {"lease_test": True, "order_id": 77},
                "idempotency_key": f"lease-{uuid.uuid4()}",
            },
        )
        assert evt_resp.status_code == 202, evt_resp.text
        return str(ep_data["id"]), str(ep_data["secret"]), str(evt_resp.json()["delivery_ids"][0])
    finally:
        app.state.settings.dev_mode = orig_dev
        if hasattr(app.state, "host_resolver"):
            delattr(app.state, "host_resolver")


@pytest.mark.asyncio
async def test_worker_claims_active_lease_blocks_competitor_and_completes(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """Claimed delivery stays in_progress with owner & expiry, blocking other workers."""
    _, _, delivery_id = await _register_and_ingest(
        api_client,
        url="https://93.184.216.34/lease-claim",
        event_type="lease.claim",
    )

    entered_http = asyncio.Event()
    release_http = asyncio.Event()

    class BarrierTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            entered_http.set()
            await release_http.wait()
            return httpx.Response(200, text="ok")

    app = api_client._transport.app  # type: ignore[attr-defined]
    factory = _make_session_factory(db_engine)
    worker_1 = WebhookWorker(
        factory,
        redis_client,
        app.state.settings,
        worker_id="worker-claim-1",
        transport=BarrierTransport(),
    )
    worker_2 = WebhookWorker(
        factory,
        redis_client,
        app.state.settings,
        worker_id="worker-claim-2",
        transport=httpx.MockTransport(lambda req: httpx.Response(200)),
    )

    task_1 = asyncio.create_task(worker_1.process_delivery(delivery_id))
    await entered_http.wait()

    # Inspect active lease in PostgreSQL while worker_1 is mid-request
    db_session.expire_all()
    in_flight = (
        await db_session.execute(
            select(Delivery).where(Delivery.id == uuid.UUID(delivery_id))
        )
    ).scalar_one()
    assert in_flight.status == DeliveryStatus.IN_PROGRESS.value
    assert in_flight.lease_owner == "worker-claim-1"
    assert in_flight.lease_expires_at is not None
    assert in_flight.lease_expires_at > datetime.now(UTC)

    # Competing worker cannot claim the active lease
    assert await worker_2.process_delivery(delivery_id) == "not_claimed"

    # Let worker_1 finish cleanly
    release_http.set()
    assert await task_1 == DeliveryStatus.SUCCEEDED.value

    db_session.expire_all()
    finished = (
        await db_session.execute(
            select(Delivery).where(Delivery.id == uuid.UUID(delivery_id))
        )
    ).scalar_one()
    assert finished.status == DeliveryStatus.SUCCEEDED.value
    assert finished.lease_owner is None
    assert finished.lease_expires_at is None
    assert finished.attempt_count == 1


@pytest.mark.asyncio
async def test_real_worker_crash_recovery_requeues_and_receiver_deduplicates(
    api_client: httpx.AsyncClient,
    db_session: AsyncSession,
) -> None:
    """Real subprocess crash mid-delivery is recovered by healthy worker; receiver dedups."""
    port = _find_free_port()
    _, raw_secret, delivery_id = await _register_and_ingest(
        api_client,
        url=f"http://127.0.0.1:{port}/webhook",
        event_type="lease.crash",
        dev_mode=True,
    )

    receiver_app = create_receiver_app(webhook_secret=raw_secret)
    server = uvicorn.Server(
        uvicorn.Config(receiver_app, host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(50):
        if server.started:
            break
        await asyncio.sleep(0.05)
    assert server.started

    app = api_client._transport.app  # type: ignore[attr-defined]
    repo_root = Path(__file__).resolve().parents[2]
    env = os.environ.copy()
    env["DEV_MODE"] = "true"
    env["SECRET_ENCRYPTION_KEY"] = app.state.settings.secret_encryption_key
    env["DATABASE_URL"] = app.state.settings.database_url
    env["REDIS_URL"] = app.state.settings.redis_url
    env["WORKER_LEASE_TTL_SECONDS"] = "1"
    env["LEASE_REAPER_INTERVAL_SECONDS"] = "1"
    env["RETRY_POLL_INTERVAL_SECONDS"] = "0.2"

    # Subprocess 1: claims lease, delivers HTTP request to live receiver, then crashes via os._exit
    crash_script = """
import asyncio, os, sys
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from app.config import get_settings
from app.queue.redis_queue import create_redis_client, pop_ready_delivery
from worker.worker import WebhookWorker

class CrashingWorker(WebhookWorker):
    async def _record_attempt_and_transition(self, **kwargs):
        # Simulate worker process dying right after HTTP delivery before DB commit
        os._exit(137)

async def main():
    settings = get_settings()
    engine = create_async_engine(settings.database_url)
    factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    redis = create_redis_client(settings.redis_url)
    w = CrashingWorker(factory, redis, settings, worker_id="crashing-worker-1")
    did = await pop_ready_delivery(redis, timeout=5)
    if did:
        await w.process_delivery(did)

asyncio.run(main())
"""
    healthy_proc: subprocess.Popen[bytes] | None = None
    try:
        crash_proc = subprocess.run(
            [sys.executable, "-c", crash_script],
            cwd=str(repo_root),
            env=env,
            timeout=15,
            check=False,
        )
        assert crash_proc.returncode != 0

        # Confirm receiver already got the first HTTP delivery, while DB is stuck in_progress
        assert receiver_app.state.total_verified_requests == 1
        assert len(receiver_app.state.received_events) == 1

        db_session.expire_all()
        stuck = (
            await db_session.execute(
                select(Delivery).where(Delivery.id == uuid.UUID(delivery_id))
            )
        ).scalar_one()
        assert stuck.status == DeliveryStatus.IN_PROGRESS.value
        assert stuck.lease_owner == "crashing-worker-1"
        assert stuck.attempt_count == 0

        # Wait past the 1-second lease TTL so recovery scheduler finds it expired
        await asyncio.sleep(1.3)

        # Spawn real healthy worker process (`python -m worker.worker`) to reap and re-deliver
        healthy_proc = subprocess.Popen(
            [sys.executable, "-m", "worker.worker"],
            cwd=str(repo_root),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        succeeded = False
        for _ in range(80):
            db_session.expire_all()
            row = (
                await db_session.execute(
                    select(Delivery).where(Delivery.id == uuid.UUID(delivery_id))
                )
            ).scalar_one()
            if row.status == DeliveryStatus.SUCCEEDED.value:
                succeeded = True
                break
            await asyncio.sleep(0.1)

        assert succeeded is True
        assert row.lease_owner is None
        assert row.lease_expires_at is None
        assert row.attempt_count == 2

        # Both the crash-recovery timeout attempt and the healthy 200 attempt are preserved
        attempts = list(
            (
                await db_session.execute(
                    select(DeliveryAttempt)
                    .where(DeliveryAttempt.delivery_id == row.id)
                    .order_by(DeliveryAttempt.attempt_number.asc())
                )
            )
            .scalars()
            .all()
        )
        assert len(attempts) == 2
        assert attempts[0].attempt_number == 1
        assert attempts[0].status == AttemptStatus.TIMEOUT.value
        assert "crashing-worker-1" in (attempts[0].error_message or "")
        assert attempts[1].attempt_number == 2
        assert attempts[1].status == AttemptStatus.SUCCESS.value
        assert attempts[1].http_status_code == 200

        # Receiver got 2 HTTP deliveries with same X-Webhook-ID and deduplicated the second!
        assert receiver_app.state.total_verified_requests == 2
        assert receiver_app.state.duplicate_count == 1
        assert len(receiver_app.state.received_events) == 1
        assert receiver_app.state.received_events[0]["webhook_id"] == delivery_id
    finally:
        if healthy_proc is not None:
            healthy_proc.terminate()
            try:
                healthy_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                healthy_proc.kill()
        server.should_exit = True
        thread.join(timeout=5)


@pytest.mark.asyncio
async def test_expired_zombie_worker_cannot_overwrite_newer_workers_succeeded_result(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """An expired worker waking up late must be fenced out and not overwrite success."""
    endpoint_id, _, delivery_id = await _register_and_ingest(
        api_client,
        url="https://93.184.216.34/zombie-fence",
        event_type="lease.zombie",
    )

    zombie_entered = asyncio.Event()
    zombie_resume = asyncio.Event()

    class ZombieTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            zombie_entered.set()
            await zombie_resume.wait()
            # Zombie wakes up returning a permanent 410 failure that MUST be discarded!
            return httpx.Response(410, text="stale zombie failure")

    app = api_client._transport.app  # type: ignore[attr-defined]
    factory = _make_session_factory(db_engine)

    short_lease_settings = Settings(
        database_url=app.state.settings.database_url,
        redis_url=app.state.settings.redis_url,
        secret_encryption_key=app.state.settings.secret_encryption_key,
        worker_lease_ttl_seconds=1,
    )
    healthy_settings = Settings(
        database_url=app.state.settings.database_url,
        redis_url=app.state.settings.redis_url,
        secret_encryption_key=app.state.settings.secret_encryption_key,
        worker_lease_ttl_seconds=30,
    )

    zombie_worker = WebhookWorker(
        factory,
        redis_client,
        short_lease_settings,
        worker_id="zombie-worker-a",
        transport=ZombieTransport(),
    )
    healthy_worker = WebhookWorker(
        factory,
        redis_client,
        healthy_settings,
        worker_id="healthy-worker-b",
        transport=httpx.MockTransport(lambda req: httpx.Response(200, text="new success")),
    )

    # Zombie worker pops and claims the delivery with a 1s lease, then stalls in HTTP
    zombie_task = asyncio.create_task(zombie_worker.run_once(pop_timeout=1))
    await zombie_entered.wait()

    # Wait until zombie's lease has expired, then run recovery scheduler
    recovered = await recover_expired_leases(
        factory,
        redis_client,
        now=datetime.now(UTC) + timedelta(seconds=5),
    )
    assert recovered == [uuid.UUID(delivery_id)]

    # Healthy worker pops the requeued delivery and completes it with 200 OK
    assert await healthy_worker.run_once(pop_timeout=1) == DeliveryStatus.SUCCEEDED.value

    # Now zombie wakes up and tries to commit its stale 410 failure
    zombie_resume.set()
    zombie_outcome = await zombie_task
    assert zombie_outcome == "stale_lease"

    # Newer worker's succeeded result and circuit state remain completely intact
    db_session.expire_all()
    delivery = (
        await db_session.execute(
            select(Delivery).where(Delivery.id == uuid.UUID(delivery_id))
        )
    ).scalar_one()
    assert delivery.status == DeliveryStatus.SUCCEEDED.value
    assert delivery.attempt_count == 2
    assert delivery.last_error is None
    assert delivery.delivered_at is not None

    endpoint = (
        await db_session.execute(
            select(WebhookEndpoint).where(WebhookEndpoint.id == uuid.UUID(endpoint_id))
        )
    ).scalar_one()
    assert endpoint.consecutive_failures == 0
    assert endpoint.is_active is True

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
    assert len(attempts) == 2
    assert attempts[0].status == AttemptStatus.TIMEOUT.value
    assert attempts[1].status == AttemptStatus.SUCCESS.value
    assert attempts[1].http_status_code == 200
