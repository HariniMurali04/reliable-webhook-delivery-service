"""Integration tests for the separate background webhook delivery worker."""

import asyncio
import ipaddress
import os
import socket
import subprocess
import sys
import threading
import uuid
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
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
)
from app.queue.redis_queue import RETRY_QUEUE_KEY, ready_queue_length
from app.security.signing import (
    HEADER_WEBHOOK_ID,
    HEADER_WEBHOOK_SIGNATURE,
    HEADER_WEBHOOK_TIMESTAMP,
    verify_webhook_signature,
)
from receiver.sample_receiver import create_receiver_app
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
    event_type: str = "order.created",
    payload: dict | None = None,
    dev_mode: bool = False,
) -> tuple[str, str, str]:
    """Create an endpoint and ingest one event, returning (endpoint_id, secret, delivery_id)."""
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
                "name": "Test Target",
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
                "payload": payload or {"order_id": 1},
                "idempotency_key": f"key-{uuid.uuid4()}",
            },
        )
        assert evt_resp.status_code == 202, evt_resp.text
        delivery_id = evt_resp.json()["delivery_ids"][0]
        return str(ep_data["id"]), str(ep_data["secret"]), str(delivery_id)
    finally:
        app.state.settings.dev_mode = orig_dev
        if hasattr(app.state, "host_resolver"):
            delattr(app.state, "host_resolver")


@pytest.mark.asyncio
async def test_separate_worker_process_delivers_to_live_sample_receiver(
    api_client: httpx.AsyncClient,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """Verify separate OS worker process delivers signed webhook to live sample receiver."""
    port = _find_free_port()
    endpoint_id, raw_secret, delivery_id = await _register_and_ingest(
        api_client,
        url=f"http://127.0.0.1:{port}/webhook",
        event_type="invoice.paid",
        payload={"invoice_id": "inv_500", "amount": 199},
        dev_mode=True,
    )

    # Start live sample receiver in a background server thread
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

    # Confirm API request did NOT deliver synchronously before worker runs
    assert len(receiver_app.state.received_events) == 0
    assert await ready_queue_length(redis_client) == 1

    # Spawn `python -m worker.worker` as a genuinely separate OS process
    app = api_client._transport.app  # type: ignore[attr-defined]
    env = os.environ.copy()
    env["DEV_MODE"] = "true"
    env["SECRET_ENCRYPTION_KEY"] = app.state.settings.secret_encryption_key
    env["DATABASE_URL"] = app.state.settings.database_url
    env["REDIS_URL"] = app.state.settings.redis_url

    proc = subprocess.Popen(
        [sys.executable, "-m", "worker.worker"],
        cwd=str(Path(__file__).resolve().parents[2]),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    try:
        delivered = False
        for _ in range(60):
            db_session.expire_all()
            row = (
                await db_session.execute(
                    select(Delivery).where(Delivery.id == uuid.UUID(delivery_id))
                )
            ).scalar_one()
            if row.status == DeliveryStatus.SUCCEEDED.value:
                delivered = True
                break
            await asyncio.sleep(0.1)

        assert delivered is True
        assert len(receiver_app.state.received_events) == 1
        received = receiver_app.state.received_events[0]
        assert received["webhook_id"] == delivery_id
        assert received["payload"]["event_type"] == "invoice.paid"
        assert received["payload"]["payload"] == {"invoice_id": "inv_500", "amount": 199}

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
        assert len(attempts) == 1
        assert attempts[0].attempt_number == 1
        assert attempts[0].status == AttemptStatus.SUCCESS.value
        assert attempts[0].http_status_code == 200
        assert attempts[0].duration_ms is not None
        assert attempts[0].created_at is not None
        assert attempts[0].response_body is not None
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        server.should_exit = True
        thread.join(timeout=5)


@pytest.mark.asyncio
async def test_worker_2xx_success_sends_valid_hmac_headers(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """Controlled 204 response succeeds and includes valid HMAC signature headers."""
    _, raw_secret, delivery_id = await _register_and_ingest(
        api_client,
        url="https://93.184.216.34/hooks",
        payload={"ok": True},
    )

    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["headers"] = dict(request.headers)
        captured["body"] = request.content
        return httpx.Response(204)

    app = api_client._transport.app  # type: ignore[attr-defined]
    worker = WebhookWorker(
        _make_session_factory(db_engine),
        redis_client,
        app.state.settings,
        transport=httpx.MockTransport(handler),
    )

    outcome = await worker.run_once(pop_timeout=1)
    assert outcome == DeliveryStatus.SUCCEEDED.value

    headers = captured["headers"]
    assert isinstance(headers, dict)
    lower_headers = {k.lower(): v for k, v in headers.items()}
    assert lower_headers[HEADER_WEBHOOK_ID.lower()] == delivery_id
    verified_ts = verify_webhook_signature(
        raw_secret,
        captured["body"],  # type: ignore[arg-type]
        signature_header=lower_headers[HEADER_WEBHOOK_SIGNATURE.lower()],
        timestamp_header=lower_headers[HEADER_WEBHOOK_TIMESTAMP.lower()],
    )
    assert verified_ts > 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status_code", "expected_delivery_status", "expected_retry_scheduled"),
    [
        (500, DeliveryStatus.RETRYING.value, True),
        (503, DeliveryStatus.RETRYING.value, True),
        (408, DeliveryStatus.RETRYING.value, True),
        (400, DeliveryStatus.FAILED.value, False),
        (404, DeliveryStatus.FAILED.value, False),
        (410, DeliveryStatus.FAILED.value, False),
    ],
)
async def test_worker_response_status_classification_and_body_truncation(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    db_session: AsyncSession,
    redis_client: Redis,
    status_code: int,
    expected_delivery_status: str,
    expected_retry_scheduled: bool,
) -> None:
    """5xx/408 trigger retry; other 4xx fail permanently; oversized body is truncated."""
    _, _, delivery_id = await _register_and_ingest(
        api_client,
        url="https://93.184.216.34/status-test",
    )

    oversized_body = "E" * 5000

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code, text=oversized_body)

    app = api_client._transport.app  # type: ignore[attr-defined]
    worker = WebhookWorker(
        _make_session_factory(db_engine),
        redis_client,
        app.state.settings,
        transport=httpx.MockTransport(handler),
    )

    outcome = await worker.run_once(pop_timeout=1)
    assert outcome == expected_delivery_status

    delivery = (
        await db_session.execute(select(Delivery).where(Delivery.id == uuid.UUID(delivery_id)))
    ).scalar_one()
    assert delivery.status == expected_delivery_status
    assert delivery.attempt_count == 1
    assert delivery.lease_owner is None
    assert delivery.lease_expires_at is None

    attempt = (
        await db_session.execute(
            select(DeliveryAttempt).where(DeliveryAttempt.delivery_id == delivery.id)
        )
    ).scalar_one()
    assert attempt.status == AttemptStatus.FAILED.value
    assert attempt.http_status_code == status_code
    assert attempt.response_body is not None
    assert len(attempt.response_body) == 2048
    assert attempt.response_body.endswith("... [truncated]")

    retry_score = await redis_client.zscore(RETRY_QUEUE_KEY, delivery_id)
    if expected_retry_scheduled:
        assert retry_score is not None
        assert delivery.next_retry_at is not None
    else:
        assert retry_score is None
        assert delivery.next_retry_at is None


@pytest.mark.asyncio
async def test_worker_429_respects_valid_retry_after_and_falls_back_on_invalid(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """429 Retry-After (seconds & HTTP-date) controls next_retry_at when valid."""
    app = api_client._transport.app  # type: ignore[attr-defined]

    # Case 1: Integer Retry-After: 42
    _, _, deliv_int = await _register_and_ingest(
        api_client,
        url="https://93.184.216.34/rate-limit-int",
        event_type="rate.int",
    )
    worker_int = WebhookWorker(
        _make_session_factory(db_engine),
        redis_client,
        app.state.settings,
        transport=httpx.MockTransport(
            lambda req: httpx.Response(429, headers={"Retry-After": "42"}, text="slow down")
        ),
    )
    before = datetime.now(UTC)
    assert await worker_int.run_once(pop_timeout=1) == DeliveryStatus.RETRYING.value
    row_int = (
        await db_session.execute(select(Delivery).where(Delivery.id == uuid.UUID(deliv_int)))
    ).scalar_one()
    assert row_int.next_retry_at is not None
    delta_int = (row_int.next_retry_at - before).total_seconds()
    assert 40.0 <= delta_int <= 45.0

    # Case 2: HTTP-date Retry-After (~90s from now)
    _, _, deliv_date = await _register_and_ingest(
        api_client,
        url="https://93.184.216.34/rate-limit-date",
        event_type="rate.date",
    )
    target_dt = datetime.now(UTC) + timedelta(seconds=90)
    http_date = format_datetime(target_dt, usegmt=True)
    worker_date = WebhookWorker(
        _make_session_factory(db_engine),
        redis_client,
        app.state.settings,
        transport=httpx.MockTransport(
            lambda req: httpx.Response(429, headers={"Retry-After": http_date})
        ),
    )
    assert await worker_date.run_once(pop_timeout=1) == DeliveryStatus.RETRYING.value
    row_date = (
        await db_session.execute(select(Delivery).where(Delivery.id == uuid.UUID(deliv_date)))
    ).scalar_one()
    assert row_date.next_retry_at is not None
    assert abs((row_date.next_retry_at - target_dt).total_seconds()) <= 2.0

    # Case 3: Invalid Retry-After falls back to normal schedule (60s +/- 20% jitter for attempt 1)
    _, _, deliv_bad = await _register_and_ingest(
        api_client,
        url="https://93.184.216.34/rate-limit-bad",
        event_type="rate.bad",
    )
    worker_bad = WebhookWorker(
        _make_session_factory(db_engine),
        redis_client,
        app.state.settings,
        transport=httpx.MockTransport(
            lambda req: httpx.Response(429, headers={"Retry-After": "invalid-value"})
        ),
    )
    before_bad = datetime.now(UTC)
    assert await worker_bad.run_once(pop_timeout=1) == DeliveryStatus.RETRYING.value
    row_bad = (
        await db_session.execute(select(Delivery).where(Delivery.id == uuid.UUID(deliv_bad)))
    ).scalar_one()
    assert row_bad.next_retry_at is not None
    delta_bad = (row_bad.next_retry_at - before_bad).total_seconds()
    assert 45.0 <= delta_bad <= 75.0


@pytest.mark.asyncio
async def test_worker_handles_timeouts_and_connection_errors_as_retries(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """Timeouts and connection errors record attempts and schedule retries."""
    app = api_client._transport.app  # type: ignore[attr-defined]

    # Timeout
    _, _, deliv_timeout = await _register_and_ingest(
        api_client,
        url="https://93.184.216.34/timeout",
        event_type="err.timeout",
    )

    def raise_timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    worker_timeout = WebhookWorker(
        _make_session_factory(db_engine),
        redis_client,
        app.state.settings,
        transport=httpx.MockTransport(raise_timeout),
    )
    assert await worker_timeout.run_once(pop_timeout=1) == DeliveryStatus.RETRYING.value
    attempt_timeout = (
        await db_session.execute(
            select(DeliveryAttempt).where(
                DeliveryAttempt.delivery_id == uuid.UUID(deliv_timeout)
            )
        )
    ).scalar_one()
    assert attempt_timeout.status == AttemptStatus.TIMEOUT.value
    assert attempt_timeout.http_status_code is None
    assert "timed out" in (attempt_timeout.error_message or "")

    # Connection error
    _, _, deliv_conn = await _register_and_ingest(
        api_client,
        url="https://93.184.216.34/conn-err",
        event_type="err.conn",
    )

    def raise_conn(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    worker_conn = WebhookWorker(
        _make_session_factory(db_engine),
        redis_client,
        app.state.settings,
        transport=httpx.MockTransport(raise_conn),
    )
    assert await worker_conn.run_once(pop_timeout=1) == DeliveryStatus.RETRYING.value
    attempt_conn = (
        await db_session.execute(
            select(DeliveryAttempt).where(DeliveryAttempt.delivery_id == uuid.UUID(deliv_conn))
        )
    ).scalar_one()
    assert attempt_conn.status == AttemptStatus.FAILED.value
    assert "connection refused" in (attempt_conn.error_message or "")


@pytest.mark.asyncio
async def test_concurrent_workers_cannot_process_same_delivery_twice(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """Two workers racing on the same delivery_id result in exactly one HTTP call."""
    _, _, delivery_id = await _register_and_ingest(
        api_client, url="https://93.184.216.34/race"
    )

    call_count = 0

    class SlowMockTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal call_count
            call_count += 1
            await asyncio.sleep(0.15)
            return httpx.Response(200, text="ok")

    app = api_client._transport.app  # type: ignore[attr-defined]
    settings = Settings(
        database_url=app.state.settings.database_url,
        redis_url=app.state.settings.redis_url,
        secret_encryption_key=app.state.settings.secret_encryption_key,
    )
    factory = _make_session_factory(db_engine)
    worker_a = WebhookWorker(
        factory,
        redis_client,
        settings,
        worker_id="worker-a",
        transport=SlowMockTransport(),
    )
    worker_b = WebhookWorker(
        factory,
        redis_client,
        settings,
        worker_id="worker-b",
        transport=SlowMockTransport(),
    )

    res_a, res_b = await asyncio.gather(
        worker_a.process_delivery(delivery_id),
        worker_b.process_delivery(delivery_id),
    )
    assert sorted([res_a, res_b]) == ["not_claimed", DeliveryStatus.SUCCEEDED.value]
    assert call_count == 1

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
    assert len(attempts) == 1
