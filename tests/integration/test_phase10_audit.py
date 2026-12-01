"""Phase 10 integration tests: live flaky HTTP receiver and hardened security policies."""

import asyncio
import base64
import ipaddress
import socket
import threading
import uuid

import httpx
import pytest
import uvicorn
from fastapi import FastAPI, HTTPException, Request, status
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.config import Settings
from app.db.models import Delivery, DeliveryAttempt, DeliveryStatus
from app.security.signing import (
    HEADER_WEBHOOK_SIGNATURE,
    HEADER_WEBHOOK_TIMESTAMP,
    verify_webhook_signature,
)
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


@pytest.mark.asyncio
async def test_live_flaky_http_receiver_fails_twice_and_succeeds_on_third_attempt(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """Real HTTP receiver returns 500 twice, verifies HMAC each time, and succeeds on 3rd try."""
    port = _find_free_port()
    app = api_client._transport.app  # type: ignore[attr-defined]
    orig_dev = app.state.settings.dev_mode

    async def local_resolver(hostname: str, port_num: int):
        return [ipaddress.ip_address("127.0.0.1")]

    app.state.settings.dev_mode = True
    app.state.host_resolver = local_resolver
    try:
        ep_resp = await api_client.post(
            "/api/v1/endpoints",
            json={
                "name": "Live Flaky Receiver",
                "url": f"http://127.0.0.1:{port}/webhook",
                "subscribed_events": ["flaky.live"],
            },
        )
        assert ep_resp.status_code == 201
        raw_secret = ep_resp.json()["secret"]

        evt_resp = await api_client.post(
            "/events",
            json={
                "event_type": "flaky.live",
                "payload": {"attempt_flow": "2-fails-then-ok"},
                "idempotency_key": f"flaky-live-{uuid.uuid4()}",
            },
        )
        assert evt_resp.status_code == 202
        delivery_id = evt_resp.json()["delivery_ids"][0]
    finally:
        app.state.settings.dev_mode = orig_dev
        if hasattr(app.state, "host_resolver"):
            delattr(app.state, "host_resolver")

    flaky_app = FastAPI()
    flaky_app.state.hits = 0
    flaky_app.state.verified_bodies = []

    @flaky_app.post("/webhook")
    async def handle_webhook(request: Request) -> dict[str, str]:
        raw_body = await request.body()
        verify_webhook_signature(
            raw_secret,
            raw_body,
            signature_header=request.headers.get(HEADER_WEBHOOK_SIGNATURE),
            timestamp_header=request.headers.get(HEADER_WEBHOOK_TIMESTAMP),
        )
        flaky_app.state.hits += 1
        if flaky_app.state.hits < 3:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"transient failure #{flaky_app.state.hits}",
            )
        flaky_app.state.verified_bodies.append(raw_body)
        return {"status": "ok"}

    server = uvicorn.Server(
        uvicorn.Config(flaky_app, host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(50):
        if server.started:
            break
        await asyncio.sleep(0.05)
    assert server.started

    try:
        worker_settings = Settings(
            database_url=app.state.settings.database_url,
            redis_url=app.state.settings.redis_url,
            secret_encryption_key=app.state.settings.secret_encryption_key,
            dev_mode=True,
            allow_insecure_http=True,
            max_delivery_attempts=6,
            retry_schedule_seconds="0.05,0.05,0.05,0.05,0.05",
            retry_jitter_ratio=0.0,
        )
        worker = WebhookWorker(
            _make_session_factory(db_engine),
            redis_client,
            worker_settings,
        )

        assert await worker.run_once(pop_timeout=1) == DeliveryStatus.RETRYING.value
        await asyncio.sleep(0.08)
        assert await worker.run_once(pop_timeout=1) == DeliveryStatus.RETRYING.value
        await asyncio.sleep(0.08)
        assert await worker.run_once(pop_timeout=1) == DeliveryStatus.SUCCEEDED.value

        assert flaky_app.state.hits == 3
        assert len(flaky_app.state.verified_bodies) == 1

        db_session.expire_all()
        delivery = (
            await db_session.execute(
                select(Delivery).where(Delivery.id == uuid.UUID(delivery_id))
            )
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
        assert [a.http_status_code for a in attempts] == [500, 500, 200]
    finally:
        server.should_exit = True
        thread.join(timeout=5)


@pytest.mark.asyncio
async def test_api_enforces_allow_insecure_http_false_and_partial_auth_fails_closed(
    api_client: httpx.AsyncClient,
) -> None:
    """API rejects plain http when ALLOW_INSECURE_HTTP=false and partial auth fails closed."""
    app = api_client._transport.app  # type: ignore[attr-defined]
    orig_http = app.state.settings.allow_insecure_http
    orig_user = app.state.settings.dashboard_username
    orig_pass = app.state.settings.dashboard_password

    try:
        app.state.settings.allow_insecure_http = False
        resp = await api_client.post(
            "/api/v1/endpoints",
            json={"name": "Plain HTTP", "url": "http://93.184.216.34/webhook"},
        )
        assert resp.status_code == 422
        assert "ALLOW_INSECURE_HTTP=false" in resp.text

        # Partially configured dashboard auth (username set without password) must fail closed
        app.state.settings.dashboard_username = "admin"
        app.state.settings.dashboard_password = ""
        creds = base64.b64encode(b"admin:").decode("ascii")
        dash_resp = await api_client.get(
            "/dashboard",
            headers={"Authorization": f"Basic {creds}"},
        )
        assert dash_resp.status_code == 500
    finally:
        app.state.settings.allow_insecure_http = orig_http
        app.state.settings.dashboard_username = orig_user
        app.state.settings.dashboard_password = orig_pass
