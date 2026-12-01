"""Phase 10 Load Test: ingest ~1,000 events and deliver via concurrent workers to live HTTP."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import socket
import statistics
import sys
import threading
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx
import uvicorn
from cryptography.fernet import Fernet
from redis.asyncio import Redis
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.config import Settings
from app.db.models import Delivery, DeliveryAttempt, DeliveryStatus
from app.db.session import get_db_session
from app.main import create_app
from app.queue.redis_queue import pop_ready_delivery, ready_queue_length
from app.security.secrets import SecretCipher
from receiver.sample_receiver import create_receiver_app
from worker.worker import WebhookWorker


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def run_load_test(
    *,
    num_events: int = 1000,
    ingest_concurrency: int = 20,
    worker_concurrency: int = 10,
) -> dict[str, object]:
    """Run a reproducible ~1,000-event load test against PostgreSQL, Redis, and HTTP receiver."""
    base_settings = Settings()
    fernet_key = (
        base_settings.secret_encryption_key
        if base_settings.secret_encryption_key
        and not base_settings.secret_encryption_key.startswith("replace_with")
        else Fernet.generate_key().decode()
    )
    settings = Settings(
        database_url=base_settings.database_url,
        redis_url=base_settings.redis_url,
        secret_encryption_key=fernet_key,
        dev_mode=True,
        allow_insecure_http=True,
        http_timeout_seconds=10.0,
    )

    engine = create_async_engine(
        settings.database_url,
        pool_pre_ping=True,
        pool_size=30,
        max_overflow=30,
    )
    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    redis_client = Redis.from_url(settings.redis_url, decode_responses=True)

    # Clean DB & Redis before run
    async with session_factory() as session:
        await session.execute(
            text(
                "TRUNCATE TABLE outbox_messages, delivery_replays, delivery_attempts, "
                "deliveries, events, webhook_endpoints RESTART IDENTITY CASCADE"
            )
        )
        await session.commit()
    await redis_client.flushdb()

    # Wire FastAPI ASGI app to isolated settings/pool
    api_app = create_app()

    async def override_get_db():
        async with session_factory() as session:
            yield session

    api_app.dependency_overrides[get_db_session] = override_get_db
    api_app.state.settings = settings
    api_app.state.secret_cipher = SecretCipher(settings.secret_encryption_key)
    api_app.state.csrf_secret = secrets.token_urlsafe(32)
    api_app.state.redis = redis_client

    receiver_port = _find_free_port()
    receiver_server: uvicorn.Server | None = None
    receiver_thread: threading.Thread | None = None

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=api_app),
            base_url="http://loadtest-api",
        ) as api_client:
            # 1. Register endpoint
            ep_resp = await api_client.post(
                "/api/v1/endpoints",
                json={
                    "name": "Load Test Receiver",
                    "url": f"http://127.0.0.1:{receiver_port}/webhook",
                    "subscribed_events": ["load.event"],
                },
            )
            if ep_resp.status_code != 201:
                raise RuntimeError(f"Failed to register load-test endpoint: {ep_resp.text}")
            raw_secret = ep_resp.json()["secret"]

            # 2. Start live Sample Receiver HTTP server
            receiver_app = create_receiver_app(webhook_secret=raw_secret)
            receiver_server = uvicorn.Server(
                uvicorn.Config(
                    receiver_app,
                    host="127.0.0.1",
                    port=receiver_port,
                    log_level="error",
                )
            )
            receiver_thread = threading.Thread(target=receiver_server.run, daemon=True)
            receiver_thread.start()
            for _ in range(100):
                if receiver_server.started:
                    break
                await asyncio.sleep(0.05)
            if not receiver_server.started:
                raise RuntimeError("Sample receiver failed to start for load test.")

            # 3. Ingest `num_events` concurrently
            ingest_sem = asyncio.Semaphore(ingest_concurrency)
            ingest_failures = 0
            ingest_start = time.perf_counter()

            async def ingest_one(idx: int) -> None:
                nonlocal ingest_failures
                async with ingest_sem:
                    resp = await api_client.post(
                        "/events",
                        json={
                            "event_type": "load.event",
                            "payload": {"seq": idx, "batch": "phase10"},
                            "idempotency_key": f"load-{idx}-{uuid.uuid4()}",
                        },
                    )
                    if resp.status_code != 202:
                        ingest_failures += 1

            await asyncio.gather(*(ingest_one(i) for i in range(num_events)))
            ingest_elapsed = time.perf_counter() - ingest_start
            queued_count = await ready_queue_length(redis_client)

            # 4. Run concurrent WebhookWorker tasks to drain queue and deliver via HTTP
            delivery_start = time.perf_counter()
            outcomes: list[str] = []
            outcomes_lock = asyncio.Lock()

            async def worker_loop(worker_idx: int) -> None:
                worker = WebhookWorker(
                    session_factory,
                    redis_client,
                    settings,
                    worker_id=f"load-worker-{worker_idx}",
                )
                while True:
                    delivery_id = await pop_ready_delivery(redis_client, timeout=1)
                    if delivery_id is None:
                        if await ready_queue_length(redis_client) == 0:
                            break
                        continue
                    result = await worker.process_delivery(delivery_id)
                    async with outcomes_lock:
                        outcomes.append(result)

            await asyncio.gather(*(worker_loop(i) for i in range(worker_concurrency)))
            delivery_elapsed = time.perf_counter() - delivery_start
            total_elapsed = time.perf_counter() - ingest_start

        # 5. Collect DB and receiver statistics
        async with session_factory() as session:
            status_rows = (
                await session.execute(
                    select(Delivery.status, func.count()).group_by(Delivery.status)
                )
            ).all()
            status_counts = {str(st): int(cnt) for st, cnt in status_rows}

            durations = list(
                (
                    await session.execute(
                        select(DeliveryAttempt.duration_ms).where(
                            DeliveryAttempt.duration_ms.is_not(None)
                        )
                    )
                )
                .scalars()
                .all()
            )

        sorted_durations = sorted(int(d) for d in durations)
        p50_ms = statistics.median(sorted_durations) if sorted_durations else 0.0
        p95_ms = (
            sorted_durations[min(len(sorted_durations) - 1, int(0.95 * len(sorted_durations)))]
            if sorted_durations
            else 0
        )
        p99_ms = (
            sorted_durations[min(len(sorted_durations) - 1, int(0.99 * len(sorted_durations)))]
            if sorted_durations
            else 0
        )

        succeeded = status_counts.get(DeliveryStatus.SUCCEEDED.value, 0)
        failed = sum(
            cnt
            for st, cnt in status_counts.items()
            if st != DeliveryStatus.SUCCEEDED.value
        )

        results = {
            "events_requested": num_events,
            "ingest_concurrency": ingest_concurrency,
            "worker_concurrency": worker_concurrency,
            "ingest_failures": ingest_failures,
            "queued_deliveries": queued_count,
            "ingest_seconds": round(ingest_elapsed, 3),
            "ingest_throughput_eps": round(num_events / ingest_elapsed, 2),
            "delivery_seconds": round(delivery_elapsed, 3),
            "delivery_throughput_dps": round(len(outcomes) / delivery_elapsed, 2),
            "total_e2e_seconds": round(total_elapsed, 3),
            "e2e_throughput_eps": round(num_events / total_elapsed, 2),
            "db_status_counts": status_counts,
            "succeeded_deliveries": succeeded,
            "failed_or_non_succeeded_deliveries": failed,
            "receiver_total_verified_requests": int(receiver_app.state.total_verified_requests),
            "receiver_unique_webhook_ids": len(receiver_app.state.seen_webhook_ids),
            "receiver_duplicate_count": int(receiver_app.state.duplicate_count),
            "attempt_duration_ms": {
                "min": sorted_durations[0] if sorted_durations else 0,
                "p50": p50_ms,
                "p95": p95_ms,
                "p99": p99_ms,
                "max": sorted_durations[-1] if sorted_durations else 0,
            },
        }
        return results
    finally:
        if receiver_server is not None:
            receiver_server.should_exit = True
        if receiver_thread is not None:
            receiver_thread.join(timeout=5)
        # Clean up DB & Redis after run
        async with session_factory() as session:
            await session.execute(
                text(
                    "TRUNCATE TABLE outbox_messages, delivery_replays, delivery_attempts, "
                    "deliveries, events, webhook_endpoints RESTART IDENTITY CASCADE"
                )
            )
            await session.commit()
        await redis_client.flushdb()
        await redis_client.aclose()
        await engine.dispose()


if __name__ == "__main__":
    num = int(os.getenv("LOAD_TEST_EVENTS", "1000"))
    report = asyncio.run(run_load_test(num_events=num))
    print(json.dumps(report, indent=2))
