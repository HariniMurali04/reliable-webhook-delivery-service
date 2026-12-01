"""Separate background delivery worker process consuming Redis and delivering webhooks."""

import argparse
import asyncio
import contextlib
import json
import logging
import os
import signal
import socket
import sys
import tempfile
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

import httpx
from redis.asyncio import Redis
from sqlalchemy import or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import selectinload

from app.config import Settings, get_settings
from app.db.models import (
    AttemptStatus,
    CircuitState,
    Delivery,
    DeliveryAttempt,
    DeliveryStatus,
    WebhookEndpoint,
)
from app.queue.redis_queue import (
    create_redis_client,
    pop_ready_delivery,
    promote_due_retries,
    push_to_dlq,
    schedule_retry_delivery,
)
from app.security.secrets import SecretCipher
from app.security.signing import build_webhook_headers
from app.security.ssrf import HostResolver, SSRFValidationError, send_ssrf_safe_request
from app.services.circuit_breaker import (
    CircuitDispatchDecision,
    acquire_dispatch_slot,
    record_endpoint_failure,
    record_endpoint_success,
)
from app.services.outbox_service import OutboxService
from app.services.retry_policy import (
    calculate_retry_delay,
    is_retryable_status,
    is_success_status,
    parse_retry_after,
    truncate_response_body,
)
from worker.recovery import recover_expired_leases

logger = logging.getLogger(__name__)


def build_default_worker_id() -> str:
    """Generate a unique worker identifier for lease ownership."""
    return f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:8]}"


class WebhookWorker:
    """Processes queued webhook deliveries with DB leases, SSRF checks, and HMAC signing."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        redis_client: Redis,
        settings: Settings,
        *,
        worker_id: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        resolver: HostResolver | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._redis = redis_client
        self._settings = settings
        self._worker_id = worker_id or build_default_worker_id()
        self._cipher = SecretCipher(settings.secret_encryption_key)
        self._transport = transport
        self._resolver = resolver

    @property
    def worker_id(self) -> str:
        """Return this worker instance's lease identifier."""
        return self._worker_id

    async def process_delivery(self, delivery_id_raw: str) -> str:
        """Claim a delivery lease, dispatch the signed HTTP POST, and persist outcome."""
        try:
            delivery_id = uuid.UUID(delivery_id_raw)
        except ValueError:
            logger.warning("Ignoring invalid delivery UUID from queue: %r", delivery_id_raw)
            return "invalid_id"

        async with self._session_factory() as session:
            claimed = await self._acquire_lease(session, delivery_id)
            if not claimed:
                return "not_claimed"

            delivery = await self._load_delivery_context(session, delivery_id)
            if delivery is None:
                await session.commit()
                return "missing"

            event = delivery.event
            now = datetime.now(UTC)
            locked_endpoint = (
                await session.execute(
                    select(WebhookEndpoint)
                    .where(WebhookEndpoint.id == delivery.endpoint_id)
                    .with_for_update()
                )
            ).scalar_one()

            active_probe_in_flight = False
            if (
                locked_endpoint.circuit_state == CircuitState.HALF_OPEN.value
                and locked_endpoint.circuit_probe_delivery_id is not None
                and locked_endpoint.circuit_probe_delivery_id != delivery.id
            ):
                probe_row = (
                    await session.execute(
                        select(Delivery.id).where(
                            Delivery.id == locked_endpoint.circuit_probe_delivery_id,
                            Delivery.status == DeliveryStatus.IN_PROGRESS.value,
                            or_(
                                Delivery.lease_expires_at.is_(None),
                                Delivery.lease_expires_at >= now,
                            ),
                        )
                    )
                ).scalar_one_or_none()
                active_probe_in_flight = probe_row is not None

            decision = acquire_dispatch_slot(
                locked_endpoint,
                delivery_id=delivery.id,
                recovery_timeout_seconds=self._settings.circuit_recovery_timeout_seconds,
                now=now,
                active_probe_in_flight=active_probe_in_flight,
            )

            if decision == CircuitDispatchDecision.DEFER_HALF_OPEN_BUSY:
                self._release_lease(delivery)
                defer_at = now + timedelta(seconds=1)
                delivery.status = DeliveryStatus.RETRYING.value
                delivery.next_retry_at = defer_at
                delivery.updated_at = now
                await session.commit()
                await schedule_retry_delivery(
                    self._redis,
                    str(delivery.id),
                    defer_at.timestamp(),
                    attempt_number=None,
                )
                return "deferred_half_open"

            if decision in (
                CircuitDispatchDecision.BLOCK_CIRCUIT_OPEN,
                CircuitDispatchDecision.BLOCK_DISABLED,
            ):
                attempt_number = delivery.attempt_count + 1
                reason = locked_endpoint.disabled_reason or (
                    "Circuit breaker is open."
                    if decision == CircuitDispatchDecision.BLOCK_CIRCUIT_OPEN
                    else "Endpoint is disabled."
                )
                attempt_status = (
                    AttemptStatus.CIRCUIT_OPEN.value
                    if decision == CircuitDispatchDecision.BLOCK_CIRCUIT_OPEN
                    else AttemptStatus.FAILED.value
                )
                session.add(
                    DeliveryAttempt(
                        delivery_id=delivery.id,
                        attempt_number=attempt_number,
                        status=attempt_status,
                        http_status_code=None,
                        response_body=None,
                        error_message=reason,
                        duration_ms=0,
                    )
                )
                self._release_lease(delivery)
                delivery.attempt_count = attempt_number
                delivery.status = DeliveryStatus.FAILED.value
                delivery.last_error = reason
                delivery.next_retry_at = None
                delivery.dead_lettered_at = now
                delivery.updated_at = now
                await session.commit()
                await push_to_dlq(self._redis, str(delivery.id))
                return (
                    "circuit_open"
                    if decision == CircuitDispatchDecision.BLOCK_CIRCUIT_OPEN
                    else "endpoint_disabled"
                )

            target_url = locked_endpoint.url
            encrypted_secret = locked_endpoint.encrypted_secret
            event_id_str = str(event.id)
            event_type = event.event_type
            event_created_iso = event.created_at.isoformat()
            event_payload = event.payload
            await session.commit()

        envelope = {
            "id": event_id_str,
            "event_type": event_type,
            "created_at": event_created_iso,
            "payload": event_payload,
        }
        raw_body = json.dumps(
            envelope,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

        secret = self._cipher.decrypt(encrypted_secret)
        headers = build_webhook_headers(
            str(delivery_id),
            secret,
            raw_body,
            event_type=event_type,
        )

        started = time.monotonic()
        response: httpx.Response | None = None
        caught_error: Exception | None = None

        try:
            response = await send_ssrf_safe_request(
                "POST",
                target_url,
                headers=headers,
                content=raw_body,
                timeout=self._settings.http_timeout_seconds,
                dev_mode=self._settings.dev_mode or self._settings.ssrf_allow_private_networks,
                allow_insecure_http=self._settings.allow_insecure_http,
                allowed_hosts=self._settings.ssrf_allowed_hosts_set,
                resolver=self._resolver,
                max_redirects=0,
                transport=self._transport,
            )
        except Exception as exc:
            caught_error = exc

        duration_ms = max(0, int((time.monotonic() - started) * 1000))
        finished_at = datetime.now(UTC)

        async with self._session_factory() as commit_session:
            locked_delivery = await self._lock_active_lease(
                commit_session,
                delivery_id=delivery_id,
                now=finished_at,
            )
            if locked_delivery is None:
                await commit_session.rollback()
                logger.warning(
                    "Worker %s lost active lease for delivery %s; discarding stale result",
                    self._worker_id,
                    delivery_id,
                )
                return "stale_lease"

            attempt_number = locked_delivery.attempt_count + 1
            outcome = await self._record_attempt_and_transition(
                session=commit_session,
                delivery=locked_delivery,
                attempt_number=attempt_number,
                response=response,
                error=caught_error,
                duration_ms=duration_ms,
                now=finished_at,
            )
            next_retry_ts = (
                locked_delivery.next_retry_at.timestamp()
                if locked_delivery.next_retry_at is not None
                else None
            )
            await commit_session.commit()

        if outcome == DeliveryStatus.RETRYING.value and next_retry_ts is not None:
            await schedule_retry_delivery(
                self._redis,
                str(delivery_id),
                next_retry_ts,
                attempt_number=attempt_number,
                dedup_ttl_seconds=max(
                    self._settings.backoff_max_seconds,
                    self._settings.retry_after_max_seconds,
                )
                + 3600,
            )
        elif outcome == DeliveryStatus.FAILED.value:
            await push_to_dlq(self._redis, str(delivery_id))
        return outcome

    async def recover_expired_leases(
        self,
        *,
        now: datetime | None = None,
        batch_size: int = 50,
    ) -> list[uuid.UUID]:
        """Recover deliveries whose active worker lease expired."""
        return await recover_expired_leases(
            self._session_factory,
            self._redis,
            now=now,
            batch_size=batch_size,
        )

    async def promote_due_retries(
        self,
        *,
        now_epoch: float | None = None,
        batch_size: int = 50,
    ) -> list[str]:
        """Move due scheduled retries from Redis ZSET to the ready queue."""
        return await promote_due_retries(
            self._redis,
            now_epoch=now_epoch,
            batch_size=batch_size,
        )

    async def run_once(self, *, pop_timeout: int = 1) -> str | None:
        """Recover expired leases, flush outbox, promote due retries, and process one item."""
        await self.recover_expired_leases()

        async with self._session_factory() as session:
            await OutboxService(session, self._redis).flush_pending(batch_size=50)

        await self.promote_due_retries()

        delivery_id = await pop_ready_delivery(self._redis, timeout=pop_timeout)
        if delivery_id is None:
            return None
        return await self.process_delivery(delivery_id)

    async def _acquire_lease(
        self, session: AsyncSession, delivery_id: uuid.UUID
    ) -> bool:
        now = datetime.now(UTC)
        lease_expires_at = now + timedelta(
            seconds=self._settings.worker_lease_ttl_seconds
        )
        stmt = (
            update(Delivery)
            .where(
                Delivery.id == delivery_id,
                Delivery.status.in_(
                    [DeliveryStatus.PENDING.value, DeliveryStatus.RETRYING.value]
                ),
                or_(
                    Delivery.lease_expires_at.is_(None),
                    Delivery.lease_expires_at < now,
                ),
            )
            .values(
                status=DeliveryStatus.IN_PROGRESS.value,
                lease_owner=self._worker_id,
                lease_expires_at=lease_expires_at,
                updated_at=now,
            )
            .returning(Delivery.id)
        )
        claimed_id = (await session.execute(stmt)).scalar_one_or_none()
        await session.commit()
        return claimed_id is not None

    async def _lock_active_lease(
        self,
        session: AsyncSession,
        *,
        delivery_id: uuid.UUID,
        now: datetime,
    ) -> Delivery | None:
        stmt = (
            select(Delivery)
            .where(
                Delivery.id == delivery_id,
                Delivery.status == DeliveryStatus.IN_PROGRESS.value,
                Delivery.lease_owner == self._worker_id,
                or_(
                    Delivery.lease_expires_at.is_(None),
                    Delivery.lease_expires_at >= now,
                ),
            )
            .with_for_update()
        )
        return (await session.execute(stmt)).scalar_one_or_none()

    async def _load_delivery_context(
        self, session: AsyncSession, delivery_id: uuid.UUID
    ) -> Delivery | None:
        stmt = (
            select(Delivery)
            .where(Delivery.id == delivery_id)
            .options(
                selectinload(Delivery.event),
                selectinload(Delivery.endpoint),
            )
        )
        return (await session.execute(stmt)).scalar_one_or_none()

    async def _record_attempt_and_transition(
        self,
        *,
        session: AsyncSession,
        delivery: Delivery,
        attempt_number: int,
        response: httpx.Response | None,
        error: Exception | None,
        duration_ms: int,
        now: datetime,
    ) -> str:
        self._release_lease(delivery)
        delivery.attempt_count = attempt_number
        delivery.updated_at = now

        locked_endpoint = (
            await session.execute(
                select(WebhookEndpoint)
                .where(WebhookEndpoint.id == delivery.endpoint_id)
                .with_for_update()
            )
        ).scalar_one()

        if error is not None:
            outcome = self._handle_exception_outcome(
                session=session,
                delivery=delivery,
                attempt_number=attempt_number,
                error=error,
                duration_ms=duration_ms,
                now=now,
            )
            record_endpoint_failure(
                locked_endpoint,
                threshold=self._settings.circuit_failure_threshold,
                now=now,
                reason_detail=delivery.last_error,
            )
            if outcome == DeliveryStatus.FAILED.value:
                delivery.dead_lettered_at = now
            return outcome

        if response is None:
            raise RuntimeError("Expected HTTP response when error is None.")
        status_code = response.status_code
        body_snippet = truncate_response_body(response.text)

        if is_success_status(status_code):
            attempt = DeliveryAttempt(
                delivery_id=delivery.id,
                attempt_number=attempt_number,
                status=AttemptStatus.SUCCESS.value,
                http_status_code=status_code,
                response_body=body_snippet,
                error_message=None,
                duration_ms=duration_ms,
            )
            session.add(attempt)
            delivery.status = DeliveryStatus.SUCCEEDED.value
            delivery.delivered_at = now
            delivery.last_error = None
            delivery.next_retry_at = None
            delivery.dead_lettered_at = None
            record_endpoint_success(locked_endpoint)
            return DeliveryStatus.SUCCEEDED.value

        if is_retryable_status(status_code):
            err_msg = f"Target responded with retryable HTTP {status_code}"
            attempt = DeliveryAttempt(
                delivery_id=delivery.id,
                attempt_number=attempt_number,
                status=AttemptStatus.FAILED.value,
                http_status_code=status_code,
                response_body=body_snippet,
                error_message=err_msg,
                duration_ms=duration_ms,
            )
            session.add(attempt)
            outcome = self._schedule_retry_or_fail(
                delivery=delivery,
                attempt_number=attempt_number,
                error_message=err_msg,
                retry_after_header=(
                    response.headers.get("Retry-After") if status_code == 429 else None
                ),
                now=now,
            )
            record_endpoint_failure(
                locked_endpoint,
                threshold=self._settings.circuit_failure_threshold,
                now=now,
                reason_detail=err_msg,
            )
            if outcome == DeliveryStatus.FAILED.value:
                delivery.dead_lettered_at = now
            return outcome

        # Non-retryable 4xx (and any unexpected non-2xx/5xx status)
        err_msg = f"Permanent delivery failure: HTTP {status_code}"
        attempt = DeliveryAttempt(
            delivery_id=delivery.id,
            attempt_number=attempt_number,
            status=AttemptStatus.FAILED.value,
            http_status_code=status_code,
            response_body=body_snippet,
            error_message=err_msg,
            duration_ms=duration_ms,
        )
        session.add(attempt)
        delivery.status = DeliveryStatus.FAILED.value
        delivery.last_error = err_msg
        delivery.next_retry_at = None
        delivery.dead_lettered_at = now
        record_endpoint_failure(
            locked_endpoint,
            threshold=self._settings.circuit_failure_threshold,
            now=now,
            reason_detail=err_msg,
        )
        return DeliveryStatus.FAILED.value

    def _handle_exception_outcome(
        self,
        *,
        session: AsyncSession,
        delivery: Delivery,
        attempt_number: int,
        error: Exception,
        duration_ms: int,
        now: datetime,
    ) -> str:
        if isinstance(error, SSRFValidationError):
            err_msg = f"SSRF blocked at delivery time: {error}"
            session.add(
                DeliveryAttempt(
                    delivery_id=delivery.id,
                    attempt_number=attempt_number,
                    status=AttemptStatus.SSRF_BLOCKED.value,
                    http_status_code=None,
                    response_body=None,
                    error_message=err_msg,
                    duration_ms=duration_ms,
                )
            )
            delivery.status = DeliveryStatus.FAILED.value
            delivery.last_error = err_msg
            delivery.next_retry_at = None
            return DeliveryStatus.FAILED.value

        if isinstance(error, httpx.TimeoutException):
            err_msg = f"Request timed out after {self._settings.http_timeout_seconds}s: {error}"
            attempt_status = AttemptStatus.TIMEOUT.value
        elif isinstance(error, httpx.RequestError):
            err_msg = f"HTTP transport error: {error}"
            attempt_status = AttemptStatus.FAILED.value
        else:
            err_msg = f"Unexpected delivery error: {error}"
            attempt_status = AttemptStatus.FAILED.value

        session.add(
            DeliveryAttempt(
                delivery_id=delivery.id,
                attempt_number=attempt_number,
                status=attempt_status,
                http_status_code=None,
                response_body=None,
                error_message=err_msg,
                duration_ms=duration_ms,
            )
        )
        return self._schedule_retry_or_fail(
            delivery=delivery,
            attempt_number=attempt_number,
            error_message=err_msg,
            retry_after_header=None,
            now=now,
        )

    def _schedule_retry_or_fail(
        self,
        *,
        delivery: Delivery,
        attempt_number: int,
        error_message: str,
        retry_after_header: str | None,
        now: datetime,
    ) -> str:
        if attempt_number >= delivery.max_attempts:
            delivery.status = DeliveryStatus.FAILED.value
            delivery.last_error = f"{error_message} (max attempts exhausted)"
            delivery.next_retry_at = None
            return DeliveryStatus.FAILED.value

        delay_seconds: float | None = None
        if retry_after_header is not None:
            delay_seconds = parse_retry_after(
                retry_after_header,
                now=now,
                max_delay_seconds=self._settings.retry_after_max_seconds,
            )
        if delay_seconds is None:
            delay_seconds = calculate_retry_delay(
                attempt_number,
                schedule_seconds=self._settings.retry_schedule_list,
                backoff_base_seconds=self._settings.backoff_base_seconds,
                backoff_multiplier=self._settings.backoff_multiplier,
                max_delay_seconds=self._settings.backoff_max_seconds,
                jitter_ratio=self._settings.retry_jitter_ratio,
            )

        delivery.status = DeliveryStatus.RETRYING.value
        delivery.last_error = error_message
        delivery.next_retry_at = now + timedelta(seconds=delay_seconds)
        return DeliveryStatus.RETRYING.value

    @staticmethod
    def _release_lease(delivery: Delivery) -> None:
        delivery.lease_owner = None
        delivery.lease_expires_at = None


WorkerMode = Literal["all", "consumer", "scheduler", "reaper"]
HEARTBEAT_MAX_AGE_SECONDS = 30.0


def _heartbeat_path() -> Path:
    """Return path to the local process heartbeat file used by container healthchecks."""
    custom = os.getenv("WORKER_HEARTBEAT_FILE", "").strip()
    if custom:
        return Path(custom)
    return Path(tempfile.gettempdir()) / "webhook_worker_heartbeat"


def _touch_heartbeat() -> None:
    """Update the heartbeat file timestamp to signal healthy loop progress."""
    path = _heartbeat_path()
    path.write_text(str(time.time()), encoding="utf-8")


def check_worker_health(max_age_seconds: float = HEARTBEAT_MAX_AGE_SECONDS) -> bool:
    """Return True if the worker heartbeat file was updated recently."""
    path = _heartbeat_path()
    try:
        recorded = float(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return False
    return (time.time() - recorded) <= max_age_seconds


async def run_worker(
    stop_event: asyncio.Event | None = None,
    *,
    mode: WorkerMode = "all",
) -> None:
    """Run the standalone background webhook delivery worker, scheduler, or reaper loop."""
    settings = get_settings()
    engine = create_async_engine(settings.database_url, pool_pre_ping=True)
    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    redis_client = create_redis_client(settings.redis_url)
    worker = WebhookWorker(session_factory, redis_client, settings)
    shutdown = stop_event or asyncio.Event()

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            # Windows ProactorEventLoop does not support add_signal_handler.
            loop.add_signal_handler(sig, shutdown.set)

    async def _consumer_loop() -> None:
        while not shutdown.is_set():
            try:
                _touch_heartbeat()
                delivery_id = await pop_ready_delivery(redis_client, timeout=1)
                if delivery_id is not None:
                    await worker.process_delivery(delivery_id)
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("Consumer loop error; continuing after brief pause.")
                await asyncio.sleep(1.0)

    async def _scheduler_loop() -> None:
        while not shutdown.is_set():
            try:
                _touch_heartbeat()
                promoted = await worker.promote_due_retries()
                if promoted:
                    logger.info("Promoted %d due retries to ready queue", len(promoted))
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("Retry scheduler loop error.")
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    shutdown.wait(),
                    timeout=settings.retry_poll_interval_seconds,
                )

    async def _reaper_loop() -> None:
        while not shutdown.is_set():
            try:
                _touch_heartbeat()
                await worker.recover_expired_leases()
                async with session_factory() as session:
                    await OutboxService(session, redis_client).flush_pending(batch_size=50)
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("Lease reaper loop error.")
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    shutdown.wait(),
                    timeout=settings.lease_reaper_interval_seconds,
                )

    logger.info("Starting webhook worker %s (mode=%s)", worker.worker_id, mode)
    _touch_heartbeat()

    tasks: list[asyncio.Task[None]] = []
    if mode in ("all", "scheduler"):
        tasks.append(asyncio.create_task(_scheduler_loop(), name="retry-scheduler"))
    if mode in ("all", "reaper"):
        tasks.append(asyncio.create_task(_reaper_loop(), name="lease-reaper"))
    if mode in ("all", "consumer"):
        tasks.append(asyncio.create_task(_consumer_loop(), name="delivery-consumer"))

    try:
        if tasks:
            await shutdown.wait()
    finally:
        shutdown.set()
        for task in tasks:
            task.cancel()
        for task in tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await task
        with contextlib.suppress(OSError):
            _heartbeat_path().unlink()
        await redis_client.aclose()
        await engine.dispose()
        logger.info("Stopped webhook worker %s (mode=%s)", worker.worker_id, mode)


def main() -> None:
    """CLI entrypoint for `python -m worker.worker`."""
    parser = argparse.ArgumentParser(description="Webhook background worker runner.")
    parser.add_argument(
        "--mode",
        choices=["all", "consumer", "scheduler", "reaper"],
        default="all",
        help="Execution mode (default: all).",
    )
    parser.add_argument(
        "--healthcheck",
        action="store_true",
        help="Check local worker heartbeat freshness and exit 0/1.",
    )
    args = parser.parse_args()

    if args.healthcheck:
        sys.exit(0 if check_worker_health() else 1)

    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO"),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(run_worker(mode=args.mode))


if __name__ == "__main__":
    main()
