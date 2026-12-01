"""Lease-based crash recovery scheduler for stuck in-progress deliveries."""

import logging
import uuid
from datetime import UTC, datetime

from redis.asyncio import Redis
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.models import (
    AttemptStatus,
    Delivery,
    DeliveryAttempt,
    DeliveryStatus,
    OutboxMessage,
    OutboxStatus,
    WebhookEndpoint,
)
from app.queue.redis_queue import READY_QUEUE_KEY, push_to_dlq
from app.services.outbox_service import OutboxService

logger = logging.getLogger(__name__)


async def recover_expired_leases(
    session_factory: async_sessionmaker[AsyncSession],
    redis_client: Redis,
    *,
    now: datetime | None = None,
    batch_size: int = 50,
) -> list[uuid.UUID]:
    """Find expired in-progress delivery leases, record timeout attempt, and requeue."""
    reference_now = now if now is not None else datetime.now(UTC)
    recovered_ids: list[uuid.UUID] = []
    outbox_ids: list[uuid.UUID] = []
    dlq_ids: list[str] = []

    async with session_factory() as session:
        stmt = (
            select(Delivery)
            .where(
                Delivery.status == DeliveryStatus.IN_PROGRESS.value,
                Delivery.lease_expires_at.is_not(None),
                Delivery.lease_expires_at < reference_now,
            )
            .order_by(Delivery.lease_expires_at.asc())
            .limit(batch_size)
            .with_for_update(skip_locked=True)
        )
        stuck = list((await session.execute(stmt)).scalars().all())
        if not stuck:
            return []

        for delivery in stuck:
            previous_owner = delivery.lease_owner or "unknown"
            expired_at_iso = (
                delivery.lease_expires_at.isoformat()
                if delivery.lease_expires_at is not None
                else "unknown"
            )
            attempt_number = delivery.attempt_count + 1
            reason = (
                f"Worker lease '{previous_owner}' expired at {expired_at_iso}; "
                "recovered after worker crash or stall."
            )

            session.add(
                DeliveryAttempt(
                    delivery_id=delivery.id,
                    attempt_number=attempt_number,
                    status=AttemptStatus.TIMEOUT.value,
                    http_status_code=None,
                    response_body=None,
                    error_message=reason,
                    duration_ms=None,
                )
            )

            delivery.lease_owner = None
            delivery.lease_expires_at = None
            delivery.attempt_count = attempt_number
            delivery.updated_at = reference_now

            if attempt_number >= delivery.max_attempts:
                delivery.status = DeliveryStatus.FAILED.value
                delivery.last_error = f"{reason} (max attempts exhausted)"
                delivery.dead_lettered_at = reference_now
                delivery.next_retry_at = None
                dlq_ids.append(str(delivery.id))
            else:
                outbox_id = uuid.uuid4()
                delivery.status = DeliveryStatus.RETRYING.value
                delivery.last_error = reason
                delivery.next_retry_at = reference_now
                session.add(
                    OutboxMessage(
                        id=outbox_id,
                        aggregate_type="delivery",
                        aggregate_id=delivery.id,
                        queue_name=READY_QUEUE_KEY,
                        payload={"delivery_id": str(delivery.id)},
                        status=OutboxStatus.PENDING.value,
                    )
                )
                outbox_ids.append(outbox_id)

            recovered_ids.append(delivery.id)

        if recovered_ids:
            await session.execute(
                update(WebhookEndpoint)
                .where(WebhookEndpoint.circuit_probe_delivery_id.in_(recovered_ids))
                .values(circuit_probe_delivery_id=None)
            )

        await session.commit()

        if outbox_ids:
            await OutboxService(session, redis_client).publish_messages(outbox_ids)

    for dlq_id in dlq_ids:
        await push_to_dlq(redis_client, dlq_id)

    if recovered_ids:
        logger.warning("Recovered %d expired worker leases", len(recovered_ids))

    return recovered_ids
