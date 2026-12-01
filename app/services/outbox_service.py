"""Transactional outbox publisher and relay for reliable DB-to-Redis queuing."""

import logging
import uuid
from datetime import UTC, datetime

from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import OutboxMessage, OutboxStatus
from app.queue.redis_queue import enqueue_ready_batch

logger = logging.getLogger(__name__)


class OutboxService:
    """Publishes pending OutboxMessage rows to Redis without losing committed DB state."""

    def __init__(self, session: AsyncSession, redis_client: Redis) -> None:
        self._session = session
        self._redis = redis_client

    async def publish_messages(self, message_ids: list[uuid.UUID]) -> int:
        """Attempt immediate Redis publishing for specific committed outbox rows."""
        if not message_ids:
            return 0

        stmt = (
            select(OutboxMessage)
            .where(
                OutboxMessage.id.in_(message_ids),
                OutboxMessage.status == OutboxStatus.PENDING.value,
            )
            .order_by(OutboxMessage.created_at.asc())
            .with_for_update(skip_locked=True)
        )
        rows = list((await self._session.execute(stmt)).scalars().all())
        return await self._dispatch_rows(rows)

    async def flush_pending(self, *, batch_size: int = 100) -> int:
        """Relay any pending outbox messages (e.g. after Redis recovery)."""
        stmt = (
            select(OutboxMessage)
            .where(OutboxMessage.status == OutboxStatus.PENDING.value)
            .order_by(OutboxMessage.created_at.asc())
            .limit(batch_size)
            .with_for_update(skip_locked=True)
        )
        rows = list((await self._session.execute(stmt)).scalars().all())
        return await self._dispatch_rows(rows)

    async def _dispatch_rows(self, rows: list[OutboxMessage]) -> int:
        if not rows:
            return 0

        grouped: dict[str, list[OutboxMessage]] = {}
        for row in rows:
            grouped.setdefault(row.queue_name, []).append(row)

        published_count = 0
        now = datetime.now(UTC)

        for queue_name, group in grouped.items():
            delivery_ids = [str(item.payload["delivery_id"]) for item in group]
            try:
                await enqueue_ready_batch(
                    self._redis,
                    delivery_ids,
                    queue_name=queue_name,
                )
            except (RedisError, OSError) as exc:
                logger.warning(
                    "Redis unavailable while publishing %d outbox messages to %s: %s",
                    len(group),
                    queue_name,
                    exc,
                )
                for item in group:
                    item.attempts += 1
                    item.last_error = str(exc)[:500]
            else:
                for item in group:
                    item.attempts += 1
                    item.status = OutboxStatus.PUBLISHED.value
                    item.published_at = now
                    item.last_error = None
                published_count += len(group)

        await self._session.commit()
        return published_count
