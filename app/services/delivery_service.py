"""Services for querying deliveries, inspecting DLQ, and auditable replay."""

import uuid
from datetime import UTC, datetime

from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.config import Settings
from app.db.models import (
    CircuitState,
    Delivery,
    DeliveryReplay,
    DeliveryStatus,
    OutboxMessage,
    OutboxStatus,
    WebhookEndpoint,
)
from app.queue.redis_queue import READY_QUEUE_KEY, remove_from_dlq
from app.schemas.delivery import (
    BulkReplayResponse,
    DeliveryAttemptResponse,
    DeliveryDetailResponse,
    DeliveryReplayResponse,
    DeliveryResponse,
    ReplayResultResponse,
)
from app.services.circuit_breaker import can_attempt_recovery
from app.services.outbox_service import OutboxService

DLQ_STATUSES: tuple[str, ...] = (
    DeliveryStatus.FAILED.value,
    DeliveryStatus.DEAD_LETTER.value,
)


class ReplayConflictError(ValueError):
    """Raised when a delivery is not eligible for replay."""


def _to_delivery_response(delivery: Delivery) -> DeliveryResponse:
    return DeliveryResponse(
        id=delivery.id,
        event_id=delivery.event_id,
        endpoint_id=delivery.endpoint_id,
        event_type=delivery.event.event_type,
        endpoint_name=delivery.endpoint.name,
        endpoint_url=delivery.endpoint.url,
        status=delivery.status,
        attempt_count=delivery.attempt_count,
        max_attempts=delivery.max_attempts,
        next_retry_at=delivery.next_retry_at,
        last_error=delivery.last_error,
        delivered_at=delivery.delivered_at,
        dead_lettered_at=delivery.dead_lettered_at,
        created_at=delivery.created_at,
        updated_at=delivery.updated_at,
    )


class DeliveryService:
    """Manages delivery queries, dead-letter queue listing, and auditable replays."""

    def __init__(
        self,
        session: AsyncSession,
        redis_client: Redis,
        settings: Settings,
    ) -> None:
        self._session = session
        self._redis = redis_client
        self._settings = settings

    async def list_deliveries(
        self,
        *,
        status_filter: str | None = None,
        endpoint_id: uuid.UUID | None = None,
        event_id: uuid.UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[DeliveryResponse], int]:
        """List deliveries with optional status, endpoint, and event filters."""
        filters = []
        if status_filter is not None:
            filters.append(Delivery.status == status_filter)
        if endpoint_id is not None:
            filters.append(Delivery.endpoint_id == endpoint_id)
        if event_id is not None:
            filters.append(Delivery.event_id == event_id)

        count_stmt = select(func.count()).select_from(Delivery)
        if filters:
            count_stmt = count_stmt.where(*filters)
        total = int((await self._session.execute(count_stmt)).scalar_one())

        stmt = (
            select(Delivery)
            .where(*filters)
            .options(
                selectinload(Delivery.event),
                selectinload(Delivery.endpoint),
            )
            .order_by(Delivery.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = list((await self._session.execute(stmt)).scalars().all())
        return [_to_delivery_response(row) for row in rows], total

    async def list_dlq(
        self,
        *,
        endpoint_id: uuid.UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[DeliveryResponse], int]:
        """List failed/dead-lettered deliveries awaiting inspection or replay."""
        filters = [Delivery.status.in_(DLQ_STATUSES)]
        if endpoint_id is not None:
            filters.append(Delivery.endpoint_id == endpoint_id)

        total = int(
            (
                await self._session.execute(
                    select(func.count()).select_from(Delivery).where(*filters)
                )
            ).scalar_one()
        )
        stmt = (
            select(Delivery)
            .where(*filters)
            .options(
                selectinload(Delivery.event),
                selectinload(Delivery.endpoint),
            )
            .order_by(Delivery.dead_lettered_at.desc().nullslast(), Delivery.updated_at.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = list((await self._session.execute(stmt)).scalars().all())
        return [_to_delivery_response(row) for row in rows], total

    async def get_delivery_detail(
        self, delivery_id: uuid.UUID
    ) -> DeliveryDetailResponse | None:
        """Retrieve a single delivery with full payload, attempt history, and replay audit."""
        stmt = (
            select(Delivery)
            .where(Delivery.id == delivery_id)
            .options(
                selectinload(Delivery.event),
                selectinload(Delivery.endpoint),
                selectinload(Delivery.attempts),
                selectinload(Delivery.replays),
            )
        )
        delivery = (await self._session.execute(stmt)).scalar_one_or_none()
        if delivery is None:
            return None

        base = _to_delivery_response(delivery)
        return DeliveryDetailResponse(
            **base.model_dump(),
            event_payload=delivery.event.payload,
            attempts=[
                DeliveryAttemptResponse.model_validate(a) for a in delivery.attempts
            ],
            replays=[
                DeliveryReplayResponse.model_validate(r) for r in delivery.replays
            ],
        )

    async def replay_delivery(
        self,
        delivery_id: uuid.UUID,
        *,
        reason: str | None = None,
        triggered_by: str = "api",
        additional_attempts: int | None = None,
    ) -> ReplayResultResponse | None:
        """Replay a single failed delivery while preserving attempt history and audit trail."""
        stmt = (
            select(Delivery)
            .where(Delivery.id == delivery_id)
            .options(selectinload(Delivery.endpoint))
            .with_for_update()
        )
        delivery = (await self._session.execute(stmt)).scalar_one_or_none()
        if delivery is None:
            return None

        if delivery.status not in DLQ_STATUSES:
            raise ReplayConflictError(
                f"Delivery in status '{delivery.status}' cannot be replayed."
            )

        now = datetime.now(UTC)
        if not self._is_endpoint_replay_eligible(delivery.endpoint, now=now):
            raise ReplayConflictError(
                "Endpoint is disabled; re-enable the endpoint before replaying."
            )
        extra = additional_attempts or self._settings.max_delivery_attempts
        new_max_attempts = delivery.attempt_count + extra
        replay_id = uuid.uuid4()
        outbox_id = uuid.uuid4()

        audit = DeliveryReplay(
            id=replay_id,
            delivery_id=delivery.id,
            previous_status=delivery.status,
            previous_attempt_count=delivery.attempt_count,
            new_max_attempts=new_max_attempts,
            reason=reason,
            triggered_by=triggered_by,
        )
        outbox = OutboxMessage(
            id=outbox_id,
            aggregate_type="delivery",
            aggregate_id=delivery.id,
            queue_name=READY_QUEUE_KEY,
            payload={"delivery_id": str(delivery.id)},
            status=OutboxStatus.PENDING.value,
        )
        self._session.add(audit)
        self._session.add(outbox)

        delivery.status = DeliveryStatus.PENDING.value
        delivery.max_attempts = new_max_attempts
        delivery.next_retry_at = None
        delivery.lease_owner = None
        delivery.lease_expires_at = None
        delivery.last_error = None
        delivery.dead_lettered_at = None
        delivery.updated_at = now

        await self._session.commit()
        await remove_from_dlq(self._redis, str(delivery.id))

        published = await OutboxService(self._session, self._redis).publish_messages(
            [outbox_id]
        )
        return ReplayResultResponse(
            delivery_id=delivery.id,
            replay_id=replay_id,
            status=DeliveryStatus.PENDING.value,
            new_max_attempts=new_max_attempts,
            queued=(published == 1),
        )

    def _is_endpoint_replay_eligible(
        self,
        endpoint: WebhookEndpoint,
        *,
        now: datetime,
    ) -> bool:
        """Allow replay for active endpoints or open/half-open circuits past cooldown."""
        if endpoint.is_active:
            return True
        if endpoint.circuit_state == CircuitState.HALF_OPEN.value:
            return True
        return can_attempt_recovery(
            endpoint,
            recovery_timeout_seconds=self._settings.circuit_recovery_timeout_seconds,
            now=now,
        )

    async def replay_bulk(
        self,
        *,
        endpoint_id: uuid.UUID | None = None,
        limit: int = 50,
        reason: str | None = None,
        triggered_by: str = "api",
        additional_attempts: int | None = None,
    ) -> BulkReplayResponse:
        """Replay eligible failed deliveries in bulk, skipping disabled endpoints."""
        filters = [Delivery.status.in_(DLQ_STATUSES)]
        if endpoint_id is not None:
            filters.append(Delivery.endpoint_id == endpoint_id)

        stmt = (
            select(Delivery)
            .where(*filters)
            .options(selectinload(Delivery.endpoint))
            .order_by(Delivery.dead_lettered_at.asc().nullslast(), Delivery.created_at.asc())
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
        candidates = list((await self._session.execute(stmt)).scalars().all())

        now = datetime.now(UTC)
        extra = additional_attempts or self._settings.max_delivery_attempts
        replayed_ids: list[uuid.UUID] = []
        outbox_ids: list[uuid.UUID] = []
        skipped_disabled = 0

        for delivery in candidates:
            if not self._is_endpoint_replay_eligible(delivery.endpoint, now=now):
                skipped_disabled += 1
                continue

            new_max_attempts = delivery.attempt_count + extra
            outbox_id = uuid.uuid4()
            audit = DeliveryReplay(
                id=uuid.uuid4(),
                delivery_id=delivery.id,
                previous_status=delivery.status,
                previous_attempt_count=delivery.attempt_count,
                new_max_attempts=new_max_attempts,
                reason=reason,
                triggered_by=triggered_by,
            )
            outbox = OutboxMessage(
                id=outbox_id,
                aggregate_type="delivery",
                aggregate_id=delivery.id,
                queue_name=READY_QUEUE_KEY,
                payload={"delivery_id": str(delivery.id)},
                status=OutboxStatus.PENDING.value,
            )
            self._session.add(audit)
            self._session.add(outbox)

            delivery.status = DeliveryStatus.PENDING.value
            delivery.max_attempts = new_max_attempts
            delivery.next_retry_at = None
            delivery.lease_owner = None
            delivery.lease_expires_at = None
            delivery.last_error = None
            delivery.dead_lettered_at = None
            delivery.updated_at = now

            replayed_ids.append(delivery.id)
            outbox_ids.append(outbox_id)

        await self._session.commit()

        for did in replayed_ids:
            await remove_from_dlq(self._redis, str(did))

        published = await OutboxService(self._session, self._redis).publish_messages(
            outbox_ids
        )
        return BulkReplayResponse(
            replayed_count=len(replayed_ids),
            skipped_disabled_count=skipped_disabled,
            replayed_delivery_ids=replayed_ids,
            queued=(published == len(outbox_ids)),
        )
