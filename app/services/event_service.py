"""Business logic for idempotent event ingestion and delivery fan-out."""

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from redis.asyncio import Redis
from sqlalchemy import and_, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.config import Settings
from app.db.models import (
    CircuitState,
    Delivery,
    DeliveryStatus,
    Event,
    OutboxMessage,
    OutboxStatus,
    WebhookEndpoint,
)
from app.queue.redis_queue import READY_QUEUE_KEY
from app.schemas.event import EventCreate, EventIngestResponse
from app.services.outbox_service import OutboxService


class IdempotencyConflictError(ValueError):
    """Raised when an idempotency key is reused with a different event payload."""


class PayloadTooLargeError(ValueError):
    """Raised when serialized event payload exceeds configured maximum size."""


class IdempotencyMismatchError(ValueError):
    """Raised when header and body idempotency keys disagree."""


def compute_payload_hash(event_type: str, payload: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 hash of canonical event type and JSON payload."""
    canonical = json.dumps(
        {"event_type": event_type, "payload": payload},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class EventService:
    """Ingests domain events idempotently, creates deliveries, and writes outbox rows."""

    def __init__(
        self,
        session: AsyncSession,
        redis_client: Redis,
        settings: Settings,
    ) -> None:
        self._session = session
        self._redis = redis_client
        self._settings = settings

    async def ingest_event(
        self,
        data: EventCreate,
        *,
        header_idempotency_key: str | None = None,
    ) -> tuple[EventIngestResponse, bool]:
        """Persist event + deliveries + outbox atomically, then push to Redis."""
        effective_key = self._resolve_idempotency_key(
            body_key=data.idempotency_key,
            header_key=header_idempotency_key,
        )

        serialized = json.dumps(data.payload, separators=(",", ":"), ensure_ascii=False)
        if len(serialized.encode("utf-8")) > self._settings.max_event_payload_bytes:
            raise PayloadTooLargeError(
                f"Event payload exceeds limit of {self._settings.max_event_payload_bytes} bytes."
            )

        payload_hash = compute_payload_hash(data.event_type, data.payload)
        event_id = uuid.uuid4()

        if effective_key is not None:
            insert_stmt = (
                pg_insert(Event)
                .values(
                    id=event_id,
                    event_type=data.event_type,
                    idempotency_key=effective_key,
                    payload=data.payload,
                    payload_hash=payload_hash,
                )
                .on_conflict_do_nothing(index_elements=[Event.idempotency_key])
                .returning(Event.id)
            )
            inserted_id = (await self._session.execute(insert_stmt)).scalar_one_or_none()
            if inserted_id is None:
                await self._session.rollback()
                existing = await self._load_existing_event(effective_key)
                if existing is None:
                    raise RuntimeError("Idempotent event lookup failed after conflict.")
                if existing.payload_hash != payload_hash:
                    raise IdempotencyConflictError(
                        f"Idempotency key '{effective_key}' was already used with a "
                        "different event_type or payload."
                    )
                return (
                    EventIngestResponse(
                        event_id=existing.id,
                        event_type=existing.event_type,
                        idempotency_key=existing.idempotency_key,
                        deduplicated=True,
                        deliveries_created=0,
                        delivery_ids=[d.id for d in existing.deliveries],
                        queued=True,
                        created_at=existing.created_at,
                    ),
                    True,
                )
        else:
            event = Event(
                id=event_id,
                event_type=data.event_type,
                idempotency_key=None,
                payload=data.payload,
                payload_hash=payload_hash,
            )
            self._session.add(event)
            await self._session.flush()

        endpoints = await self._find_matching_endpoints(data.event_type)
        delivery_ids: list[uuid.UUID] = []
        outbox_ids: list[uuid.UUID] = []

        for endpoint in endpoints:
            delivery_id = uuid.uuid4()
            outbox_id = uuid.uuid4()
            delivery = Delivery(
                id=delivery_id,
                event_id=event_id,
                endpoint_id=endpoint.id,
                status=DeliveryStatus.PENDING.value,
                max_attempts=self._settings.max_delivery_attempts,
            )
            outbox = OutboxMessage(
                id=outbox_id,
                aggregate_type="delivery",
                aggregate_id=delivery_id,
                queue_name=READY_QUEUE_KEY,
                payload={"delivery_id": str(delivery_id)},
                status=OutboxStatus.PENDING.value,
            )
            self._session.add(delivery)
            self._session.add(outbox)
            delivery_ids.append(delivery_id)
            outbox_ids.append(outbox_id)

        await self._session.commit()

        created_event = await self._load_event_by_id(event_id)
        if created_event is None:
            raise RuntimeError("Newly committed event could not be reloaded.")

        outbox_service = OutboxService(self._session, self._redis)
        published_count = await outbox_service.publish_messages(outbox_ids)

        return (
            EventIngestResponse(
                event_id=created_event.id,
                event_type=created_event.event_type,
                idempotency_key=created_event.idempotency_key,
                deduplicated=False,
                deliveries_created=len(delivery_ids),
                delivery_ids=delivery_ids,
                queued=(published_count == len(outbox_ids)),
                created_at=created_event.created_at,
            ),
            False,
        )

    @staticmethod
    def _resolve_idempotency_key(
        *,
        body_key: str | None,
        header_key: str | None,
    ) -> str | None:
        cleaned_header = header_key.strip() if header_key is not None else None
        if header_key is not None and not cleaned_header:
            raise IdempotencyMismatchError("Idempotency-Key header must not be blank.")
        if body_key is not None and cleaned_header is not None and body_key != cleaned_header:
            raise IdempotencyMismatchError(
                "Idempotency-Key header does not match body idempotency_key."
            )
        return body_key or cleaned_header

    async def _find_matching_endpoints(self, event_type: str) -> list[WebhookEndpoint]:
        now = datetime.now(UTC)
        recovery_cutoff = now - timedelta(
            seconds=self._settings.circuit_recovery_timeout_seconds
        )
        stmt = (
            select(WebhookEndpoint)
            .where(
                or_(
                    WebhookEndpoint.is_active.is_(True),
                    and_(
                        WebhookEndpoint.circuit_state == CircuitState.OPEN.value,
                        WebhookEndpoint.circuit_opened_at.is_not(None),
                        WebhookEndpoint.circuit_opened_at <= recovery_cutoff,
                    ),
                    WebhookEndpoint.circuit_state == CircuitState.HALF_OPEN.value,
                ),
                or_(
                    WebhookEndpoint.subscribed_events.contains(["*"]),
                    WebhookEndpoint.subscribed_events.contains([event_type]),
                ),
            )
            .order_by(WebhookEndpoint.created_at.asc())
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def _load_existing_event(self, idempotency_key: str) -> Event | None:
        stmt = (
            select(Event)
            .where(Event.idempotency_key == idempotency_key)
            .options(selectinload(Event.deliveries))
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def _load_event_by_id(self, event_id: uuid.UUID) -> Event | None:
        stmt = select(Event).where(Event.id == event_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()
