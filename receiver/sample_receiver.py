"""Standalone FastAPI sample webhook receiver verifying HMAC signatures & timestamps."""

import asyncio
import json
import time
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request, status

from app.config import get_settings
from app.security.signing import (
    HEADER_WEBHOOK_EVENT,
    HEADER_WEBHOOK_ID,
    HEADER_WEBHOOK_SIGNATURE,
    HEADER_WEBHOOK_TIMESTAMP,
    SignatureVerificationError,
    verify_webhook_signature,
)


def create_receiver_app(
    *,
    webhook_secret: str | None = None,
    timestamp_tolerance_seconds: int | None = None,
    time_provider: Callable[[], int] | None = None,
) -> FastAPI:
    """Create a standalone FastAPI receiver verifying signatures and rejecting stale timestamps."""
    settings = get_settings()
    receiver_app = FastAPI(
        title="Sample Webhook Receiver",
        version="0.1.0",
    )
    receiver_app.state.webhook_secret = (
        webhook_secret if webhook_secret is not None else settings.receiver_webhook_secret
    )
    receiver_app.state.timestamp_tolerance_seconds = (
        timestamp_tolerance_seconds
        if timestamp_tolerance_seconds is not None
        else settings.receiver_timestamp_tolerance_seconds
    )
    receiver_app.state.time_provider = time_provider or (lambda: int(time.time()))
    receiver_app.state.received_events = deque(maxlen=100)
    receiver_app.state.seen_webhook_ids = set()
    receiver_app.state.duplicate_count = 0
    receiver_app.state.total_verified_requests = 0

    @receiver_app.get("/health")
    async def receiver_health() -> dict[str, str]:
        return {"status": "ok", "service": "sample-receiver"}

    @receiver_app.post("/webhook")
    async def receive_webhook(
        request: Request,
        mode: Literal["ok", "fail", "slow"] = Query(default="ok"),
        delay: float = Query(default=2.0, ge=0.0, le=30.0),
    ) -> dict[str, Any]:
        raw_body = await request.body()
        secret: str = request.app.state.webhook_secret
        if not secret:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Receiver webhook secret is not configured.",
            )

        signature_header = request.headers.get(HEADER_WEBHOOK_SIGNATURE)
        timestamp_header = request.headers.get(HEADER_WEBHOOK_TIMESTAMP)
        webhook_id = request.headers.get(HEADER_WEBHOOK_ID)
        event_type = request.headers.get(HEADER_WEBHOOK_EVENT)

        now = int(request.app.state.time_provider())
        try:
            verified_ts = verify_webhook_signature(
                secret,
                raw_body,
                signature_header=signature_header,
                timestamp_header=timestamp_header,
                tolerance_seconds=request.app.state.timestamp_tolerance_seconds,
                now=now,
            )
        except SignatureVerificationError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
            ) from exc

        if mode == "fail":
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Simulated receiver failure (mode=fail).",
            )
        if mode == "slow":
            await asyncio.sleep(delay)

        request.app.state.total_verified_requests += 1
        if webhook_id and webhook_id in request.app.state.seen_webhook_ids:
            request.app.state.duplicate_count += 1
            return {
                "status": "duplicate",
                "webhook_id": webhook_id,
                "timestamp": verified_ts,
            }

        try:
            parsed_body: Any = json.loads(raw_body.decode("utf-8"))
        except Exception:
            parsed_body = raw_body.decode("utf-8", errors="replace")

        if webhook_id:
            request.app.state.seen_webhook_ids.add(webhook_id)

        record = {
            "webhook_id": webhook_id,
            "event_type": event_type,
            "timestamp": verified_ts,
            "received_at": datetime.now(UTC).isoformat(),
            "payload": parsed_body,
        }
        request.app.state.received_events.append(record)
        return {
            "status": "received",
            "webhook_id": webhook_id,
            "timestamp": verified_ts,
        }

    @receiver_app.get("/received")
    async def list_received_events(request: Request) -> dict[str, Any]:
        items = list(request.app.state.received_events)
        return {
            "count": len(items),
            "total_verified_requests": request.app.state.total_verified_requests,
            "duplicate_count": request.app.state.duplicate_count,
            "items": items,
        }

    @receiver_app.delete("/received", status_code=status.HTTP_204_NO_CONTENT)
    async def clear_received_events(request: Request) -> None:
        request.app.state.received_events.clear()
        request.app.state.seen_webhook_ids.clear()
        request.app.state.duplicate_count = 0
        request.app.state.total_verified_requests = 0

    return receiver_app


app = create_receiver_app()
