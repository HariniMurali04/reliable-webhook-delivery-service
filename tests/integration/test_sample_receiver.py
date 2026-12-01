"""Integration tests for the standalone Sample Webhook Receiver FastAPI app."""

import httpx
import pytest

from app.security.secrets import generate_webhook_secret
from app.security.signing import (
    HEADER_WEBHOOK_SIGNATURE,
    HEADER_WEBHOOK_TIMESTAMP,
    build_webhook_headers,
)
from receiver.sample_receiver import create_receiver_app


@pytest.mark.asyncio
async def test_sample_receiver_accepts_valid_signed_raw_body() -> None:
    """Valid signed request with raw JSON spacing is verified and recorded."""
    secret = generate_webhook_secret()
    clock = {"now": 1_700_000_000}
    receiver_app = create_receiver_app(
        webhook_secret=secret,
        timestamp_tolerance_seconds=300,
        time_provider=lambda: clock["now"],
    )

    # Intentionally non-compact JSON spacing to verify raw-body signing
    raw_body = b'{ "event":  "order.created", "id": 101 }'
    headers = build_webhook_headers(
        "deliv-101",
        secret,
        raw_body,
        event_type="order.created",
        timestamp=clock["now"],
    )

    transport = httpx.ASGITransport(app=receiver_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://receiver") as client:
        health = await client.get("/health")
        assert health.status_code == 200

        resp = await client.post("/webhook", content=raw_body, headers=headers)
        assert resp.status_code == 200
        assert resp.json() == {
            "status": "received",
            "webhook_id": "deliv-101",
            "timestamp": clock["now"],
        }

        received = await client.get("/received")
        assert received.status_code == 200
        assert received.json()["count"] == 1
        assert received.json()["items"][0]["webhook_id"] == "deliv-101"

        cleared = await client.delete("/received")
        assert cleared.status_code == 204
        assert (await client.get("/received")).json()["count"] == 0


@pytest.mark.asyncio
async def test_sample_receiver_rejects_tampered_body_wrong_secret_and_missing_sig() -> None:
    """Receiver must return 401 for tampered body, wrong secret, or missing headers."""
    receiver_secret = generate_webhook_secret()
    other_secret = generate_webhook_secret()
    clock = {"now": 1_700_000_000}
    receiver_app = create_receiver_app(
        webhook_secret=receiver_secret,
        time_provider=lambda: clock["now"],
    )

    raw_body = b'{"amount":100}'
    valid_headers = build_webhook_headers(
        "deliv-200",
        receiver_secret,
        raw_body,
        timestamp=clock["now"],
    )
    wrong_secret_headers = build_webhook_headers(
        "deliv-201",
        other_secret,
        raw_body,
        timestamp=clock["now"],
    )

    transport = httpx.ASGITransport(app=receiver_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://receiver") as client:
        # Changed body
        tampered_resp = await client.post(
            "/webhook",
            content=b'{"amount":999}',
            headers=valid_headers,
        )
        assert tampered_resp.status_code == 401

        # Wrong secret
        wrong_secret_resp = await client.post(
            "/webhook",
            content=raw_body,
            headers=wrong_secret_headers,
        )
        assert wrong_secret_resp.status_code == 401

        # Missing signature header
        no_sig_headers = {
            k: v for k, v in valid_headers.items() if k != HEADER_WEBHOOK_SIGNATURE
        }
        missing_sig_resp = await client.post(
            "/webhook",
            content=raw_body,
            headers=no_sig_headers,
        )
        assert missing_sig_resp.status_code == 401

        # Missing timestamp header
        no_ts_headers = {
            k: v for k, v in valid_headers.items() if k != HEADER_WEBHOOK_TIMESTAMP
        }
        missing_ts_resp = await client.post(
            "/webhook",
            content=raw_body,
            headers=no_ts_headers,
        )
        assert missing_ts_resp.status_code == 401


@pytest.mark.asyncio
async def test_sample_receiver_rejects_expired_future_and_replayed_timestamps() -> None:
    """Receiver must reject timestamps >5m old, >5m future, and replays after expiry."""
    secret = generate_webhook_secret()
    clock = {"now": 1_700_000_000}
    receiver_app = create_receiver_app(
        webhook_secret=secret,
        timestamp_tolerance_seconds=300,
        time_provider=lambda: clock["now"],
    )
    raw_body = b'{"event":"payment.captured"}'

    transport = httpx.ASGITransport(app=receiver_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://receiver") as client:
        # Expired timestamp (301s old)
        expired_headers = build_webhook_headers(
            "deliv-old",
            secret,
            raw_body,
            timestamp=clock["now"] - 301,
        )
        assert (
            await client.post("/webhook", content=raw_body, headers=expired_headers)
        ).status_code == 401

        # Future timestamp (301s ahead)
        future_headers = build_webhook_headers(
            "deliv-future",
            secret,
            raw_body,
            timestamp=clock["now"] + 301,
        )
        assert (
            await client.post("/webhook", content=raw_body, headers=future_headers)
        ).status_code == 401

        # Replay scenario: valid at t0, rejected when replayed at t0 + 301s
        fresh_headers = build_webhook_headers(
            "deliv-replay",
            secret,
            raw_body,
            timestamp=clock["now"],
        )
        assert (
            await client.post("/webhook", content=raw_body, headers=fresh_headers)
        ).status_code == 200

        clock["now"] += 301
        replay_resp = await client.post("/webhook", content=raw_body, headers=fresh_headers)
        assert replay_resp.status_code == 401
        assert "older than tolerance window" in replay_resp.json()["detail"]


@pytest.mark.asyncio
async def test_sample_receiver_fail_mode_returns_500_after_signature_check() -> None:
    """mode=fail allows testing downstream 5xx retries only for valid signatures."""
    secret = generate_webhook_secret()
    clock = {"now": 1_700_000_000}
    receiver_app = create_receiver_app(
        webhook_secret=secret,
        time_provider=lambda: clock["now"],
    )
    raw_body = b'{"ok":true}'
    headers = build_webhook_headers("deliv-fail", secret, raw_body, timestamp=clock["now"])

    transport = httpx.ASGITransport(app=receiver_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://receiver") as client:
        resp = await client.post("/webhook?mode=fail", content=raw_body, headers=headers)
        assert resp.status_code == 500
