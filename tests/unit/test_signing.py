"""Unit tests for HMAC-SHA256 webhook signing and verification."""

import pytest

from app.security.secrets import generate_webhook_secret
from app.security.signing import (
    HEADER_WEBHOOK_ID,
    HEADER_WEBHOOK_SIGNATURE,
    HEADER_WEBHOOK_TIMESTAMP,
    ExpiredTimestampError,
    FutureTimestampError,
    InvalidSignatureError,
    InvalidTimestampError,
    MissingSignatureError,
    build_webhook_headers,
    verify_webhook_signature,
)


def test_correct_signature_succeeds() -> None:
    """Valid signature and fresh timestamp should verify cleanly."""
    secret = generate_webhook_secret()
    raw_body = b'{ "order_id": 123,  "amount": 50 }'
    now = 1_700_000_000

    headers = build_webhook_headers(
        "deliv-1",
        secret,
        raw_body,
        event_type="order.created",
        timestamp=now,
    )
    assert headers[HEADER_WEBHOOK_ID] == "deliv-1"
    assert headers[HEADER_WEBHOOK_TIMESTAMP] == str(now)
    assert headers[HEADER_WEBHOOK_SIGNATURE].startswith(f"t={now},v1=")

    verified_ts = verify_webhook_signature(
        secret,
        raw_body,
        signature_header=headers[HEADER_WEBHOOK_SIGNATURE],
        timestamp_header=headers[HEADER_WEBHOOK_TIMESTAMP],
        now=now + 30,
    )
    assert verified_ts == now


def test_changed_body_fails_verification() -> None:
    """Any modification to the raw request body must fail signature verification."""
    secret = generate_webhook_secret()
    raw_body = b'{"order_id":123,"amount":50}'
    now = 1_700_000_000
    headers = build_webhook_headers("deliv-2", secret, raw_body, timestamp=now)

    tampered_body = b'{"order_id":123,"amount":500}'
    with pytest.raises(InvalidSignatureError):
        verify_webhook_signature(
            secret,
            tampered_body,
            signature_header=headers[HEADER_WEBHOOK_SIGNATURE],
            timestamp_header=headers[HEADER_WEBHOOK_TIMESTAMP],
            now=now,
        )


def test_wrong_secret_fails_verification() -> None:
    """Verifying with a different secret must raise InvalidSignatureError."""
    secret = generate_webhook_secret()
    wrong_secret = generate_webhook_secret()
    raw_body = b'{"event":"ping"}'
    now = 1_700_000_000
    headers = build_webhook_headers("deliv-3", secret, raw_body, timestamp=now)

    with pytest.raises(InvalidSignatureError):
        verify_webhook_signature(
            wrong_secret,
            raw_body,
            signature_header=headers[HEADER_WEBHOOK_SIGNATURE],
            timestamp_header=headers[HEADER_WEBHOOK_TIMESTAMP],
            now=now,
        )


def test_missing_or_malformed_signature_headers_fail() -> None:
    """Missing or malformed signature/timestamp headers must be rejected."""
    secret = generate_webhook_secret()
    raw_body = b'{"ok":true}'
    now = 1_700_000_000
    headers = build_webhook_headers("deliv-4", secret, raw_body, timestamp=now)

    with pytest.raises(MissingSignatureError):
        verify_webhook_signature(
            secret,
            raw_body,
            signature_header=None,
            timestamp_header=headers[HEADER_WEBHOOK_TIMESTAMP],
            now=now,
        )

    with pytest.raises(MissingSignatureError):
        verify_webhook_signature(
            secret,
            raw_body,
            signature_header=headers[HEADER_WEBHOOK_SIGNATURE],
            timestamp_header=None,
            now=now,
        )

    with pytest.raises(InvalidSignatureError):
        verify_webhook_signature(
            secret,
            raw_body,
            signature_header="t=1700000000,v1=not-hex",
            timestamp_header=headers[HEADER_WEBHOOK_TIMESTAMP],
            now=now,
        )

    with pytest.raises(InvalidTimestampError):
        verify_webhook_signature(
            secret,
            raw_body,
            signature_header=headers[HEADER_WEBHOOK_SIGNATURE],
            timestamp_header=str(now + 1),
            now=now,
        )


def test_expired_and_future_timestamps_and_replay_window() -> None:
    """Timestamps outside +/- 300s must fail; replay after expiry must fail."""
    secret = generate_webhook_secret()
    raw_body = b'{"event":"invoice.paid"}'
    signed_at = 1_700_000_000
    headers = build_webhook_headers("deliv-5", secret, raw_body, timestamp=signed_at)

    # Boundary: exactly 300s old succeeds
    assert (
        verify_webhook_signature(
            secret,
            raw_body,
            signature_header=headers[HEADER_WEBHOOK_SIGNATURE],
            timestamp_header=headers[HEADER_WEBHOOK_TIMESTAMP],
            now=signed_at + 300,
        )
        == signed_at
    )

    # Expired: 301s old fails
    with pytest.raises(ExpiredTimestampError):
        verify_webhook_signature(
            secret,
            raw_body,
            signature_header=headers[HEADER_WEBHOOK_SIGNATURE],
            timestamp_header=headers[HEADER_WEBHOOK_TIMESTAMP],
            now=signed_at + 301,
        )

    # Future: 301s ahead fails
    with pytest.raises(FutureTimestampError):
        verify_webhook_signature(
            secret,
            raw_body,
            signature_header=headers[HEADER_WEBHOOK_SIGNATURE],
            timestamp_header=headers[HEADER_WEBHOOK_TIMESTAMP],
            now=signed_at - 301,
        )


def test_negative_timestamp_and_empty_secret_rejected() -> None:
    """Negative timestamps fail verification and empty secrets raise ValueError."""
    secret = generate_webhook_secret()
    raw_body = b'{"ok":true}'

    with pytest.raises(InvalidTimestampError, match="non-negative"):
        verify_webhook_signature(
            secret,
            raw_body,
            signature_header="t=-1,v1=" + ("a" * 64),
            timestamp_header="-1",
            now=0,
        )

    with pytest.raises(ValueError, match="must not be empty"):
        build_webhook_headers("deliv-empty", "", raw_body)
