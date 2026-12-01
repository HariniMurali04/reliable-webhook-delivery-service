"""HMAC-SHA256 webhook request signing and constant-time verification."""

import hashlib
import hmac
import time

DEFAULT_TIMESTAMP_TOLERANCE_SECONDS = 300

HEADER_WEBHOOK_ID = "X-Webhook-ID"
HEADER_WEBHOOK_TIMESTAMP = "X-Webhook-Timestamp"
HEADER_WEBHOOK_SIGNATURE = "X-Webhook-Signature"
HEADER_WEBHOOK_EVENT = "X-Webhook-Event"


class SignatureVerificationError(ValueError):
    """Base error raised when webhook signature or timestamp verification fails."""


class MissingSignatureError(SignatureVerificationError):
    """Raised when required signature or timestamp headers are missing."""


class InvalidTimestampError(SignatureVerificationError):
    """Raised when the timestamp header cannot be parsed or mismatches signature metadata."""


class ExpiredTimestampError(SignatureVerificationError):
    """Raised when a webhook timestamp is older than the allowed tolerance window."""


class FutureTimestampError(SignatureVerificationError):
    """Raised when a webhook timestamp is too far in the future."""


class InvalidSignatureError(SignatureVerificationError):
    """Raised when HMAC-SHA256 signature verification fails."""


def compute_signature(secret: str, timestamp: int | str, raw_body: bytes) -> str:
    """Compute hex HMAC-SHA256 over `<timestamp>.<raw_body>` using UTF-8 encoding."""
    if not secret:
        raise ValueError("Signing secret must not be empty.")
    ts_prefix = f"{timestamp}.".encode()
    signed_payload = ts_prefix + raw_body
    return hmac.new(
        secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()


def build_webhook_headers(
    delivery_id: str,
    secret: str,
    raw_body: bytes,
    *,
    event_type: str | None = None,
    timestamp: int | None = None,
) -> dict[str, str]:
    """Build standard outgoing headers including HMAC-SHA256 signature."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    digest = compute_signature(secret, ts, raw_body)
    headers = {
        "Content-Type": "application/json",
        HEADER_WEBHOOK_ID: delivery_id,
        HEADER_WEBHOOK_TIMESTAMP: str(ts),
        HEADER_WEBHOOK_SIGNATURE: f"t={ts},v1={digest}",
    }
    if event_type is not None:
        headers[HEADER_WEBHOOK_EVENT] = event_type
    return headers


def _parse_signature_header(signature_header: str) -> tuple[int | None, str]:
    """Parse `t=<ts>,v1=<hex>` or `v1=<hex>` header into (optional_ts, hex_digest)."""
    parts: dict[str, str] = {}
    for segment in signature_header.split(","):
        piece = segment.strip()
        if "=" not in piece:
            continue
        key, value = piece.split("=", 1)
        parts[key.strip()] = value.strip()

    digest = parts.get("v1", "")
    if len(digest) != 64:
        raise InvalidSignatureError(
            "Malformed X-Webhook-Signature header: missing valid v1 digest."
        )
    try:
        int(digest, 16)
    except ValueError as exc:
        raise InvalidSignatureError(
            "Malformed X-Webhook-Signature header: non-hex digest."
        ) from exc

    embedded_ts: int | None = None
    if "t" in parts:
        try:
            embedded_ts = int(parts["t"])
        except ValueError as exc:
            raise InvalidTimestampError("Malformed timestamp inside X-Webhook-Signature.") from exc

    return embedded_ts, digest.lower()


def verify_webhook_signature(
    secret: str,
    raw_body: bytes,
    *,
    signature_header: str | None,
    timestamp_header: str | None,
    tolerance_seconds: int = DEFAULT_TIMESTAMP_TOLERANCE_SECONDS,
    now: int | None = None,
) -> int:
    """Verify HMAC-SHA256 signature and timestamp freshness using constant-time comparison."""
    if not signature_header or not signature_header.strip():
        raise MissingSignatureError("Missing X-Webhook-Signature header.")
    if not timestamp_header or not timestamp_header.strip():
        raise MissingSignatureError("Missing X-Webhook-Timestamp header.")

    try:
        ts = int(timestamp_header.strip())
    except ValueError as exc:
        raise InvalidTimestampError("X-Webhook-Timestamp must be an integer Unix epoch.") from exc

    if ts < 0:
        raise InvalidTimestampError("X-Webhook-Timestamp must be non-negative.")

    embedded_ts, received_digest = _parse_signature_header(signature_header)
    if embedded_ts is not None and embedded_ts != ts:
        raise InvalidTimestampError(
            "Timestamp in X-Webhook-Signature does not match X-Webhook-Timestamp."
        )

    current_time = int(time.time()) if now is None else int(now)
    if current_time - ts > tolerance_seconds:
        raise ExpiredTimestampError(
            f"Webhook timestamp {ts} is older than tolerance window ({tolerance_seconds}s)."
        )
    if ts - current_time > tolerance_seconds:
        raise FutureTimestampError(
            f"Webhook timestamp {ts} is too far in the future (tolerance {tolerance_seconds}s)."
        )

    expected_digest = compute_signature(secret, ts, raw_body)
    if not hmac.compare_digest(expected_digest, received_digest):
        raise InvalidSignatureError("Webhook HMAC-SHA256 signature mismatch.")

    return ts
