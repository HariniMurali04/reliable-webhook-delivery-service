"""Retry classification, Retry-After parsing, backoff calculation, and body truncation."""

import random
from collections.abc import Sequence
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

RETRYABLE_HTTP_STATUS_CODES: frozenset[int] = frozenset({408, 429})
MAX_RESPONSE_BODY_CHARS = 2048
DEFAULT_MAX_ATTEMPTS = 6
DEFAULT_RETRY_SCHEDULE_SECONDS: tuple[float, ...] = (
    60.0,     # Attempt 1 -> 1 minute
    300.0,    # Attempt 2 -> 5 minutes
    1800.0,   # Attempt 3 -> 30 minutes
    7200.0,   # Attempt 4 -> 2 hours
    21600.0,  # Attempt 5 -> 6 hours
)


def is_success_status(status_code: int) -> bool:
    """Return True for 2xx HTTP status codes."""
    return 200 <= status_code < 300


def is_retryable_status(status_code: int) -> bool:
    """Return True for 408, 429, and 5xx HTTP status codes."""
    return status_code in RETRYABLE_HTTP_STATUS_CODES or 500 <= status_code < 600


def parse_retry_after(
    header_value: str | None,
    *,
    now: datetime | None = None,
    max_delay_seconds: int = 3600,
) -> float | None:
    """Parse HTTP Retry-After header (seconds or HTTP-date), returning bounded delay or None."""
    if not header_value or not header_value.strip():
        return None

    raw = header_value.strip()
    cap = float(max(1, max_delay_seconds))

    # Form 1: non-negative integer delay-seconds
    if raw.isdigit():
        seconds = float(int(raw))
        return min(seconds, cap)

    # Reject negative numbers cleanly
    if raw.startswith("-") and raw[1:].isdigit():
        return None

    # Form 2: IMF-fixdate / RFC 9110 HTTP-date
    try:
        target_dt = parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None

    if target_dt.tzinfo is None:
        target_dt = target_dt.replace(tzinfo=UTC)

    reference_now = now if now is not None else datetime.now(UTC)
    delta = (target_dt - reference_now).total_seconds()
    if delta < 0:
        return None
    return min(delta, cap)


def calculate_retry_delay(
    attempt_number: int,
    *,
    schedule_seconds: Sequence[float] | None = DEFAULT_RETRY_SCHEDULE_SECONDS,
    backoff_base_seconds: float = 60.0,
    backoff_multiplier: float = 2.0,
    max_delay_seconds: float = 21600.0,
    jitter_ratio: float = 0.2,
    jitter_unit: float | None = None,
) -> float:
    """Purely calculate retry delay in seconds using schedule/exponential backoff and jitter.

    Args:
        attempt_number: 1-based attempt that just failed (1 -> first retry delay).
        schedule_seconds: Explicit per-attempt base delays; if None/empty or exceeded,
            falls back to exponential backoff.
        backoff_base_seconds: Base delay when computing pure exponential backoff.
        backoff_multiplier: Exponential growth factor (> 1.0).
        max_delay_seconds: Upper bound applied to exponential fallback base delay.
        jitter_ratio: Fractional jitter spread around base delay in [0.0, 1.0].
            For example, 0.2 produces values in [0.8 * base, 1.2 * base].
        jitter_unit: Optional deterministic sample in [0.0, 1.0] for pure testing.
    """
    if attempt_number < 1:
        raise ValueError("attempt_number must be >= 1.")
    if not 0.0 <= jitter_ratio <= 1.0:
        raise ValueError("jitter_ratio must be between 0.0 and 1.0.")
    if backoff_multiplier <= 1.0:
        raise ValueError("backoff_multiplier must be > 1.0.")

    if schedule_seconds:
        if attempt_number <= len(schedule_seconds):
            base_delay = float(schedule_seconds[attempt_number - 1])
        else:
            overflow = attempt_number - len(schedule_seconds)
            tail = float(schedule_seconds[-1])
            base_delay = min(float(max_delay_seconds), tail * (backoff_multiplier**overflow))
    else:
        exponent = attempt_number - 1
        base_delay = min(
            float(max_delay_seconds),
            float(backoff_base_seconds) * (backoff_multiplier**exponent),
        )

    base_delay = max(0.0, base_delay)
    if jitter_ratio == 0.0:
        return base_delay

    sample = random.random() if jitter_unit is None else float(jitter_unit)
    if not 0.0 <= sample <= 1.0:
        raise ValueError("jitter_unit must be between 0.0 and 1.0.")

    factor = (1.0 - jitter_ratio) + (2.0 * jitter_ratio * sample)
    return max(0.0, base_delay * factor)


def truncate_response_body(
    body: str | None,
    *,
    max_chars: int = MAX_RESPONSE_BODY_CHARS,
) -> str | None:
    """Sanitize NUL bytes and safely truncate response body for DB storage."""
    if body is None:
        return None
    cleaned = body.replace("\x00", "")
    if len(cleaned) <= max_chars:
        return cleaned
    suffix = "... [truncated]"
    keep = max(0, max_chars - len(suffix))
    return cleaned[:keep] + suffix
