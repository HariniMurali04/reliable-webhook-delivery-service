"""Unit tests for retry policy, exponential backoff, jitter bounds, and Retry-After."""

from datetime import UTC, datetime, timedelta
from email.utils import format_datetime

import pytest

from app.services.retry_policy import (
    DEFAULT_MAX_ATTEMPTS,
    DEFAULT_RETRY_SCHEDULE_SECONDS,
    calculate_retry_delay,
    is_retryable_status,
    is_success_status,
    parse_retry_after,
    truncate_response_body,
)


def test_http_status_classification() -> None:
    """Verify 2xx success vs 408/429/5xx retryable vs other 4xx permanent failures."""
    for code in (200, 201, 202, 204):
        assert is_success_status(code) is True
        assert is_retryable_status(code) is False

    for code in (408, 429, 500, 502, 503, 504):
        assert is_success_status(code) is False
        assert is_retryable_status(code) is True

    for code in (400, 401, 403, 404, 410, 422):
        assert is_success_status(code) is False
        assert is_retryable_status(code) is False


def test_default_schedule_produces_strictly_increasing_delays() -> None:
    """Default schedule matches 1m, 5m, 30m, 2h, 6h with max_attempts=6."""
    assert DEFAULT_MAX_ATTEMPTS == 6
    assert DEFAULT_RETRY_SCHEDULE_SECONDS == (60.0, 300.0, 1800.0, 7200.0, 21600.0)

    delays = [
        calculate_retry_delay(attempt, jitter_ratio=0.0)
        for attempt in range(1, DEFAULT_MAX_ATTEMPTS)
    ]
    assert delays == [60.0, 300.0, 1800.0, 7200.0, 21600.0]
    assert all(delays[i] < delays[i + 1] for i in range(len(delays) - 1))


def test_pure_exponential_backoff_without_explicit_schedule() -> None:
    """When schedule_seconds is None, delays grow exponentially up to max_delay_seconds."""
    delays = [
        calculate_retry_delay(
            attempt,
            schedule_seconds=None,
            backoff_base_seconds=5.0,
            backoff_multiplier=2.0,
            max_delay_seconds=30.0,
            jitter_ratio=0.0,
        )
        for attempt in range(1, 6)
    ]
    assert delays == [5.0, 10.0, 20.0, 30.0, 30.0]


def test_jitter_boundaries_deterministic_and_sampled() -> None:
    """Jitter stays strictly within [base * (1 - r), base * (1 + r)]."""
    base = 300.0
    ratio = 0.2

    low = calculate_retry_delay(
        2,
        jitter_ratio=ratio,
        jitter_unit=0.0,
    )
    mid = calculate_retry_delay(
        2,
        jitter_ratio=ratio,
        jitter_unit=0.5,
    )
    high = calculate_retry_delay(
        2,
        jitter_ratio=ratio,
        jitter_unit=1.0,
    )
    assert low == pytest.approx(base * 0.8)
    assert mid == pytest.approx(base)
    assert high == pytest.approx(base * 1.2)

    samples = [calculate_retry_delay(2, jitter_ratio=ratio) for _ in range(100)]
    assert all(base * 0.8 <= s <= base * 1.2 for s in samples)
    assert len(set(samples)) > 10


def test_calculate_retry_delay_validates_inputs() -> None:
    """Invalid attempt numbers, jitter ratios, or multipliers raise ValueError."""
    with pytest.raises(ValueError, match="attempt_number"):
        calculate_retry_delay(0)
    with pytest.raises(ValueError, match="jitter_ratio"):
        calculate_retry_delay(1, jitter_ratio=1.5)
    with pytest.raises(ValueError, match="backoff_multiplier"):
        calculate_retry_delay(1, backoff_multiplier=1.0)


def test_parse_retry_after_seconds_and_http_date_with_safe_cap() -> None:
    """Retry-After supports bounded integer seconds and future HTTP-dates."""
    now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)

    assert parse_retry_after("0", now=now) == 0.0
    assert parse_retry_after("45", now=now, max_delay_seconds=300) == 45.0
    assert parse_retry_after("999999", now=now, max_delay_seconds=3600) == 3600.0
    assert parse_retry_after("-5", now=now) is None
    assert parse_retry_after("not-a-header", now=now) is None
    assert parse_retry_after(None, now=now) is None

    future_http_date = format_datetime(now + timedelta(seconds=60), usegmt=True)
    assert parse_retry_after(future_http_date, now=now, max_delay_seconds=300) == 60.0

    far_future_http_date = format_datetime(now + timedelta(hours=24), usegmt=True)
    assert parse_retry_after(far_future_http_date, now=now, max_delay_seconds=3600) == 3600.0

    past_http_date = format_datetime(now - timedelta(seconds=10), usegmt=True)
    assert parse_retry_after(past_http_date, now=now) is None


def test_truncate_response_body_sanitizes_and_caps_length() -> None:
    """NUL bytes are removed and oversized bodies are truncated safely."""
    assert truncate_response_body(None) is None
    assert truncate_response_body("ok\x00body") == "okbody"

    huge = "x" * 5000
    truncated = truncate_response_body(huge, max_chars=2048)
    assert truncated is not None
    assert len(truncated) == 2048
    assert truncated.endswith("... [truncated]")
