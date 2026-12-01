"""Unit tests for per-endpoint circuit breaker state transitions."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from app.db.models import CircuitState, WebhookEndpoint
from app.services.circuit_breaker import (
    DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
    CircuitDispatchDecision,
    acquire_dispatch_slot,
    can_attempt_recovery,
    disable_endpoint_manually,
    reactivate_endpoint,
    record_endpoint_failure,
    record_endpoint_success,
)


def _make_endpoint() -> WebhookEndpoint:
    return WebhookEndpoint(
        name="Circuit Test",
        url="https://93.184.216.34/hook",
        encrypted_secret="enc:dummy",
        secret_hint="whsec_****1234",
        subscribed_events=["*"],
        is_active=True,
        circuit_state=CircuitState.CLOSED.value,
        consecutive_failures=0,
    )


def test_isolated_failures_do_not_disable_endpoint() -> None:
    """Fewer than 20 consecutive failures must keep the endpoint active."""
    ep = _make_endpoint()
    assert DEFAULT_CIRCUIT_FAILURE_THRESHOLD == 20

    for idx in range(1, 20):
        tripped = record_endpoint_failure(ep, reason_detail="HTTP 500")
        assert tripped is False
        assert ep.consecutive_failures == idx
        assert ep.is_active is True
        assert ep.circuit_state == CircuitState.CLOSED.value
        assert ep.circuit_opened_at is None


def test_twentieth_consecutive_failure_disables_endpoint_with_reason_and_timestamp() -> None:
    """Reaching 20 consecutive failures disables endpoint and records reason & timestamp."""
    ep = _make_endpoint()
    now = datetime(2026, 12, 1, 13, 0, 0, tzinfo=UTC)

    for _ in range(19):
        assert record_endpoint_failure(ep, now=now, reason_detail="HTTP 503") is False

    tripped = record_endpoint_failure(ep, now=now, reason_detail="HTTP 503")
    assert tripped is True
    assert ep.consecutive_failures == 20
    assert ep.is_active is False
    assert ep.circuit_state == CircuitState.OPEN.value
    assert ep.circuit_opened_at == now
    assert ep.disabled_reason is not None
    assert "20 consecutive failures" in ep.disabled_reason
    assert "HTTP 503" in ep.disabled_reason


def test_success_resets_consecutive_failure_counter() -> None:
    """A single successful delivery resets consecutive failures back to zero."""
    ep = _make_endpoint()
    for _ in range(15):
        record_endpoint_failure(ep)
    assert ep.consecutive_failures == 15

    record_endpoint_success(ep)
    assert ep.consecutive_failures == 0
    assert ep.circuit_state == CircuitState.CLOSED.value
    assert ep.is_active is True

    # 19 more failures still do not trip because counter reset
    for _ in range(19):
        assert record_endpoint_failure(ep) is False
    assert ep.is_active is True


def test_reactivate_endpoint_clears_open_circuit_and_reason() -> None:
    """Manual reactivation restores active state and clears circuit metadata."""
    ep = _make_endpoint()
    for _ in range(20):
        record_endpoint_failure(ep, reason_detail="timeout")
    assert ep.is_active is False

    reactivate_endpoint(ep)
    assert ep.is_active is True
    assert ep.circuit_state == CircuitState.CLOSED.value
    assert ep.consecutive_failures == 0
    assert ep.circuit_opened_at is None
    assert ep.disabled_reason is None


def test_invalid_threshold_raises_value_error() -> None:
    """Threshold below 1 is rejected."""
    ep = _make_endpoint()
    with pytest.raises(ValueError, match="threshold"):
        record_endpoint_failure(ep, threshold=0)


def test_open_circuit_enters_half_open_only_after_recovery_timeout() -> None:
    """Open circuit blocks before cooldown and transitions to half_open after timeout."""
    ep = _make_endpoint()
    t0 = datetime(2026, 12, 1, 13, 0, 0, tzinfo=UTC)
    for _ in range(20):
        record_endpoint_failure(ep, now=t0, reason_detail="HTTP 503")
    assert ep.circuit_state == CircuitState.OPEN.value

    d1 = uuid.uuid4()
    d2 = uuid.uuid4()

    # Before 60s timeout -> blocked
    assert (
        can_attempt_recovery(
            ep, recovery_timeout_seconds=60, now=t0 + timedelta(seconds=59)
        )
        is False
    )
    assert (
        acquire_dispatch_slot(
            ep,
            delivery_id=d1,
            recovery_timeout_seconds=60,
            now=t0 + timedelta(seconds=59),
        )
        == CircuitDispatchDecision.BLOCK_CIRCUIT_OPEN
    )
    assert ep.circuit_state == CircuitState.OPEN.value

    # At 60s timeout -> transitions to half_open and reserves probe for d1
    assert (
        can_attempt_recovery(
            ep, recovery_timeout_seconds=60, now=t0 + timedelta(seconds=60)
        )
        is True
    )
    assert (
        acquire_dispatch_slot(
            ep,
            delivery_id=d1,
            recovery_timeout_seconds=60,
            now=t0 + timedelta(seconds=60),
        )
        == CircuitDispatchDecision.ALLOW_PROBE
    )
    assert ep.circuit_state == CircuitState.HALF_OPEN.value
    assert ep.circuit_probe_delivery_id == d1

    # While d1 is in-flight, d2 is deferred cleanly
    assert (
        acquire_dispatch_slot(
            ep,
            delivery_id=d2,
            recovery_timeout_seconds=60,
            now=t0 + timedelta(seconds=61),
            active_probe_in_flight=True,
        )
        == CircuitDispatchDecision.DEFER_HALF_OPEN_BUSY
    )

    # If previous probe crashed (no longer in flight), d2 may claim the probe slot
    assert (
        acquire_dispatch_slot(
            ep,
            delivery_id=d2,
            recovery_timeout_seconds=60,
            now=t0 + timedelta(seconds=62),
            active_probe_in_flight=False,
        )
        == CircuitDispatchDecision.ALLOW_PROBE
    )
    assert ep.circuit_probe_delivery_id == d2


def test_half_open_probe_failure_reopens_and_restarts_timeout_while_success_closes() -> None:
    """Failed half-open probe reopens circuit with new timestamp; success closes it."""
    ep = _make_endpoint()
    t0 = datetime(2026, 12, 1, 13, 0, 0, tzinfo=UTC)
    for _ in range(20):
        record_endpoint_failure(ep, now=t0, reason_detail="HTTP 502")

    d1 = uuid.uuid4()
    t1 = t0 + timedelta(seconds=60)
    assert (
        acquire_dispatch_slot(ep, delivery_id=d1, recovery_timeout_seconds=60, now=t1)
        == CircuitDispatchDecision.ALLOW_PROBE
    )

    # Probe fails -> reopens at t2 = t1 + 1s, restarting the 60s recovery window
    t2 = t1 + timedelta(seconds=1)
    tripped = record_endpoint_failure(ep, now=t2, reason_detail="HTTP 500")
    assert tripped is True
    assert ep.circuit_state == CircuitState.OPEN.value
    assert ep.is_active is False
    assert ep.circuit_opened_at == t2
    assert ep.circuit_probe_delivery_id is None
    assert "failed half-open probe" in (ep.disabled_reason or "")
    assert (
        can_attempt_recovery(
            ep, recovery_timeout_seconds=60, now=t2 + timedelta(seconds=30)
        )
        is False
    )

    # After restarted timeout elapses, a new probe succeeds and closes the circuit
    t3 = t2 + timedelta(seconds=60)
    d2 = uuid.uuid4()
    assert (
        acquire_dispatch_slot(ep, delivery_id=d2, recovery_timeout_seconds=60, now=t3)
        == CircuitDispatchDecision.ALLOW_PROBE
    )
    record_endpoint_success(ep)
    assert ep.circuit_state == CircuitState.CLOSED.value
    assert ep.is_active is True
    assert ep.consecutive_failures == 0
    assert ep.circuit_opened_at is None
    assert ep.circuit_probe_delivery_id is None
    assert ep.disabled_reason is None


def test_manual_disable_never_auto_recovers() -> None:
    """Manually disabled endpoints stay blocked regardless of elapsed time."""
    ep = _make_endpoint()
    disable_endpoint_manually(ep, reason="Operator maintenance")
    assert ep.is_active is False
    assert ep.circuit_state == CircuitState.CLOSED.value
    assert ep.circuit_opened_at is None
    assert can_attempt_recovery(ep, recovery_timeout_seconds=1) is False
    assert (
        acquire_dispatch_slot(ep, delivery_id=uuid.uuid4(), recovery_timeout_seconds=1)
        == CircuitDispatchDecision.BLOCK_DISABLED
    )
