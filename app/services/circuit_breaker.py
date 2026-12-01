"""Per-endpoint circuit breaker state management."""

import uuid
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from app.db.models import CircuitState, WebhookEndpoint

DEFAULT_CIRCUIT_FAILURE_THRESHOLD = 20
DEFAULT_CIRCUIT_RECOVERY_TIMEOUT_SECONDS = 60


class CircuitDispatchDecision(StrEnum):
    """Outcome of evaluating an endpoint's circuit breaker before HTTP dispatch."""

    ALLOW = "allow"
    ALLOW_PROBE = "allow_probe"
    DEFER_HALF_OPEN_BUSY = "defer_half_open_busy"
    BLOCK_CIRCUIT_OPEN = "block_circuit_open"
    BLOCK_DISABLED = "block_disabled"


def can_attempt_recovery(
    endpoint: WebhookEndpoint,
    *,
    recovery_timeout_seconds: int = DEFAULT_CIRCUIT_RECOVERY_TIMEOUT_SECONDS,
    now: datetime | None = None,
) -> bool:
    """Return True when an open circuit has passed its recovery cooldown timeout."""
    if endpoint.circuit_state != CircuitState.OPEN.value:
        return False
    if endpoint.circuit_opened_at is None:
        return False
    ref_now = now if now is not None else datetime.now(UTC)
    cooldown = timedelta(seconds=max(1, recovery_timeout_seconds))
    return ref_now >= (endpoint.circuit_opened_at + cooldown)


def acquire_dispatch_slot(
    endpoint: WebhookEndpoint,
    *,
    delivery_id: uuid.UUID,
    recovery_timeout_seconds: int = DEFAULT_CIRCUIT_RECOVERY_TIMEOUT_SECONDS,
    now: datetime | None = None,
    active_probe_in_flight: bool = False,
) -> CircuitDispatchDecision:
    """Evaluate circuit state (under row lock) and reserve the half-open probe slot."""
    ref_now = now if now is not None else datetime.now(UTC)

    if endpoint.circuit_state == CircuitState.CLOSED.value:
        if not endpoint.is_active:
            return CircuitDispatchDecision.BLOCK_DISABLED
        return CircuitDispatchDecision.ALLOW

    if endpoint.circuit_state == CircuitState.OPEN.value:
        if endpoint.circuit_opened_at is None:
            return CircuitDispatchDecision.BLOCK_DISABLED
        if not can_attempt_recovery(
            endpoint,
            recovery_timeout_seconds=recovery_timeout_seconds,
            now=ref_now,
        ):
            return CircuitDispatchDecision.BLOCK_CIRCUIT_OPEN

        endpoint.circuit_state = CircuitState.HALF_OPEN.value
        endpoint.circuit_probe_delivery_id = delivery_id
        return CircuitDispatchDecision.ALLOW_PROBE

    if endpoint.circuit_state == CircuitState.HALF_OPEN.value:
        if endpoint.circuit_probe_delivery_id == delivery_id:
            return CircuitDispatchDecision.ALLOW_PROBE
        if endpoint.circuit_probe_delivery_id is not None and active_probe_in_flight:
            return CircuitDispatchDecision.DEFER_HALF_OPEN_BUSY

        endpoint.circuit_probe_delivery_id = delivery_id
        return CircuitDispatchDecision.ALLOW_PROBE

    return CircuitDispatchDecision.BLOCK_DISABLED


def record_endpoint_success(endpoint: WebhookEndpoint) -> None:
    """Close circuit and reset consecutive failure tracking after a successful delivery."""
    endpoint.is_active = True
    endpoint.consecutive_failures = 0
    endpoint.circuit_state = CircuitState.CLOSED.value
    endpoint.circuit_opened_at = None
    endpoint.circuit_probe_delivery_id = None
    endpoint.disabled_reason = None


def reopen_circuit_on_probe_failure(
    endpoint: WebhookEndpoint,
    *,
    now: datetime | None = None,
    reason_detail: str | None = None,
) -> None:
    """Reopen a half-open circuit after a failed probe and restart the recovery timeout."""
    opened_at = now if now is not None else datetime.now(UTC)
    endpoint.consecutive_failures += 1
    summary = "Circuit breaker reopened after failed half-open probe"
    if reason_detail:
        summary = f"{summary}: {reason_detail}"

    endpoint.is_active = False
    endpoint.circuit_state = CircuitState.OPEN.value
    endpoint.circuit_opened_at = opened_at
    endpoint.circuit_probe_delivery_id = None
    endpoint.disabled_reason = summary[:255]


def record_endpoint_failure(
    endpoint: WebhookEndpoint,
    *,
    threshold: int = DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
    now: datetime | None = None,
    reason_detail: str | None = None,
) -> bool:
    """Increment failure count and open/reopen circuit when threshold is reached or half-open.

    Returns True if this failure opened or reopened the circuit breaker.
    """
    if threshold < 1:
        raise ValueError("threshold must be >= 1.")

    if endpoint.circuit_state == CircuitState.HALF_OPEN.value:
        reopen_circuit_on_probe_failure(
            endpoint,
            now=now,
            reason_detail=reason_detail,
        )
        return True

    endpoint.consecutive_failures += 1
    if endpoint.consecutive_failures < threshold:
        return False

    opened_at = now if now is not None else datetime.now(UTC)
    summary = f"Circuit breaker opened after {endpoint.consecutive_failures} consecutive failures"
    if reason_detail:
        summary = f"{summary}: {reason_detail}"

    endpoint.is_active = False
    endpoint.circuit_state = CircuitState.OPEN.value
    endpoint.circuit_opened_at = opened_at
    endpoint.circuit_probe_delivery_id = None
    endpoint.disabled_reason = summary[:255]
    return True


def reactivate_endpoint(endpoint: WebhookEndpoint) -> None:
    """Manually re-enable an endpoint and reset its circuit breaker state."""
    record_endpoint_success(endpoint)


def disable_endpoint_manually(
    endpoint: WebhookEndpoint,
    *,
    reason: str = "Manually disabled",
) -> None:
    """Manually disable an endpoint and clear automatic circuit recovery metadata."""
    endpoint.is_active = False
    endpoint.circuit_state = CircuitState.CLOSED.value
    endpoint.circuit_opened_at = None
    endpoint.circuit_probe_delivery_id = None
    endpoint.disabled_reason = reason[:255]
