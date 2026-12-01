"""Unit tests for double-submit HMAC-signed CSRF tokens."""

from app.dashboard.csrf import (
    generate_csrf_token,
    is_valid_csrf_token,
    verify_csrf_submission,
)


def test_csrf_token_generation_and_verification() -> None:
    """Valid matching cookie and form CSRF tokens verify cleanly."""
    secret = "test-csrf-secret-key"
    token = generate_csrf_token(secret)
    assert is_valid_csrf_token(secret, token) is True
    assert (
        verify_csrf_submission(secret, cookie_token=token, form_token=token)
        is True
    )


def test_csrf_rejects_missing_mismatched_tampered_or_wrong_secret() -> None:
    """Missing, mismatched, tampered, or cross-secret tokens must fail."""
    secret = "test-csrf-secret-key"
    token_a = generate_csrf_token(secret)
    token_b = generate_csrf_token(secret)

    assert verify_csrf_submission(secret, cookie_token=None, form_token=token_a) is False
    assert verify_csrf_submission(secret, cookie_token=token_a, form_token=None) is False
    assert (
        verify_csrf_submission(secret, cookie_token=token_a, form_token=token_b)
        is False
    )
    assert (
        verify_csrf_submission(
            secret,
            cookie_token=token_a,
            form_token=token_a[:-4] + "0000",
        )
        is False
    )
    assert (
        verify_csrf_submission("other-secret", cookie_token=token_a, form_token=token_a)
        is False
    )
