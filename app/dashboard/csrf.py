"""HMAC-signed double-submit CSRF token generation and constant-time verification."""

import hashlib
import hmac
import secrets

CSRF_COOKIE_NAME = "webhook_csrf"


def generate_csrf_token(secret: str) -> str:
    """Create a fresh signed CSRF token `<nonce>.<hmac_sha256>`."""
    nonce = secrets.token_urlsafe(24)
    sig = hmac.new(
        secret.encode("utf-8"),
        nonce.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{nonce}.{sig}"


def is_valid_csrf_token(secret: str, token: str | None) -> bool:
    """Check whether a single CSRF token has a valid HMAC signature."""
    if not token or "." not in token:
        return False
    nonce, sig = token.rsplit(".", 1)
    if not nonce or len(sig) != 64:
        return False
    expected = hmac.new(
        secret.encode("utf-8"),
        nonce.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, sig)


def verify_csrf_submission(
    secret: str,
    *,
    cookie_token: str | None,
    form_token: str | None,
) -> bool:
    """Verify double-submit cookie & form CSRF tokens match and are authentically signed."""
    if not cookie_token or not form_token:
        return False
    if not hmac.compare_digest(cookie_token, form_token):
        return False
    return is_valid_csrf_token(secret, form_token)
