"""Unit tests for endpoint secret generation and Fernet encryption at rest."""

import pytest
from cryptography.fernet import Fernet

from app.security.secrets import (
    SecretCipher,
    build_secret_hint,
    generate_webhook_secret,
)


def test_generate_webhook_secret_is_unique_and_prefixed() -> None:
    """Generated secrets should have the expected prefix, length, and uniqueness."""
    s1 = generate_webhook_secret()
    s2 = generate_webhook_secret()
    assert s1.startswith("whsec_")
    assert len(s1) >= 40
    assert s1 != s2


def test_build_secret_hint_masks_prefix() -> None:
    """Secret hint should only reveal the final 4 characters."""
    hint = build_secret_hint("whsec_abcdefghijklmnopqrstuvwxyz1234")
    assert hint == "whsec_****1234"


def test_secret_cipher_round_trip_and_wrong_key() -> None:
    """Secrets should encrypt/decrypt cleanly and reject wrong encryption keys."""
    key1 = Fernet.generate_key().decode("utf-8")
    key2 = Fernet.generate_key().decode("utf-8")
    cipher1 = SecretCipher(key1)
    cipher2 = SecretCipher(key2)

    raw = generate_webhook_secret()
    encrypted = cipher1.encrypt(raw)
    assert encrypted != raw
    assert raw not in encrypted
    assert cipher1.decrypt(encrypted) == raw

    with pytest.raises(ValueError, match="Unable to decrypt"):
        cipher2.decrypt(encrypted)


def test_secret_cipher_requires_valid_key() -> None:
    """Missing or malformed encryption keys must fail loudly."""
    with pytest.raises(RuntimeError, match="SECRET_ENCRYPTION_KEY"):
        SecretCipher("")
    with pytest.raises(RuntimeError, match="Invalid SECRET_ENCRYPTION_KEY"):
        SecretCipher("not-a-valid-fernet-key")
