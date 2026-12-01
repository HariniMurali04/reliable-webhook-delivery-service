"""Cryptographic secret generation and encryption at rest for endpoint secrets."""

import secrets

from cryptography.fernet import Fernet, InvalidToken


def generate_webhook_secret() -> str:
    """Generate a cryptographically secure webhook signing secret."""
    return f"whsec_{secrets.token_urlsafe(32)}"


def build_secret_hint(raw_secret: str) -> str:
    """Return a masked preview showing only the last 4 characters."""
    suffix = raw_secret[-4:] if len(raw_secret) >= 4 else raw_secret
    return f"whsec_****{suffix}"


class SecretCipher:
    """Encrypts and decrypts webhook signing secrets using Fernet (AES + HMAC)."""

    def __init__(self, encryption_key: str) -> None:
        if not encryption_key or not encryption_key.strip():
            raise RuntimeError(
                "SECRET_ENCRYPTION_KEY must be set in environment to protect endpoint secrets."
            )
        try:
            self._fernet = Fernet(encryption_key.strip().encode("utf-8"))
        except Exception as exc:
            raise RuntimeError(
                "Invalid SECRET_ENCRYPTION_KEY format; expected Fernet key."
            ) from exc

    def encrypt(self, plaintext_secret: str) -> str:
        """Encrypt a plaintext webhook secret for database storage."""
        token = self._fernet.encrypt(plaintext_secret.encode("utf-8"))
        return token.decode("utf-8")

    def decrypt(self, encrypted_secret: str) -> str:
        """Decrypt a stored webhook secret for in-memory HMAC signing."""
        try:
            plaintext = self._fernet.decrypt(encrypted_secret.encode("utf-8"))
        except InvalidToken as exc:
            raise ValueError("Unable to decrypt stored webhook secret.") from exc
        return plaintext.decode("utf-8")
