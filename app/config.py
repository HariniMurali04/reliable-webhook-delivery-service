"""Application configuration loaded from environment variables."""

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed application settings sourced from environment and `.env`."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = Field(default="development")
    app_name: str = Field(default="Reliable Webhook Delivery Service")
    api_host: str = Field(default="127.0.0.1")
    api_port: int = Field(default=8000)
    log_level: str = Field(default="INFO")

    database_url: str = Field(
        default="postgresql+asyncpg://webhook_user:change_me_in_env@localhost:5432/webhook_service"
    )
    redis_url: str = Field(default="redis://localhost:6379/0")

    # SSRF security & secret encryption
    dev_mode: bool = Field(default=False)
    allow_insecure_http: bool = Field(default=True)
    ssrf_allow_private_networks: bool = Field(default=False)
    ssrf_allowed_hosts: str = Field(default="")
    secret_encryption_key: str = Field(default="")

    # Delivery & retry policy
    max_event_payload_bytes: int = Field(default=262_144, ge=1024)
    http_timeout_seconds: float = Field(default=10.0, gt=0)
    max_delivery_attempts: int = Field(default=6, ge=1)
    retry_schedule_seconds: str = Field(default="60,300,1800,7200,21600")
    retry_jitter_ratio: float = Field(default=0.2, ge=0.0, le=1.0)
    retry_after_max_seconds: int = Field(default=3600, ge=1)
    backoff_base_seconds: int = Field(default=60, ge=1)
    backoff_multiplier: float = Field(default=2.0, gt=1.0)
    backoff_max_seconds: int = Field(default=21600, ge=1)

    # Worker leases & scheduling
    worker_lease_ttl_seconds: int = Field(default=30, ge=1)
    lease_reaper_interval_seconds: int = Field(default=10, ge=1)
    retry_poll_interval_seconds: float = Field(default=1.0, gt=0)

    # Circuit breaker
    circuit_failure_threshold: int = Field(default=20, ge=1)
    circuit_recovery_timeout_seconds: int = Field(default=60, ge=1)

    # Sample receiver
    receiver_port: int = Field(default=8001)
    receiver_webhook_secret: str = Field(default="")
    receiver_timestamp_tolerance_seconds: int = Field(default=300, ge=1)

    # Dashboard security
    dashboard_username: str = Field(default="")
    dashboard_password: str = Field(default="")
    dashboard_csrf_secret: str = Field(default="")

    @property
    def ssrf_allowed_hosts_set(self) -> set[str]:
        """Return normalized set of explicitly allowlisted hostnames."""
        return {
            host.strip().lower()
            for host in self.ssrf_allowed_hosts.split(",")
            if host.strip()
        }

    @property
    def retry_schedule_list(self) -> list[float]:
        """Parse comma-separated retry schedule delays into a list of positive floats."""
        delays: list[float] = []
        for item in self.retry_schedule_seconds.split(","):
            stripped = item.strip()
            if not stripped:
                continue
            val = float(stripped)
            if val < 0:
                raise ValueError("Retry schedule delays must be non-negative.")
            delays.append(val)
        return delays


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
