"""Business logic for webhook endpoint CRUD, secret protection, and SSRF validation."""

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.db.models import WebhookEndpoint
from app.schemas.endpoint import EndpointCreate, EndpointUpdate
from app.security.secrets import SecretCipher, build_secret_hint, generate_webhook_secret
from app.security.ssrf import HostResolver, validate_webhook_url_async
from app.services.circuit_breaker import disable_endpoint_manually, reactivate_endpoint


class EndpointService:
    """Manages webhook endpoint persistence, secret encryption, and URL vetting."""

    def __init__(
        self,
        session: AsyncSession,
        cipher: SecretCipher,
        settings: Settings,
        resolver: HostResolver | None = None,
    ) -> None:
        self._session = session
        self._cipher = cipher
        self._settings = settings
        self._resolver = resolver

    async def _validate_url(self, url: str) -> None:
        await validate_webhook_url_async(
            url,
            dev_mode=self._settings.dev_mode or self._settings.ssrf_allow_private_networks,
            allow_insecure_http=self._settings.allow_insecure_http,
            allowed_hosts=self._settings.ssrf_allowed_hosts_set,
            resolver=self._resolver,
        )

    async def create_endpoint(
        self, payload: EndpointCreate
    ) -> tuple[WebhookEndpoint, str]:
        """Validate URL, generate encrypted signing secret, and persist endpoint."""
        await self._validate_url(payload.url)

        raw_secret = generate_webhook_secret()
        endpoint = WebhookEndpoint(
            name=payload.name,
            url=payload.url,
            encrypted_secret=self._cipher.encrypt(raw_secret),
            secret_hint=build_secret_hint(raw_secret),
            subscribed_events=payload.subscribed_events,
            is_active=payload.is_active,
        )
        self._session.add(endpoint)
        await self._session.commit()
        await self._session.refresh(endpoint)
        return endpoint, raw_secret

    async def list_endpoints(
        self, *, limit: int = 50, offset: int = 0
    ) -> tuple[list[WebhookEndpoint], int]:
        """Return paginated webhook endpoints and total count."""
        total_stmt = select(func.count()).select_from(WebhookEndpoint)
        total = int((await self._session.execute(total_stmt)).scalar_one())

        stmt = (
            select(WebhookEndpoint)
            .order_by(WebhookEndpoint.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        items = list((await self._session.execute(stmt)).scalars().all())
        return items, total

    async def get_endpoint(self, endpoint_id: uuid.UUID) -> WebhookEndpoint | None:
        """Fetch a single endpoint by UUID."""
        stmt = select(WebhookEndpoint).where(WebhookEndpoint.id == endpoint_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def update_endpoint(
        self, endpoint_id: uuid.UUID, payload: EndpointUpdate
    ) -> WebhookEndpoint | None:
        """Partially update an endpoint, re-validating URL if changed."""
        endpoint = await self.get_endpoint(endpoint_id)
        if endpoint is None:
            return None

        if payload.url is not None:
            await self._validate_url(payload.url)
            endpoint.url = payload.url

        if payload.name is not None:
            endpoint.name = payload.name

        if payload.subscribed_events is not None:
            endpoint.subscribed_events = payload.subscribed_events

        if payload.is_active is not None:
            if payload.is_active:
                reactivate_endpoint(endpoint)
            else:
                disable_endpoint_manually(endpoint)

        await self._session.commit()
        await self._session.refresh(endpoint)
        return endpoint

    async def delete_endpoint(self, endpoint_id: uuid.UUID) -> bool:
        """Delete an endpoint and cascade its deliveries/attempts."""
        endpoint = await self.get_endpoint(endpoint_id)
        if endpoint is None:
            return False
        await self._session.delete(endpoint)
        await self._session.commit()
        return True

    async def rotate_secret(
        self, endpoint_id: uuid.UUID
    ) -> tuple[WebhookEndpoint, str] | None:
        """Rotate an endpoint's signing secret and return the new plaintext secret once."""
        endpoint = await self.get_endpoint(endpoint_id)
        if endpoint is None:
            return None

        raw_secret = generate_webhook_secret()
        endpoint.encrypted_secret = self._cipher.encrypt(raw_secret)
        endpoint.secret_hint = build_secret_hint(raw_secret)
        await self._session.commit()
        await self._session.refresh(endpoint)
        return endpoint, raw_secret

    async def reset_circuit(self, endpoint_id: uuid.UUID) -> WebhookEndpoint | None:
        """Manually re-enable an endpoint and reset its circuit breaker to closed."""
        endpoint = await self.get_endpoint(endpoint_id)
        if endpoint is None:
            return None

        reactivate_endpoint(endpoint)
        await self._session.commit()
        await self._session.refresh(endpoint)
        return endpoint
