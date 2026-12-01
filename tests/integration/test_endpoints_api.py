"""Integration tests for Webhook Endpoint CRUD API, secret protection, and SSRF enforcement."""

import ipaddress
import uuid

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.db.models import WebhookEndpoint
from app.security.secrets import SecretCipher


@pytest.mark.asyncio
async def test_create_list_get_update_delete_endpoint_lifecycle(
    api_client: httpx.AsyncClient,
    db_session: AsyncSession,
) -> None:
    """Verify full endpoint CRUD lifecycle and one-time secret protection."""
    create_resp = await api_client.post(
        "/api/v1/endpoints",
        json={
            "name": "Orders Webhook",
            "url": "https://93.184.216.34/webhooks/orders",
            "subscribed_events": ["order.created", "order.paid"],
            "is_active": True,
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    endpoint_id = created["id"]
    raw_secret = created["secret"]

    assert raw_secret.startswith("whsec_")
    assert created["secret_hint"].endswith(raw_secret[-4:])
    assert created["name"] == "Orders Webhook"
    assert created["subscribed_events"] == ["order.created", "order.paid"]
    assert created["is_active"] is True
    assert created["circuit_state"] == "closed"

    # Verify secret is NOT stored in plaintext in PostgreSQL, and decrypts cleanly
    stmt = select(WebhookEndpoint).where(WebhookEndpoint.id == uuid.UUID(endpoint_id))
    db_endpoint = (await db_session.execute(stmt)).scalar_one()
    assert db_endpoint.encrypted_secret != raw_secret
    assert raw_secret not in db_endpoint.encrypted_secret

    settings = Settings()
    # Use the active app cipher via Settings when configured in .env
    if settings.secret_encryption_key:
        cipher = SecretCipher(settings.secret_encryption_key)
        assert cipher.decrypt(db_endpoint.encrypted_secret) == raw_secret

    # List endpoints must NEVER expose plaintext secret
    list_resp = await api_client.get("/api/v1/endpoints")
    assert list_resp.status_code == 200
    list_data = list_resp.json()
    assert list_data["total"] == 1
    assert "secret" not in list_data["items"][0]
    assert "encrypted_secret" not in list_data["items"][0]
    assert list_data["items"][0]["secret_hint"] == created["secret_hint"]

    # Retrieve single endpoint must NEVER expose plaintext secret
    get_resp = await api_client.get(f"/api/v1/endpoints/{endpoint_id}")
    assert get_resp.status_code == 200
    fetched = get_resp.json()
    assert "secret" not in fetched
    assert "encrypted_secret" not in fetched
    assert fetched["url"] == "https://93.184.216.34/webhooks/orders"

    # Update endpoint
    patch_resp = await api_client.patch(
        f"/api/v1/endpoints/{endpoint_id}",
        json={
            "name": "Orders Webhook v2",
            "url": "https://1.1.1.1/webhooks/v2",
            "subscribed_events": ["*"],
            "is_active": False,
        },
    )
    assert patch_resp.status_code == 200
    updated = patch_resp.json()
    assert "secret" not in updated
    assert updated["name"] == "Orders Webhook v2"
    assert updated["url"] == "https://1.1.1.1/webhooks/v2"
    assert updated["subscribed_events"] == ["*"]
    assert updated["is_active"] is False

    # Rotate secret returns a new plaintext secret once
    rotate_resp = await api_client.post(f"/api/v1/endpoints/{endpoint_id}/rotate-secret")
    assert rotate_resp.status_code == 200
    rotated = rotate_resp.json()
    assert rotated["secret"].startswith("whsec_")
    assert rotated["secret"] != raw_secret
    assert rotated["secret_hint"].endswith(rotated["secret"][-4:])

    # Delete endpoint
    delete_resp = await api_client.delete(f"/api/v1/endpoints/{endpoint_id}")
    assert delete_resp.status_code == 204

    missing_resp = await api_client.get(f"/api/v1/endpoints/{endpoint_id}")
    assert missing_resp.status_code == 404


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "unsafe_url",
    [
        "http://localhost:8001/webhook",
        "http://127.0.0.1:8001/webhook",
        "http://10.0.0.1/internal",
        "http://192.168.1.10/internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8001/webhook",
        "http://[fd00::1]/webhook",
        "ftp://93.184.216.34/file",
        "https://user:pass@93.184.216.34/hook",
    ],
)
async def test_api_rejects_ssrf_urls_on_create(
    api_client: httpx.AsyncClient,
    unsafe_url: str,
) -> None:
    """Endpoint registration must reject SSRF targets with 422."""
    resp = await api_client.post(
        "/api/v1/endpoints",
        json={"name": "Unsafe", "url": unsafe_url},
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_api_rejects_ssrf_url_on_update(api_client: httpx.AsyncClient) -> None:
    """Updating an endpoint URL to an SSRF target must fail with 422."""
    create_resp = await api_client.post(
        "/api/v1/endpoints",
        json={"name": "Safe Endpoint", "url": "https://93.184.216.34/hook"},
    )
    assert create_resp.status_code == 201
    endpoint_id = create_resp.json()["id"]

    patch_resp = await api_client.patch(
        f"/api/v1/endpoints/{endpoint_id}",
        json={"url": "http://169.254.169.254/latest/meta-data/"},
    )
    assert patch_resp.status_code == 422

    # Confirm original URL remained intact
    get_resp = await api_client.get(f"/api/v1/endpoints/{endpoint_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["url"] == "https://93.184.216.34/hook"


@pytest.mark.asyncio
async def test_api_dev_mode_allows_local_receiver_while_blocking_metadata(
    api_client: httpx.AsyncClient,
) -> None:
    """When DEV_MODE=true, local endpoints are allowed but metadata IPs stay blocked."""
    app = api_client._transport.app  # type: ignore[attr-defined]
    original_dev_mode = app.state.settings.dev_mode

    async def local_resolver(hostname: str, port: int):
        return [ipaddress.ip_address("127.0.0.1")]

    app.state.settings.dev_mode = True
    app.state.host_resolver = local_resolver
    try:
        ok_resp = await api_client.post(
            "/api/v1/endpoints",
            json={"name": "Local Receiver", "url": "http://localhost:8001/webhook"},
        )
        assert ok_resp.status_code == 201

        blocked_resp = await api_client.post(
            "/api/v1/endpoints",
            json={
                "name": "Metadata",
                "url": "http://169.254.169.254/latest/meta-data/",
            },
        )
        assert blocked_resp.status_code == 422
    finally:
        app.state.settings.dev_mode = original_dev_mode
        if hasattr(app.state, "host_resolver"):
            delattr(app.state, "host_resolver")


@pytest.mark.asyncio
async def test_get_update_delete_nonexistent_endpoint_returns_404(
    api_client: httpx.AsyncClient,
) -> None:
    """Unknown endpoint UUIDs should return 404 across GET, PATCH, and DELETE."""
    missing_id = str(uuid.uuid4())
    assert (await api_client.get(f"/api/v1/endpoints/{missing_id}")).status_code == 404
    assert (
        await api_client.patch(
            f"/api/v1/endpoints/{missing_id}",
            json={"name": "Missing"},
        )
    ).status_code == 404
    assert (await api_client.delete(f"/api/v1/endpoints/{missing_id}")).status_code == 404
