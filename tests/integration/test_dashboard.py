"""Integration tests for the Jinja2 webhook delivery dashboard, CSRF, XSS, and auth."""

import base64
import re
import uuid

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.db.models import Delivery, DeliveryStatus, WebhookEndpoint
from worker.worker import WebhookWorker


def _make_session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


def _extract_csrf_token(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None, "Expected csrf_token hidden input in HTML form"
    return match.group(1)


@pytest.mark.asyncio
async def test_dashboard_overview_endpoints_deliveries_detail_and_replay(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    db_session: AsyncSession,
    redis_client: Redis,
) -> None:
    """Verify full dashboard flow: metrics, endpoints, status filter, details, and replay."""
    # Create an active endpoint (which will fail first, then succeed on replay)
    ep1_resp = await api_client.post(
        "/api/v1/endpoints",
        json={
            "name": "Primary Billing",
            "url": "https://93.184.216.34/billing",
            "subscribed_events": ["invoice.paid", "order.created"],
        },
    )
    assert ep1_resp.status_code == 201
    ep1_data = ep1_resp.json()
    ep1_secret = ep1_data["secret"]

    # Create a disabled endpoint
    ep2_resp = await api_client.post(
        "/api/v1/endpoints",
        json={
            "name": "Disabled Analytics",
            "url": "https://1.1.1.1/analytics",
            "subscribed_events": ["*"],
            "is_active": False,
        },
    )
    assert ep2_resp.status_code == 201
    ep2_id = ep2_resp.json()["id"]

    # Ingest two events: one will succeed, one will fail permanently (404)
    evt_ok = await api_client.post(
        "/events",
        json={
            "event_type": "order.created",
            "payload": {"order_id": 1001},
            "idempotency_key": "dash-ok",
        },
    )
    evt_fail = await api_client.post(
        "/events",
        json={
            "event_type": "invoice.paid",
            "payload": {"invoice_id": "inv-999"},
            "idempotency_key": "dash-fail",
        },
    )
    ok_delivery_id = evt_ok.json()["delivery_ids"][0]
    fail_delivery_id = evt_fail.json()["delivery_ids"][0]

    app = api_client._transport.app  # type: ignore[attr-defined]
    fail_mode = {"fail": True}

    def handler(request: httpx.Request) -> httpx.Response:
        if "order.created" in request.content.decode("utf-8"):
            return httpx.Response(200, text='{"ok":true}')
        if fail_mode["fail"]:
            return httpx.Response(404, text="endpoint missing")
        return httpx.Response(200, text='{"replayed":true}')

    worker = WebhookWorker(
        _make_session_factory(db_engine),
        redis_client,
        app.state.settings,
        transport=httpx.MockTransport(handler),
    )
    assert await worker.run_once(pop_timeout=1) == DeliveryStatus.SUCCEEDED.value
    assert await worker.run_once(pop_timeout=1) == DeliveryStatus.FAILED.value

    # 1. Overview page
    overview_resp = await api_client.get("/")
    assert overview_resp.status_code == 200
    assert "Dashboard Overview" in overview_resp.text
    assert ok_delivery_id in overview_resp.text
    assert fail_delivery_id in overview_resp.text

    # 2. Static CSS
    css_resp = await api_client.get("/static/styles.css")
    assert css_resp.status_code == 200

    # 3. Endpoints page: shows URL, events, failure count, NEVER exposes plaintext secret
    ep_page = await api_client.get("/dashboard/endpoints")
    assert ep_page.status_code == 200
    assert "Primary Billing" in ep_page.text
    assert "https://93.184.216.34/billing" in ep_page.text
    assert "invoice.paid, order.created" in ep_page.text
    assert ep1_secret not in ep_page.text
    assert ep1_data["secret_hint"] in ep_page.text

    csrf_token = _extract_csrf_token(ep_page.text)

    # Toggle disabled endpoint to enabled via dashboard form
    toggle_resp = await api_client.post(
        f"/dashboard/endpoints/{ep2_id}/toggle",
        data={"csrf_token": csrf_token, "enable": "true"},
        follow_redirects=True,
    )
    assert toggle_resp.status_code == 200
    assert "enabled." in toggle_resp.text
    db_ep2 = (
        await db_session.execute(
            select(WebhookEndpoint).where(WebhookEndpoint.id == uuid.UUID(ep2_id))
        )
    ).scalar_one()
    assert db_ep2.is_active is True

    # 4. Deliveries page & status filter
    all_deliv_page = await api_client.get("/dashboard/deliveries")
    assert all_deliv_page.status_code == 200
    assert ok_delivery_id in all_deliv_page.text
    assert fail_delivery_id in all_deliv_page.text

    failed_only = await api_client.get("/dashboard/deliveries?status=failed")
    assert failed_only.status_code == 200
    assert fail_delivery_id in failed_only.text
    assert ok_delivery_id not in failed_only.text

    succeeded_only = await api_client.get("/dashboard/deliveries?status=succeeded")
    assert succeeded_only.status_code == 200
    assert ok_delivery_id in succeeded_only.text
    assert fail_delivery_id not in succeeded_only.text

    # 5. Delivery detail page & Replay button
    detail_page = await api_client.get(f"/dashboard/deliveries/{fail_delivery_id}")
    assert detail_page.status_code == 200
    assert "endpoint missing" in detail_page.text
    assert "404" in detail_page.text
    assert "Replay Delivery" in detail_page.text

    fail_mode["fail"] = False
    detail_csrf = _extract_csrf_token(detail_page.text)
    replay_resp = await api_client.post(
        f"/dashboard/deliveries/{fail_delivery_id}/replay",
        data={"csrf_token": detail_csrf, "reason": "Fixed receiver route"},
        follow_redirects=True,
    )
    assert replay_resp.status_code == 200
    assert "Replay scheduled for delivery" in replay_resp.text

    # Worker completes the replayed delivery; detail page shows both attempts & replay audit
    assert await worker.run_once(pop_timeout=1) == DeliveryStatus.SUCCEEDED.value
    after_replay = await api_client.get(f"/dashboard/deliveries/{fail_delivery_id}")
    assert after_replay.status_code == 200
    assert "#1" in after_replay.text
    assert "#2" in after_replay.text
    assert "Fixed receiver route" in after_replay.text
    assert "dashboard" in after_replay.text
    assert "Replay Delivery" not in after_replay.text

    # Confirm DB state
    db_deliv = (
        await db_session.execute(
            select(Delivery).where(Delivery.id == uuid.UUID(fail_delivery_id))
        )
    ).scalar_one()
    assert db_deliv.status == DeliveryStatus.SUCCEEDED.value
    assert db_deliv.attempt_count == 2


@pytest.mark.asyncio
async def test_dashboard_dlq_bulk_replay_and_csrf_protection(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    redis_client: Redis,
) -> None:
    """Verify DLQ page bulk replay works and missing/invalid CSRF tokens return 403."""
    ep_resp = await api_client.post(
        "/api/v1/endpoints",
        json={
            "name": "DLQ Target",
            "url": "https://93.184.216.34/dlq-ui",
            "subscribed_events": ["dlq.ui"],
        },
    )
    ep_id = ep_resp.json()["id"]
    evt_resp = await api_client.post(
        "/events",
        json={"event_type": "dlq.ui", "payload": {"k": "v"}},
    )
    delivery_id = evt_resp.json()["delivery_ids"][0]

    app = api_client._transport.app  # type: ignore[attr-defined]
    worker = WebhookWorker(
        _make_session_factory(db_engine),
        redis_client,
        app.state.settings,
        transport=httpx.MockTransport(lambda req: httpx.Response(410, text="gone")),
    )
    assert await worker.run_once(pop_timeout=1) == DeliveryStatus.FAILED.value

    # Missing CSRF token -> 403 across all state-changing dashboard routes
    assert (
        await api_client.post(
            "/dashboard/endpoints/create",
            data={"name": "X", "url": "https://93.184.216.34/x"},
        )
    ).status_code == 403
    assert (
        await api_client.post(
            f"/dashboard/endpoints/{ep_id}/toggle",
            data={"enable": "false"},
        )
    ).status_code == 403
    assert (
        await api_client.post(f"/dashboard/endpoints/{ep_id}/delete")
    ).status_code == 403
    assert (
        await api_client.post(f"/dashboard/deliveries/{delivery_id}/replay")
    ).status_code == 403
    assert (await api_client.post("/dashboard/dlq/replay-batch")).status_code == 403

    # Valid CSRF token on DLQ bulk replay succeeds
    dlq_page = await api_client.get("/dashboard/dlq")
    assert dlq_page.status_code == 200
    assert delivery_id in dlq_page.text
    csrf_token = _extract_csrf_token(dlq_page.text)

    bulk_resp = await api_client.post(
        "/dashboard/dlq/replay-batch",
        data={"csrf_token": csrf_token, "reason": "DLQ bulk UI test"},
        follow_redirects=True,
    )
    assert bulk_resp.status_code == 200
    assert "Bulk replay complete: 1 replayed" in bulk_resp.text


@pytest.mark.asyncio
async def test_dashboard_escapes_untrusted_xss_content(
    api_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    redis_client: Redis,
) -> None:
    """Untrusted endpoint names and response bodies must be HTML-escaped by Jinja2."""
    xss_name = "<script>alert('xss-name')</script>"
    xss_body = "<img src=x onerror=alert('xss-body')>"

    ep_resp = await api_client.post(
        "/api/v1/endpoints",
        json={
            "name": xss_name,
            "url": "https://93.184.216.34/xss",
            "subscribed_events": ["xss.test"],
        },
    )
    assert ep_resp.status_code == 201
    evt_resp = await api_client.post(
        "/events",
        json={"event_type": "xss.test", "payload": {"note": "<b>bold</b>"}},
    )
    delivery_id = evt_resp.json()["delivery_ids"][0]

    app = api_client._transport.app  # type: ignore[attr-defined]
    worker = WebhookWorker(
        _make_session_factory(db_engine),
        redis_client,
        app.state.settings,
        transport=httpx.MockTransport(lambda req: httpx.Response(500, text=xss_body)),
    )
    await worker.run_once(pop_timeout=1)

    endpoints_html = (await api_client.get("/dashboard/endpoints")).text
    assert xss_name not in endpoints_html
    assert "&lt;script&gt;alert(&#39;xss-name&#39;)&lt;/script&gt;" in endpoints_html

    detail_html = (await api_client.get(f"/dashboard/deliveries/{delivery_id}")).text
    assert xss_body not in detail_html
    assert "&lt;img src=x onerror=alert(&#39;xss-body&#39;)&gt;" in detail_html


@pytest.mark.asyncio
async def test_dashboard_basic_auth_and_production_guard(
    api_client: httpx.AsyncClient,
) -> None:
    """Configured Basic Auth protects dashboard; production blocks unauthenticated access."""
    app = api_client._transport.app  # type: ignore[attr-defined]
    orig_env = app.state.settings.app_env
    orig_user = app.state.settings.dashboard_username
    orig_pass = app.state.settings.dashboard_password

    try:
        # Production without credentials -> 403
        app.state.settings.app_env = "production"
        app.state.settings.dashboard_username = ""
        app.state.settings.dashboard_password = ""
        assert (await api_client.get("/dashboard")).status_code == 403

        # Configured Basic Auth -> 401 without/wrong creds, 200 with valid creds
        app.state.settings.dashboard_username = "admin"
        app.state.settings.dashboard_password = "super-secret-dashboard-pw"
        assert (await api_client.get("/dashboard")).status_code == 401

        bad_creds = base64.b64encode(b"admin:wrong").decode("ascii")
        assert (
            await api_client.get(
                "/dashboard", headers={"Authorization": f"Basic {bad_creds}"}
            )
        ).status_code == 401

        good_creds = base64.b64encode(b"admin:super-secret-dashboard-pw").decode(
            "ascii"
        )
        ok_resp = await api_client.get(
            "/dashboard", headers={"Authorization": f"Basic {good_creds}"}
        )
        assert ok_resp.status_code == 200
        assert "Basic Auth Enabled" in ok_resp.text
    finally:
        app.state.settings.app_env = orig_env
        app.state.settings.dashboard_username = orig_user
        app.state.settings.dashboard_password = orig_pass
