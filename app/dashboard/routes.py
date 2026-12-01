"""Server-rendered Jinja2 observability dashboard routes with CSRF and optional Basic Auth."""

import json
import secrets
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from fastapi import (
    APIRouter,
    Depends,
    Form,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates
from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.dashboard.csrf import (
    CSRF_COOKIE_NAME,
    generate_csrf_token,
    is_valid_csrf_token,
    verify_csrf_submission,
)
from app.db.models import Delivery, DeliveryStatus, Event, WebhookEndpoint
from app.db.session import get_db_session
from app.schemas.endpoint import EndpointCreate, EndpointUpdate
from app.security.secrets import SecretCipher
from app.security.ssrf import HostResolver, SSRFValidationError
from app.services.delivery_service import DeliveryService, ReplayConflictError
from app.services.endpoint_service import EndpointService

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
templates.env.autoescape = True

basic_security = HTTPBasic(auto_error=False)
router = APIRouter(tags=["dashboard"])

STATUS_FILTER_OPTIONS: tuple[str, ...] = (
    DeliveryStatus.PENDING.value,
    DeliveryStatus.IN_PROGRESS.value,
    DeliveryStatus.SUCCEEDED.value,
    DeliveryStatus.RETRYING.value,
    DeliveryStatus.FAILED.value,
    DeliveryStatus.DEAD_LETTER.value,
)


def _is_auth_configured(settings: Settings) -> bool:
    has_user = bool(settings.dashboard_username.strip())
    has_pass = bool(settings.dashboard_password)
    if has_user != has_pass:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Dashboard authentication is partially configured.",
        )
    return has_user and has_pass


async def require_dashboard_access(
    request: Request,
    credentials: HTTPBasicCredentials | None = Depends(basic_security),
) -> bool:
    """Enforce HTTP Basic Auth when configured (and disallow unauthenticated prod)."""
    settings: Settings = request.app.state.settings
    if not _is_auth_configured(settings):
        if settings.app_env.lower() == "production":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Dashboard authentication must be configured in production.",
            )
        return False

    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Basic"},
        )

    user_ok = secrets.compare_digest(credentials.username, settings.dashboard_username)
    pass_ok = secrets.compare_digest(credentials.password, settings.dashboard_password)
    if not (user_ok and pass_ok):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid dashboard credentials.",
            headers={"WWW-Authenticate": "Basic"},
        )
    return True


def _get_csrf_secret(request: Request) -> str:
    return str(request.app.state.csrf_secret)


def _prepare_csrf(request: Request) -> tuple[str, bool]:
    secret = _get_csrf_secret(request)
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
    if cookie_token is not None and is_valid_csrf_token(secret, cookie_token):
        return cookie_token, False
    return generate_csrf_token(secret), True


def _verify_csrf(request: Request, form_token: str | None) -> None:
    secret = _get_csrf_secret(request)
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
    if not verify_csrf_submission(
        secret, cookie_token=cookie_token, form_token=form_token
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token.",
        )


def _render_with_csrf(
    request: Request,
    template_name: str,
    context: dict[str, Any],
    *,
    auth_enabled: bool,
) -> Response:
    csrf_token, should_set = _prepare_csrf(request)
    full_context = {
        **context,
        "csrf_token": csrf_token,
        "auth_enabled": auth_enabled,
        "flash_msg": request.query_params.get("msg"),
        "flash_error": request.query_params.get("error"),
    }
    response = templates.TemplateResponse(request, template_name, full_context)
    if should_set:
        response.set_cookie(
            key=CSRF_COOKIE_NAME,
            value=csrf_token,
            httponly=True,
            secure=(request.url.scheme == "https"),
            samesite="lax",
            path="/",
        )
    return response


def _redirect_with_flash(
    path: str, *, msg: str | None = None, error: str | None = None
) -> RedirectResponse:
    params: dict[str, str] = {}
    if msg:
        params["msg"] = msg
    if error:
        params["error"] = error
    target = f"{path}?{urlencode(params)}" if params else path
    return RedirectResponse(url=target, status_code=status.HTTP_303_SEE_OTHER)


def _get_endpoint_service(request: Request, session: AsyncSession) -> EndpointService:
    settings: Settings = request.app.state.settings
    cipher: SecretCipher = request.app.state.secret_cipher
    resolver: HostResolver | None = getattr(request.app.state, "host_resolver", None)
    return EndpointService(
        session=session, cipher=cipher, settings=settings, resolver=resolver
    )


def _get_delivery_service(request: Request, session: AsyncSession) -> DeliveryService:
    settings: Settings = request.app.state.settings
    redis_client: Redis = request.app.state.redis
    return DeliveryService(
        session=session, redis_client=redis_client, settings=settings
    )


@router.get("/", response_class=HTMLResponse)
@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard_overview(
    request: Request,
    auth_enabled: bool = Depends(require_dashboard_access),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Render overview metrics and recent webhook deliveries."""
    total_endpoints = int(
        (
            await session.execute(select(func.count()).select_from(WebhookEndpoint))
        ).scalar_one()
    )
    enabled_endpoints = int(
        (
            await session.execute(
                select(func.count())
                .select_from(WebhookEndpoint)
                .where(WebhookEndpoint.is_active.is_(True))
            )
        ).scalar_one()
    )
    total_events = int(
        (await session.execute(select(func.count()).select_from(Event))).scalar_one()
    )

    status_counts_rows = (
        await session.execute(
            select(Delivery.status, func.count()).group_by(Delivery.status)
        )
    ).all()
    counts_by_status = {row[0]: int(row[1]) for row in status_counts_rows}

    metrics = {
        "total_endpoints": total_endpoints,
        "enabled_endpoints": enabled_endpoints,
        "disabled_endpoints": total_endpoints - enabled_endpoints,
        "total_events": total_events,
        "succeeded_deliveries": counts_by_status.get(
            DeliveryStatus.SUCCEEDED.value, 0
        ),
        "retrying_deliveries": counts_by_status.get(
            DeliveryStatus.RETRYING.value, 0
        ),
        "failed_deliveries": counts_by_status.get(DeliveryStatus.FAILED.value, 0)
        + counts_by_status.get(DeliveryStatus.DEAD_LETTER.value, 0),
    }

    delivery_service = _get_delivery_service(request, session)
    recent_deliveries, _ = await delivery_service.list_deliveries(limit=10, offset=0)

    return _render_with_csrf(
        request,
        "overview.html",
        {
            "title": "Overview — Webhook Dashboard",
            "active_tab": "overview",
            "metrics": metrics,
            "recent_deliveries": recent_deliveries,
        },
        auth_enabled=auth_enabled,
    )


@router.get("/dashboard/endpoints", response_class=HTMLResponse)
async def dashboard_endpoints(
    request: Request,
    auth_enabled: bool = Depends(require_dashboard_access),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Render registered endpoints (without plaintext secrets) and management controls."""
    service = _get_endpoint_service(request, session)
    endpoints, _ = await service.list_endpoints(limit=200, offset=0)
    return _render_with_csrf(
        request,
        "endpoints.html",
        {
            "title": "Endpoints — Webhook Dashboard",
            "active_tab": "endpoints",
            "endpoints": endpoints,
        },
        auth_enabled=auth_enabled,
    )


@router.post("/dashboard/endpoints/create")
async def dashboard_create_endpoint(
    request: Request,
    name: str = Form(...),
    url: str = Form(...),
    subscribed_events: str = Form(default="*"),
    csrf_token: str | None = Form(default=None),
    _: bool = Depends(require_dashboard_access),
    session: AsyncSession = Depends(get_db_session),
) -> RedirectResponse:
    """Create a webhook endpoint via dashboard form (never exposes secret in URL)."""
    _verify_csrf(request, csrf_token)
    events = [item.strip() for item in subscribed_events.split(",") if item.strip()] or [
        "*"
    ]
    service = _get_endpoint_service(request, session)
    try:
        payload = EndpointCreate(name=name, url=url, subscribed_events=events)
        endpoint, _ = await service.create_endpoint(payload)
    except (SSRFValidationError, ValueError) as exc:
        return _redirect_with_flash("/dashboard/endpoints", error=str(exc))

    return _redirect_with_flash(
        "/dashboard/endpoints",
        msg=f"Endpoint '{endpoint.name}' created ({endpoint.secret_hint}).",
    )


@router.post("/dashboard/endpoints/{endpoint_id}/toggle")
async def dashboard_toggle_endpoint(
    request: Request,
    endpoint_id: uuid.UUID,
    enable: str = Form(...),
    csrf_token: str | None = Form(default=None),
    _: bool = Depends(require_dashboard_access),
    session: AsyncSession = Depends(get_db_session),
) -> RedirectResponse:
    """Enable or disable a webhook endpoint from the dashboard."""
    _verify_csrf(request, csrf_token)
    target_active = enable.strip().lower() == "true"
    service = _get_endpoint_service(request, session)
    endpoint = await service.update_endpoint(
        endpoint_id, EndpointUpdate(is_active=target_active)
    )
    if endpoint is None:
        return _redirect_with_flash(
            "/dashboard/endpoints", error="Endpoint not found."
        )
    verb = "enabled" if target_active else "disabled"
    return _redirect_with_flash(
        "/dashboard/endpoints",
        msg=f"Endpoint '{endpoint.name}' {verb}.",
    )


@router.post("/dashboard/endpoints/{endpoint_id}/delete")
async def dashboard_delete_endpoint(
    request: Request,
    endpoint_id: uuid.UUID,
    csrf_token: str | None = Form(default=None),
    _: bool = Depends(require_dashboard_access),
    session: AsyncSession = Depends(get_db_session),
) -> RedirectResponse:
    """Delete a webhook endpoint from the dashboard."""
    _verify_csrf(request, csrf_token)
    service = _get_endpoint_service(request, session)
    deleted = await service.delete_endpoint(endpoint_id)
    if not deleted:
        return _redirect_with_flash(
            "/dashboard/endpoints", error="Endpoint not found."
        )
    return _redirect_with_flash("/dashboard/endpoints", msg="Endpoint deleted.")


@router.get("/dashboard/deliveries", response_class=HTMLResponse)
async def dashboard_deliveries(
    request: Request,
    status_filter: str | None = Query(default=None, alias="status"),
    auth_enabled: bool = Depends(require_dashboard_access),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Render deliveries table with optional status filter."""
    cleaned_status = status_filter.strip() if status_filter else None
    if cleaned_status and cleaned_status not in STATUS_FILTER_OPTIONS:
        cleaned_status = None

    service = _get_delivery_service(request, session)
    deliveries, _ = await service.list_deliveries(
        status_filter=cleaned_status,
        limit=100,
        offset=0,
    )
    return _render_with_csrf(
        request,
        "deliveries.html",
        {
            "title": "Deliveries — Webhook Dashboard",
            "active_tab": "deliveries",
            "deliveries": deliveries,
            "selected_status": cleaned_status,
            "status_options": STATUS_FILTER_OPTIONS,
        },
        auth_enabled=auth_enabled,
    )


@router.get("/dashboard/deliveries/{delivery_id}", response_class=HTMLResponse)
async def dashboard_delivery_detail(
    request: Request,
    delivery_id: uuid.UUID,
    auth_enabled: bool = Depends(require_dashboard_access),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Render full delivery detail including payload, attempts, and replay controls."""
    service = _get_delivery_service(request, session)
    detail = await service.get_delivery_detail(delivery_id)
    if detail is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Delivery not found.",
        )

    pretty_payload = json.dumps(detail.event_payload, indent=2, ensure_ascii=False)
    return _render_with_csrf(
        request,
        "delivery_detail.html",
        {
            "title": f"Delivery {delivery_id} — Webhook Dashboard",
            "active_tab": "deliveries",
            "delivery": detail,
            "pretty_payload": pretty_payload,
        },
        auth_enabled=auth_enabled,
    )


@router.post("/dashboard/deliveries/{delivery_id}/replay")
async def dashboard_replay_delivery(
    request: Request,
    delivery_id: uuid.UUID,
    reason: str = Form(default="Manual replay from dashboard"),
    next_url: str = Form(default=""),
    csrf_token: str | None = Form(default=None),
    _: bool = Depends(require_dashboard_access),
    session: AsyncSession = Depends(get_db_session),
) -> RedirectResponse:
    """Replay a failed delivery from the dashboard and redirect with status banner."""
    _verify_csrf(request, csrf_token)
    redirect_base = (
        "/dashboard/dlq"
        if next_url == "/dashboard/dlq"
        else f"/dashboard/deliveries/{delivery_id}"
    )

    service = _get_delivery_service(request, session)
    try:
        result = await service.replay_delivery(
            delivery_id,
            reason=reason.strip() or "Manual replay from dashboard",
            triggered_by="dashboard",
        )
    except ReplayConflictError as exc:
        return _redirect_with_flash(redirect_base, error=str(exc))

    if result is None:
        return _redirect_with_flash("/dashboard/deliveries", error="Delivery not found.")

    queue_note = "queued to Redis ready queue" if result.queued else "saved to outbox"
    return _redirect_with_flash(
        redirect_base,
        msg=(
            f"Replay scheduled for delivery {result.delivery_id} "
            f"(new max attempts: {result.new_max_attempts}, {queue_note})."
        ),
    )


@router.get("/dashboard/dlq", response_class=HTMLResponse)
async def dashboard_dlq(
    request: Request,
    auth_enabled: bool = Depends(require_dashboard_access),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    """Render dead-letter queue deliveries with single and bulk replay actions."""
    service = _get_delivery_service(request, session)
    deliveries, total = await service.list_dlq(limit=100, offset=0)
    return _render_with_csrf(
        request,
        "dlq.html",
        {
            "title": "Dead-Letter Queue — Webhook Dashboard",
            "active_tab": "dlq",
            "deliveries": deliveries,
            "total": total,
        },
        auth_enabled=auth_enabled,
    )


@router.post("/dashboard/dlq/replay-batch")
async def dashboard_dlq_bulk_replay(
    request: Request,
    reason: str = Form(default="Bulk replay from dashboard"),
    csrf_token: str | None = Form(default=None),
    _: bool = Depends(require_dashboard_access),
    session: AsyncSession = Depends(get_db_session),
) -> RedirectResponse:
    """Replay all eligible failed deliveries from the DLQ page."""
    _verify_csrf(request, csrf_token)
    service = _get_delivery_service(request, session)
    result = await service.replay_bulk(
        reason=reason.strip() or "Bulk replay from dashboard",
        triggered_by="dashboard",
    )
    return _redirect_with_flash(
        "/dashboard/dlq",
        msg=(
            f"Bulk replay complete: {result.replayed_count} replayed, "
            f"{result.skipped_disabled_count} skipped (disabled endpoint)."
        ),
    )
