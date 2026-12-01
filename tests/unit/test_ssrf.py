"""Unit tests for strict SSRF URL validation, DNS rebinding, redirects, and DEV_MODE."""

import ipaddress

import httpx
import pytest

from app.security.ssrf import (
    SSRFRedirectError,
    SSRFValidationError,
    _build_pinned_url,
    send_ssrf_safe_request,
    validate_webhook_url_async,
)


def _static_resolver(ips: list[str]):
    """Build a deterministic async DNS resolver returning the given IP strings."""

    async def _resolve(hostname: str, port: int):
        return [ipaddress.ip_address(ip) for ip in ips]

    return _resolve


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "http://localhost/webhook",
        "https://LOCALHOST:8443/webhook",
        "http://localhost.localdomain/webhook",
        "http://api.localhost/webhook",
        "http://ip6-localhost/webhook",
        "http://ip6-loopback/webhook",
        "http://service.internal/webhook",
        "http://printer.local/webhook",
        "http://127.0.0.1/webhook",
        "http://127.0.1.1:8080/webhook",
        "http://127.1/webhook",
        "http://2130706433/webhook",
        "http://0x7f000001/webhook",
        "http://0177.0.0.1/webhook",
        "http://0.0.0.0/webhook",
        "http://[::1]/webhook",
        "http://[::]/webhook",
        "http://[::ffff:127.0.0.1]/webhook",
    ],
)
async def test_rejects_localhost_and_loopback_aliases(url: str) -> None:
    """Localhost hostnames, aliases, and encoded loopback IPs must be rejected."""
    with pytest.raises(SSRFValidationError):
        await validate_webhook_url_async(url, dev_mode=False)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "https://10.0.0.1/hook",
        "https://10.255.255.254/hook",
        "https://172.16.0.1/hook",
        "https://172.31.255.1/hook",
        "https://192.168.0.1/hook",
        "https://192.168.1.100:8443/hook",
        "https://100.64.0.1/hook",
        "https://224.0.0.1/hook",
        "https://240.0.0.1/hook",
    ],
)
async def test_rejects_private_cgnat_multicast_and_reserved_ipv4(url: str) -> None:
    """Private, CGNAT, multicast, and reserved IPv4 addresses must be rejected."""
    with pytest.raises(SSRFValidationError):
        await validate_webhook_url_async(url, dev_mode=False)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "https://[fc00::1]/hook",
        "https://[fd12:3456:789a::1]/hook",
        "https://[fe80::1]/hook",
        "https://[ff02::1]/hook",
        "https://[::ffff:10.0.0.1]/hook",
        "https://[::ffff:192.168.1.5]/hook",
    ],
)
async def test_rejects_private_and_link_local_ipv6(url: str) -> None:
    """Private, link-local, multicast, and IPv4-mapped private IPv6 must be rejected."""
    with pytest.raises(SSRFValidationError):
        await validate_webhook_url_async(url, dev_mode=False)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.170.2/v2/credentials",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://metadata.goog/computeMetadata/v1/",
        "https://metadata/computeMetadata/v1/",
    ],
)
async def test_rejects_cloud_metadata_endpoints_even_in_dev_mode(url: str) -> None:
    """Cloud metadata targets must always be blocked regardless of DEV_MODE."""
    with pytest.raises(SSRFValidationError):
        await validate_webhook_url_async(url, dev_mode=False)
    with pytest.raises(SSRFValidationError):
        await validate_webhook_url_async(url, dev_mode=True)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "https://93.184.216.34/webhook",
        "http://1.1.1.1/webhook",
        "https://8.8.8.8:8443/events",
        "https://[2606:2800:220:1:248:1893:25c8:1946]/webhook",
    ],
)
async def test_allows_public_ip_addresses(url: str) -> None:
    """Globally routable public IPv4 and IPv6 addresses should be permitted."""
    dest = await validate_webhook_url_async(url, dev_mode=False)
    assert dest.url == url
    assert len(dest.resolved_ips) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "",
        "   ",
        "not-a-url",
        "https://",
        "https:///path",
        "https://user:pass@93.184.216.34/hook",
        "https://user@93.184.216.34/hook",
        "https://93.184.216.34:99999/hook",
        "https://93.184.216.34/hook with spaces",
    ],
)
async def test_rejects_invalid_and_credentialed_urls(url: str) -> None:
    """Malformed URLs, invalid ports, whitespace, and embedded credentials must fail."""
    with pytest.raises(SSRFValidationError):
        await validate_webhook_url_async(url, dev_mode=False)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "ftp://93.184.216.34/file",
        "file:///etc/passwd",
        "gopher://93.184.216.34:70/",
        "javascript:alert(1)",
        "data:text/plain,hello",
        "ws://93.184.216.34/socket",
        "wss://93.184.216.34/socket",
    ],
)
async def test_rejects_unsupported_protocols(url: str) -> None:
    """Only HTTP and HTTPS protocols may be accepted."""
    with pytest.raises(SSRFValidationError, match="Unsupported URL scheme"):
        await validate_webhook_url_async(url, dev_mode=False)


@pytest.mark.asyncio
async def test_dns_resolution_blocks_hostname_resolving_to_private_or_mixed_ips() -> None:
    """Hostnames resolving to any private/loopback IP must be rejected."""
    with pytest.raises(SSRFValidationError):
        await validate_webhook_url_async(
            "https://rebind.example.com/hook",
            dev_mode=False,
            resolver=_static_resolver(["127.0.0.1"]),
        )

    with pytest.raises(SSRFValidationError):
        await validate_webhook_url_async(
            "https://mixed.example.com/hook",
            dev_mode=False,
            resolver=_static_resolver(["93.184.216.34", "10.0.0.5"]),
        )


@pytest.mark.asyncio
async def test_dns_rebinding_blocked_at_connection_time_and_url_is_ip_pinned() -> None:
    """Even if DNS changes after registration, send_ssrf_safe_request blocks before sending."""
    calls = 0

    async def rebinding_resolver(hostname: str, port: int):
        nonlocal calls
        calls += 1
        if calls == 1:
            return [ipaddress.ip_address("93.184.216.34")]
        return [ipaddress.ip_address("127.0.0.1")]

    # First validation succeeds (registration time)
    dest = await validate_webhook_url_async(
        "https://attacker.example.com/webhook",
        dev_mode=False,
        resolver=rebinding_resolver,
    )
    pinned_url, host_header = _build_pinned_url(dest)
    assert pinned_url == "https://93.184.216.34/webhook"
    assert host_header == "attacker.example.com"

    # Second validation happens at connection time and detects rebind to 127.0.0.1
    dispatched = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal dispatched
        dispatched = True
        return httpx.Response(200)

    with pytest.raises(SSRFValidationError, match="Loopback IP"):
        await send_ssrf_safe_request(
            "POST",
            "https://attacker.example.com/webhook",
            content=b"{}",
            dev_mode=False,
            resolver=rebinding_resolver,
            transport=httpx.MockTransport(handler),
        )
    assert dispatched is False


@pytest.mark.asyncio
async def test_redirect_blocked_by_default_and_unsafe_redirect_target_rejected() -> None:
    """Redirects must be blocked by default and unsafe redirect targets never contacted."""
    visited: list[str] = []

    def redirect_to_metadata(request: httpx.Request) -> httpx.Response:
        visited.append(str(request.url))
        if str(request.url) == "https://hooks.example.com/start":
            return httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            )
        return httpx.Response(200, text="should-never-reach")

    # Default max_redirects=0 blocks any 3xx redirect immediately
    with pytest.raises(SSRFRedirectError, match="blocked by SSRF policy"):
        await send_ssrf_safe_request(
            "POST",
            "https://hooks.example.com/start",
            content=b"{}",
            dev_mode=False,
            resolver=_static_resolver(["93.184.216.34"]),
            transport=httpx.MockTransport(redirect_to_metadata),
        )
    assert visited == ["https://hooks.example.com/start"]

    # Even when redirect validation is enabled (max_redirects=2), unsafe hop is blocked
    visited.clear()
    with pytest.raises(SSRFValidationError):
        await send_ssrf_safe_request(
            "POST",
            "https://hooks.example.com/start",
            content=b"{}",
            dev_mode=False,
            max_redirects=2,
            resolver=_static_resolver(["93.184.216.34"]),
            transport=httpx.MockTransport(redirect_to_metadata),
        )
    assert visited == ["https://hooks.example.com/start"]


@pytest.mark.asyncio
async def test_safe_redirect_followed_when_explicitly_enabled() -> None:
    """When max_redirects > 0, validated public redirect targets are allowed."""

    def safe_redirect(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://hooks.example.com/start":
            return httpx.Response(307, headers={"Location": "https://hooks.example.com/final"})
        return httpx.Response(200, json={"ok": True})

    response = await send_ssrf_safe_request(
        "POST",
        "https://hooks.example.com/start",
        content=b"{}",
        dev_mode=False,
        max_redirects=2,
        resolver=_static_resolver(["93.184.216.34"]),
        transport=httpx.MockTransport(safe_redirect),
    )
    assert response.status_code == 200
    assert response.json() == {"ok": True}


@pytest.mark.asyncio
async def test_dev_mode_allows_local_destinations_only_when_enabled() -> None:
    """Local destinations are blocked when DEV_MODE=false and permitted when DEV_MODE=true."""
    local_urls = [
        "http://localhost:8001/webhook",
        "http://127.0.0.1:8001/webhook",
        "http://192.168.1.50:8001/webhook",
        "http://[::1]:8001/webhook",
    ]
    for url in local_urls:
        with pytest.raises(SSRFValidationError):
            await validate_webhook_url_async(
                url,
                dev_mode=False,
                resolver=_static_resolver(["127.0.0.1"]),
            )

        dest = await validate_webhook_url_async(
            url,
            dev_mode=True,
            resolver=_static_resolver(["127.0.0.1"]),
        )
        assert dest.url == url

    # Allowlisted hostname in DEV_MODE (e.g., Docker Compose service name)
    dest = await validate_webhook_url_async(
        "http://sample-receiver:8001/webhook",
        dev_mode=True,
        allowed_hosts={"sample-receiver"},
        resolver=_static_resolver(["172.18.0.5"]),
    )
    assert dest.hostname == "sample-receiver"


@pytest.mark.asyncio
async def test_allow_insecure_http_false_blocks_http_schemes() -> None:
    """When allow_insecure_http=False, plain http:// URLs are rejected."""
    with pytest.raises(SSRFValidationError, match="ALLOW_INSECURE_HTTP=false"):
        await validate_webhook_url_async(
            "http://93.184.216.34/webhook",
            dev_mode=False,
            allow_insecure_http=False,
        )

    dest = await validate_webhook_url_async(
        "https://93.184.216.34/webhook",
        dev_mode=False,
        allow_insecure_http=False,
    )
    assert dest.scheme == "https"


@pytest.mark.asyncio
async def test_allowed_hosts_works_without_dev_mode_while_blocking_metadata() -> None:
    """Explicitly allowlisted hosts (e.g. sample-receiver) work without DEV_MODE."""
    dest = await validate_webhook_url_async(
        "http://sample-receiver:8001/webhook",
        dev_mode=False,
        allowed_hosts={"sample-receiver"},
        resolver=_static_resolver(["172.18.0.5"]),
    )
    assert dest.hostname == "sample-receiver"

    # Even allowlisted hosts cannot resolve to cloud metadata or link-local IPs
    with pytest.raises(SSRFValidationError, match="Cloud metadata"):
        await validate_webhook_url_async(
            "http://sample-receiver:8001/webhook",
            dev_mode=False,
            allowed_hosts={"sample-receiver"},
            resolver=_static_resolver(["169.254.169.254"]),
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "https://[64:ff9b::127.0.0.1]/hook",
        "https://[fe80::1%25eth0]/hook",
        "https://255.255.255.255/hook",
        "https://192.0.2.1/hook",
        "https://[::ffff:7f00:1]/hook",
        "https://localhost./hook",
    ],
)
async def test_rejects_nat64_zone_id_broadcast_and_trailing_dot_localhost(url: str) -> None:
    """Additional IPv6/IPv4/DNS bypass variants must be rejected."""
    with pytest.raises(SSRFValidationError):
        await validate_webhook_url_async(url, dev_mode=False)


@pytest.mark.asyncio
async def test_send_ssrf_safe_request_strips_spoofed_lowercase_host_header() -> None:
    """Caller-supplied lowercase 'host' headers cannot bypass Host construction."""
    captured_headers: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured_headers.update(dict(request.headers))
        return httpx.Response(200)

    resp = await send_ssrf_safe_request(
        "POST",
        "https://hooks.example.com/webhook",
        headers={"host": "evil.internal", "X-Test": "1"},
        content=b"{}",
        dev_mode=False,
        resolver=_static_resolver(["93.184.216.34"]),
        transport=httpx.MockTransport(handler),
    )
    assert resp.status_code == 200
    assert captured_headers.get("host") != "evil.internal"
