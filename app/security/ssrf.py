"""Strict URL validation and SSRF-safe HTTP request transport."""

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
HostResolver = Callable[[str, int], Awaitable[list[IPAddress]]]

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})

CLOUD_METADATA_HOSTNAMES: frozenset[str] = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)

BLOCKED_LOCAL_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
    }
)

BLOCKED_HOSTNAME_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
)

# Cloud metadata endpoints are blocked even when dev_mode is enabled.
CLOUD_METADATA_IPS: frozenset[IPAddress] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})


class SSRFValidationError(ValueError):
    """Raised when a destination URL violates SSRF security rules."""


class SSRFRedirectError(SSRFValidationError):
    """Raised when an HTTP redirect is blocked or points to an unsafe target."""


@dataclass(frozen=True, slots=True)
class ValidatedDestination:
    """Validated URL and its resolved, vetted IP addresses."""

    url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: tuple[IPAddress, ...]


def _unwrap_ip(ip_obj: IPAddress) -> IPAddress:
    """Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1 -> 127.0.0.1)."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _parse_ip_literal(hostname: str) -> IPAddress | None:
    """Parse standard and non-standard (integer/hex/octal/shorthand) IP literals."""
    clean = hostname.strip("[]")
    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        pass

    # Detect non-canonical IPv4 formats such as 2130706433, 0x7f000001, 0177.0.0.1, 127.1
    try:
        packed = socket.inet_aton(clean)
        return ipaddress.IPv4Address(packed)
    except OSError:
        return None


def is_ip_allowed(ip_obj: IPAddress, *, dev_mode: bool = False) -> tuple[bool, str | None]:
    """Check whether a single IP address is safe to connect to."""
    ip = _unwrap_ip(ip_obj)

    if ip in CLOUD_METADATA_IPS:
        return False, f"Cloud metadata IP address is blocked: {ip}"

    if ip.is_unspecified:
        return False, f"Unspecified IP address is blocked: {ip}"

    if ip.is_multicast:
        return False, f"Multicast IP address is blocked: {ip}"

    if dev_mode:
        # In explicit DEV_MODE, loopback and private addresses are permitted for local testing.
        if ip.is_link_local:
            return False, f"Link-local IP address is blocked: {ip}"
        return True, None

    if ip.is_loopback:
        return False, f"Loopback IP address is blocked: {ip}"

    if ip.is_link_local:
        return False, f"Link-local IP address is blocked: {ip}"

    if ip.is_private:
        return False, f"Private IP address is blocked: {ip}"

    if ip.is_reserved:
        return False, f"Reserved IP address is blocked: {ip}"

    if isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT_NETWORK:
        return False, f"Carrier-grade NAT IP address is blocked: {ip}"

    if not ip.is_global:
        return False, f"Non-global IP address is blocked: {ip}"

    return True, None


async def default_dns_resolver(hostname: str, port: int) -> list[IPAddress]:
    """Resolve a hostname to all IPv4 and IPv6 addresses using the system resolver."""
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(
            hostname,
            port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise SSRFValidationError(f"Failed to resolve hostname '{hostname}': {exc}") from exc

    ips: list[IPAddress] = []
    seen: set[IPAddress] = set()
    for info in infos:
        sockaddr = info[4]
        raw_ip = sockaddr[0].split("%", 1)[0]
        parsed = ipaddress.ip_address(raw_ip)
        if parsed not in seen:
            seen.add(parsed)
            ips.append(parsed)

    if not ips:
        raise SSRFValidationError(f"Hostname '{hostname}' resolved to no IP addresses.")
    return ips


async def validate_webhook_url_async(
    url: str,
    *,
    dev_mode: bool = False,
    allow_insecure_http: bool = True,
    allowed_hosts: set[str] | None = None,
    resolver: HostResolver | None = None,
) -> ValidatedDestination:
    """Validate a webhook URL against SSRF rules, resolving and checking all IPs."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("URL must be a non-empty string.")
    if any(ch.isspace() for ch in url):
        raise SSRFValidationError("URL must not contain whitespace.")

    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise SSRFValidationError(f"Malformed URL: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFValidationError(
            f"Unsupported URL scheme '{scheme or '<none>'}'. Only http and https are allowed."
        )
    if scheme == "http" and not allow_insecure_http:
        raise SSRFValidationError(
            "Insecure 'http' URLs are disabled by policy (ALLOW_INSECURE_HTTP=false)."
        )

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("URLs containing embedded credentials are not allowed.")

    if not parsed.netloc or not parsed.hostname:
        raise SSRFValidationError("URL must contain a valid hostname.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise SSRFValidationError(f"Invalid URL port: {exc}") from exc

    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    hostname = parsed.hostname.rstrip(".").lower()
    if not hostname:
        raise SSRFValidationError("URL must contain a non-empty hostname.")

    normalized_allowlist = {h.strip().lower() for h in (allowed_hosts or set()) if h.strip()}
    is_explicit_allowed_host = hostname in normalized_allowlist

    if hostname in CLOUD_METADATA_HOSTNAMES:
        raise SSRFValidationError(
            f"Cloud metadata hostname '{hostname}' is blocked by SSRF policy."
        )

    if (
        not dev_mode
        and not is_explicit_allowed_host
        and (
            hostname in BLOCKED_LOCAL_HOSTNAMES
            or hostname.endswith(BLOCKED_HOSTNAME_SUFFIXES)
        )
    ):
        raise SSRFValidationError(f"Hostname '{hostname}' is blocked by SSRF policy.")

    literal_ip = _parse_ip_literal(hostname)
    if literal_ip is not None:
        allowed, reason = is_ip_allowed(literal_ip, dev_mode=dev_mode)
        if not allowed:
            raise SSRFValidationError(reason or f"Blocked IP address: {literal_ip}")
        return ValidatedDestination(
            url=url,
            scheme=scheme,
            hostname=hostname,
            port=effective_port,
            resolved_ips=(_unwrap_ip(literal_ip),),
        )

    active_resolver = resolver or default_dns_resolver
    resolved_ips = await active_resolver(hostname, effective_port)

    vetted_ips: list[IPAddress] = []
    for ip_obj in resolved_ips:
        if is_explicit_allowed_host:
            # Even explicitly allowlisted hosts must never resolve to cloud metadata or link-local.
            unwrapped = _unwrap_ip(ip_obj)
            if unwrapped in CLOUD_METADATA_IPS:
                raise SSRFValidationError(f"Cloud metadata IP address is blocked: {unwrapped}")
            if unwrapped.is_link_local or unwrapped.is_unspecified or unwrapped.is_multicast:
                raise SSRFValidationError(f"Blocked IP address for allowlisted host: {unwrapped}")
            vetted_ips.append(unwrapped)
            continue

        allowed, reason = is_ip_allowed(ip_obj, dev_mode=dev_mode)
        if not allowed:
            raise SSRFValidationError(
                f"Hostname '{hostname}' resolved to blocked IP ({ip_obj}): {reason}"
            )
        vetted_ips.append(_unwrap_ip(ip_obj))

    return ValidatedDestination(
        url=url,
        scheme=scheme,
        hostname=hostname,
        port=effective_port,
        resolved_ips=tuple(vetted_ips),
    )


def _build_pinned_url(dest: ValidatedDestination) -> tuple[str, str]:
    """Build a direct-to-IP URL and matching Host header to prevent DNS rebinding."""
    parsed = urlsplit(dest.url)
    pinned_ip = dest.resolved_ips[0]
    ip_host = f"[{pinned_ip}]" if isinstance(pinned_ip, ipaddress.IPv6Address) else str(pinned_ip)
    default_port = 443 if dest.scheme == "https" else 80
    netloc = ip_host if dest.port == default_port else f"{ip_host}:{dest.port}"
    host_header = (
        dest.hostname if dest.port == default_port else f"{dest.hostname}:{dest.port}"
    )
    pinned_url = urlunsplit((dest.scheme, netloc, parsed.path or "/", parsed.query, ""))
    return pinned_url, host_header


async def send_ssrf_safe_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    content: bytes | str | None = None,
    timeout: float = 5.0,
    dev_mode: bool = False,
    allow_insecure_http: bool = True,
    allowed_hosts: set[str] | None = None,
    resolver: HostResolver | None = None,
    max_redirects: int = 0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> httpx.Response:
    """Send an HTTP request with connection-time DNS validation, IP pinning, and redirect guards."""
    current_url = url
    redirects_followed = 0

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        transport=transport,
    ) as client:
        while True:
            dest = await validate_webhook_url_async(
                current_url,
                dev_mode=dev_mode,
                allow_insecure_http=allow_insecure_http,
                allowed_hosts=allowed_hosts,
                resolver=resolver,
            )

            req_headers = {
                k: v for k, v in (headers or {}).items() if k.lower() != "host"
            }
            if transport is None:
                target_url, host_header = _build_pinned_url(dest)
                req_headers["Host"] = host_header
                extensions = {"sni_hostname": dest.hostname} if dest.scheme == "https" else {}
            else:
                # Custom ASGI/Mock transports dispatch by original URL hostname.
                target_url = dest.url
                extensions = {}

            response = await client.request(
                method=method,
                url=target_url,
                headers=req_headers,
                content=content,
                extensions=extensions,
            )

            if response.status_code not in REDIRECT_STATUS_CODES:
                return response

            location = response.headers.get("location")
            if max_redirects <= 0:
                raise SSRFRedirectError(
                    f"HTTP redirect ({response.status_code}) to '{location or '<unknown>'}' "
                    "is blocked by SSRF policy."
                )

            if not location:
                raise SSRFRedirectError(
                    f"HTTP redirect ({response.status_code}) missing Location header."
                )

            if redirects_followed >= max_redirects:
                raise SSRFRedirectError(
                    f"Exceeded maximum allowed redirects ({max_redirects})."
                )

            next_url = urljoin(current_url, location)
            # Validate redirect target immediately before next loop iteration.
            await validate_webhook_url_async(
                next_url,
                dev_mode=dev_mode,
                allow_insecure_http=allow_insecure_http,
                allowed_hosts=allowed_hosts,
                resolver=resolver,
            )
            current_url = next_url
            redirects_followed += 1
