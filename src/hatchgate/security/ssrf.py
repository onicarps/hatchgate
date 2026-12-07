"""TOCTOU-free single-resolution IP-pinned SSRF guard and httpcore network backend."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
import typing
from dataclasses import dataclass
from urllib.parse import urlparse

import httpcore

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# Explicit blocklist covering reserved, private, CGNAT, loopback, metadata, NAT64, ULA, multicast.
_BLOCKED_V4_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)

_BLOCKED_V6_NETS = (
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)


class SSRFBlockedError(ValueError):
    """Raised when a URL, hostname, or DNS resolution violates SSRF rules."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class ValidatedDestination:
    """Normalized URL destination components."""

    scheme: str
    punycode_host: str
    port: int
    path_and_query: str
    host_header: str


def normalize_hostname(host: str) -> str:
    """Normalize a DNS hostname via trailing-dot strip, lowercase, and IDNA Punycode."""
    stripped = host.strip().rstrip(".").lower()
    if not stripped or ".." in stripped or "*" in stripped or "@" in stripped:
        raise SSRFBlockedError("invalid_destination_host", "Hostname is malformed")
    try:
        punycode = stripped.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise SSRFBlockedError("invalid_destination_host", "Invalid IDNA hostname") from exc
    if not punycode or punycode.startswith(".") or ".." in punycode:
        raise SSRFBlockedError("invalid_destination_host", "Normalized hostname is empty")
    return punycode


def host_matches_allowlist(candidate_host: str, allowed_hosts: list[str]) -> bool:
    """Check strict DNS label boundary: host == allowed or host.endswith('.' + allowed)."""
    normalized_candidate = normalize_hostname(candidate_host)
    for raw_allowed in allowed_hosts:
        if "*" in raw_allowed:
            continue
        try:
            allowed = normalize_hostname(raw_allowed)
        except SSRFBlockedError:
            continue
        if normalized_candidate == allowed or normalized_candidate.endswith("." + allowed):
            return True
    return False


def is_public_routable_ip(raw_ip: str) -> bool:
    """Return True iff the parsed IP (after unwrapping ::ffff:0:0/96) is strictly global public."""
    # Strip IPv6 scope ID if present (e.g. fe80::1%eth0) -> always reject link-local anyway.
    clean = raw_ip.split("%", 1)[0]
    try:
        ip: IPAddress = ipaddress.ip_address(clean)
    except ValueError:
        return False

    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return is_public_routable_ip(str(ip.ipv4_mapped))
        if any(ip in net for net in _BLOCKED_V6_NETS):
            return False
        return ip.is_global and not ip.is_private and not ip.is_loopback and not ip.is_link_local

    if any(ip in net for net in _BLOCKED_V4_NETS):
        return False
    return ip.is_global and not ip.is_private and not ip.is_loopback and not ip.is_link_local


def validate_outbound_url(
    url: str,
    *,
    allowed_hosts: list[str] | None = None,
    allow_any_public_https: bool = False,
    allow_loopback_http: bool = False,
) -> ValidatedDestination:
    """Validate and normalize an outbound worker or callback URL."""
    parsed = urlparse(url)
    if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        raise SSRFBlockedError("invalid_destination_url", "URL userinfo is forbidden")
    if parsed.fragment:
        raise SSRFBlockedError("invalid_destination_url", "URL fragment is forbidden")

    scheme = parsed.scheme.lower()
    raw_host = parsed.hostname
    if not raw_host:
        raise SSRFBlockedError("invalid_destination_url", "URL host is missing")

    if scheme == "http":
        if not (allow_loopback_http and raw_host in {"127.0.0.1", "localhost", "::1"}):
            raise SSRFBlockedError("insecure_destination_scheme", "HTTPS is required")
        default_port = 80
    elif scheme == "https":
        default_port = 443
    else:
        raise SSRFBlockedError("invalid_destination_scheme", "Only HTTPS is permitted")

    port = parsed.port or default_port

    # Reject raw IP literals unless explicitly permitted in local loopback dev mode.
    try:
        ipaddress.ip_address(raw_host)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False

    if is_ip_literal:
        if not (allow_loopback_http and raw_host in {"127.0.0.1", "::1"}):
            raise SSRFBlockedError("raw_ip_literal_forbidden", "Raw IP literals are forbidden")
        punycode_host = raw_host
    else:
        punycode_host = normalize_hostname(raw_host)
        if not allow_any_public_https:
            if not allowed_hosts or not host_matches_allowlist(punycode_host, allowed_hosts):
                raise SSRFBlockedError(
                    "destination_host_not_allowed",
                    f"Destination host {punycode_host!r} is not allowlisted",
                )

    path = parsed.path or "/"
    path_and_query = f"{path}?{parsed.query}" if parsed.query else path
    host_header = punycode_host if port == default_port else f"{punycode_host}:{port}"
    return ValidatedDestination(
        scheme=scheme,
        punycode_host=punycode_host,
        port=port,
        path_and_query=path_and_query,
        host_header=host_header,
    )


async def resolve_and_validate_ips(
    punycode_host: str,
    port: int,
    *,
    allow_loopback: bool = False,
    dns_timeout_seconds: float = 2.0,
) -> list[str]:
    """Perform a single-shot DNS lookup and validate ALL returned IP records."""
    if allow_loopback and punycode_host in {"127.0.0.1", "localhost", "::1"}:
        return ["127.0.0.1"] if punycode_host != "::1" else ["::1"]

    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(punycode_host, port, type=socket.SOCK_STREAM),
            timeout=dns_timeout_seconds,
        )
    except (OSError, TimeoutError) as exc:
        raise SSRFBlockedError("dns_resolution_failed", f"DNS lookup failed: {exc}") from exc

    if not infos:
        raise SSRFBlockedError("dns_resolution_failed", "DNS lookup returned no records")

    v6_addrs: list[str] = []
    v4_addrs: list[str] = []
    for family, _socktype, _proto, _canonname, sockaddr in infos:
        ip_str = str(sockaddr[0])
        if not is_public_routable_ip(ip_str):
            raise SSRFBlockedError(
                "ssrf_blocked_dns_answer",
                f"DNS returned non-public IP {ip_str!r}; aborting entire attempt",
            )
        if family == socket.AF_INET6 and ip_str not in v6_addrs:
            v6_addrs.append(ip_str)
        elif family == socket.AF_INET and ip_str not in v4_addrs:
            v4_addrs.append(ip_str)

    # Cap to at most 1 IPv6 + 1 IPv4 (max 2) from the single verified snapshot.
    selected: list[str] = []
    if v6_addrs:
        selected.append(v6_addrs[0])
    if v4_addrs:
        selected.append(v4_addrs[0])
    if not selected:
        raise SSRFBlockedError("dns_resolution_failed", "No usable IPv4/IPv6 stream addresses")
    return selected


class PinnedIPNetworkBackend(httpcore.AsyncNetworkBackend):
    """Custom httpcore backend that dials pre-validated pinned IPs with preserved TLS SNI."""

    def __init__(
        self,
        *,
        expected_hostname: str,
        pinned_ips: list[str],
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._expected_hostname = expected_hostname
        self._pinned_ips = list(pinned_ips)
        self._inner = httpcore.AnyIOBackend()
        if ssl_context is None:
            ctx = ssl.create_default_context()
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.check_hostname = True
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ssl_context = ctx
        self._ssl_context = ssl_context

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: typing.Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        # Never re-resolve hostname: connect strictly to the already-validated pinned IP.
        if host != self._expected_hostname:
            raise SSRFBlockedError(
                "ssrf_hostname_mismatch",
                f"Unexpected connect host {host!r} != {self._expected_hostname!r}",
            )
        last_exc: Exception | None = None
        for pinned_ip in self._pinned_ips:
            try:
                stream = await self._inner.connect_tcp(
                    pinned_ip,
                    port,
                    timeout=timeout if timeout is not None else 5.0,
                    local_address=local_address,
                    socket_options=socket_options,
                )
                return _SNIEnforcingStream(
                    inner=stream,
                    expected_hostname=self._expected_hostname,
                    default_ssl_context=self._ssl_context,
                )
            except Exception as exc:  # pragma: no cover - fallback between v6/v4
                last_exc = exc
        assert last_exc is not None
        raise last_exc

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: typing.Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise SSRFBlockedError("unix_socket_forbidden", "Unix socket dialing forbidden here")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class _SNIEnforcingStream(httpcore.AsyncNetworkStream):
    """Wraps a connected stream so start_tls always sets SNI to the origin hostname."""

    def __init__(
        self,
        *,
        inner: httpcore.AsyncNetworkStream,
        expected_hostname: str,
        default_ssl_context: ssl.SSLContext,
    ) -> None:
        self._inner = inner
        self._expected_hostname = expected_hostname
        self._default_ssl_context = default_ssl_context

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return await self._inner.read(max_bytes, timeout=timeout)

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        await self._inner.write(buffer, timeout=timeout)

    async def aclose(self) -> None:
        await self._inner.aclose()

    async def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.AsyncNetworkStream:
        ctx = self._default_ssl_context
        return await self._inner.start_tls(
            ctx,
            server_hostname=self._expected_hostname,
            timeout=timeout,
        )

    def get_extra_info(self, info: str) -> typing.Any:
        return self._inner.get_extra_info(info)
