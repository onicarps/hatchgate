"""Adversarial SSRF tests for PinnedIPNetworkBackend and URL allowlist normalization."""

from __future__ import annotations

import asyncio
import socket
from typing import Any

import pytest

from hatchgate.security.ssrf import (
    PinnedIPNetworkBackend,
    SSRFBlockedError,
    host_matches_allowlist,
    is_public_routable_ip,
    resolve_and_validate_ips,
    validate_outbound_url,
)


def test_v4_ip_blocklist_rejects_private_mapped_nat64_cgnat() -> None:
    blocked = [
        "::1",
        "fe80::1",
        "fd00::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "0.0.0.0",
    ]
    for ip in blocked:
        assert is_public_routable_ip(ip) is False, f"Expected blocked: {ip}"

    assert is_public_routable_ip("93.184.216.34") is True
    assert is_public_routable_ip("2606:2800:220:1:248:1893:25c8:1946") is True


def test_v9_allowlist_label_boundary_and_url_normalization() -> None:
    allowed = ["example.com"]
    assert host_matches_allowlist("example.com", allowed) is True
    assert host_matches_allowlist("example.com.", allowed) is True
    assert host_matches_allowlist("hooks.example.com", allowed) is True
    assert host_matches_allowlist("evilexample.com", allowed) is False
    assert host_matches_allowlist("bad-example.com", allowed) is False

    dest = validate_outbound_url("https://Hooks.Example.COM./hook?x=1", allowed_hosts=allowed)
    assert dest.punycode_host == "hooks.example.com"
    assert dest.path_and_query == "/hook?x=1"

    for bad_url in [
        "https://evilexample.com/hook",
        "https://user@example.com/hook",
        "https://example.com/hook#frag",
        "https://93.184.216.34/hook",
        "http://example.com/hook",
    ]:
        with pytest.raises(SSRFBlockedError):
            validate_outbound_url(bad_url, allowed_hosts=allowed)


@pytest.mark.asyncio
async def test_v1_v2_single_resolution_and_pinned_backend_no_reresolve(monkeypatch: Any) -> None:
    calls: list[tuple[str, int]] = []

    async def fake_getaddrinfo(host: str, port: int, **kwargs: Any) -> list[Any]:
        calls.append((host, port))
        if len(calls) == 1:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    loop = asyncio.get_running_loop()
    monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)

    # V1: Single-shot resolution returns public IP; call #2 (if attempted) returns 127.0.0.1.
    ips = await resolve_and_validate_ips("callback.example.com", 443)
    assert ips == ["93.184.216.34"]
    assert len(calls) == 1

    # Verify PinnedIPNetworkBackend dials pinned_ip directly without re-resolving hostname.
    dialed_targets: list[tuple[str, int]] = []

    class FakeInner:
        async def connect_tcp(self, host: str, port: int, **kwargs: Any) -> Any:
            dialed_targets.append((host, port))
            return object()

    backend = PinnedIPNetworkBackend(expected_hostname="callback.example.com", pinned_ips=ips)
    backend._inner = FakeInner()  # type: ignore[assignment]
    await backend.connect_tcp("callback.example.com", 443)
    assert dialed_targets == [("93.184.216.34", 443)]
    assert len(calls) == 1

    # Hostname mismatch fails closed.
    with pytest.raises(SSRFBlockedError):
        await backend.connect_tcp("other.example.com", 443)

    # V2: Mixed public + metadata record aborts the entire attempt.
    async def mixed_getaddrinfo(host: str, port: int, **kwargs: Any) -> list[Any]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port)),
        ]

    monkeypatch.setattr(loop, "getaddrinfo", mixed_getaddrinfo)
    with pytest.raises(SSRFBlockedError) as exc_info:
        await resolve_and_validate_ips("rebind.example.com", 443)
    assert exc_info.value.code == "ssrf_blocked_dns_answer"
