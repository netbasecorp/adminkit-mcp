"""Hosted rate-limit client identity behind cloudflared + Docker's port publish: forwarding
headers are believed only from a configured trusted proxy (`ADMINKIT_MCP_TRUSTED_PROXIES`),
the same model as the platform API's `common/client_ip.py`. ASGI transport only, no sockets."""

from __future__ import annotations

from dataclasses import replace

import httpx
import pytest

from adminkit_mcp.client import AdminKitClient
from adminkit_mcp.client_ip import ClientIpPolicy, parse_trusted_proxies
from adminkit_mcp.config import Settings, for_hosted_http
from adminkit_mcp.hosted import build_hosted_http_app
from adminkit_mcp.server import build_server
from fakes.fake_api import all_not_implemented_api
from test_hosted_http import _BASE_URL, _INITIALIZE_BODY, _MCP_HEADERS, _run_asgi_lifespan

_GATEWAY = "172.18.0.1"  # what the container sees as the peer for every published-port caller


async def _statuses(trusted: str, requests: list[dict[str, str]]) -> list[int]:
    """Posts `initialize` once per header dict, all from the Docker gateway peer, against a
    hosted app allowing one request per client (burst 1); returns the status codes."""
    client = AdminKitClient(
        all_not_implemented_api(), all_not_implemented_api(base_url="https://adminkit.net")
    )
    settings = replace(
        for_hosted_http(Settings()),
        hosted_rate_limit_per_minute=1.0,
        hosted_rate_limit_burst=1.0,
        hosted_trusted_proxies=parse_trusted_proxies(trusted),
    )
    app = build_hosted_http_app(build_server(client, settings=settings), settings=settings)
    statuses = []
    async with _run_asgi_lifespan(app):
        transport = httpx.ASGITransport(app=app, client=(_GATEWAY, 40000))
        async with httpx.AsyncClient(transport=transport, base_url=_BASE_URL) as http_client:
            for extra in requests:
                resp = await http_client.post("/mcp", content=_INITIALIZE_BODY, headers=_MCP_HEADERS | extra)
                statuses.append(resp.status_code)
    await client.aclose()
    return statuses


async def test_hosted_ratelimit_trusted_proxy_uses_cf_ip() -> None:
    """Behind a trusted gateway, two different CF-Connecting-IP callers get separate buckets
    and the same caller is throttled on its second request."""
    statuses = await _statuses(
        "172.16.0.0/12",
        [
            {"CF-Connecting-IP": "203.0.113.5"},
            {"CF-Connecting-IP": "198.51.100.7"},
            {"CF-Connecting-IP": "203.0.113.5"},
            # Without CF-Connecting-IP the first X-Forwarded-For hop the proxy vouches for counts.
            {"X-Forwarded-For": "192.0.2.44"},
        ],
    )
    assert statuses == [200, 200, 429, 200]


async def test_hosted_ratelimit_untrusted_peer_ignores_header() -> None:
    """Default (no trusted proxies): a client-supplied CF-Connecting-IP / X-Forwarded-For
    cannot buy a fresh bucket; the peer address is the key."""
    statuses = await _statuses(
        "",
        [
            {"CF-Connecting-IP": "203.0.113.5"},
            {"CF-Connecting-IP": "198.51.100.7", "X-Forwarded-For": "192.0.2.1"},
        ],
    )
    assert statuses == [200, 429]


@pytest.mark.parametrize(
    ("peer", "cf", "xff", "expected"),
    [
        ("172.18.0.1", None, ["203.0.113.9, 172.18.0.1"], "203.0.113.9"),
        ("172.18.0.1", "not-an-ip", ["203.0.113.9"], "203.0.113.9"),
        ("172.18.0.1", None, ["spoofed, 203.0.113.9"], "203.0.113.9"),
        ("172.18.0.1", None, [], "172.18.0.1"),
        ("203.0.113.1", "198.51.100.1", ["198.51.100.2"], "203.0.113.1"),
        ("::ffff:172.18.0.1", "2001:db8::1", [], "2001:db8::1"),
        (None, "198.51.100.1", [], "unknown"),
    ],
)
def test_client_ip_policy_resolve(peer: str | None, cf: str | None, xff: list[str], expected: str) -> None:
    policy = ClientIpPolicy(parse_trusted_proxies("172.16.0.0/12"))
    assert policy.resolve(peer, cf, xff) == expected


def test_trusted_proxies_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ADMINKIT_MCP_TRUSTED_PROXIES", raising=False)
    assert Settings.from_env().hosted_trusted_proxies == ()
    monkeypatch.setenv("ADMINKIT_MCP_TRUSTED_PROXIES", " 172.16.0.0/12, 192.168.0.0/16 ,")
    assert [str(n) for n in Settings.from_env().hosted_trusted_proxies] == ["172.16.0.0/12", "192.168.0.0/16"]
    monkeypatch.setenv("ADMINKIT_MCP_TRUSTED_PROXIES", "not-a-cidr")
    with pytest.raises(ValueError):
        Settings.from_env()
