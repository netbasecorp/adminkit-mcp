"""OAuth well-known URLs (RFC 8414 §3.1, RFC 9728 §3.1) and legacy-SSE reply matching, ported from
`checks/` (`well_known_url`, `protected_resource_metadata_urls`, `is_jsonrpc_response`).

No network: `httpx.MockTransport` with synthetic replies and a fake `getaddrinfo` (public
documentation address), or 127.0.0.1 literals probed with `allow_private=True`."""

from __future__ import annotations

import asyncio
import json
import socket
from typing import Any

import httpx
import pytest

from adminkit_mcp.probe import mcp_probe
from adminkit_mcp.probe.mcp_probe import (
    _as_metadata_url,
    _protected_resource_metadata_urls,
    probe_mcp_endpoint,
)

PUBLIC = "93.184.216.34"
PRM = "/.well-known/oauth-protected-resource"
ASM = "/.well-known/oauth-authorization-server"


def _public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_getaddrinfo(host: str, port: object, **kwargs: object) -> list[object]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC, 0))]

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake_getaddrinfo)


def _record_vetting(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    vetted: list[str] = []
    real = mcp_probe._hop_refusal

    async def recording(url: str, allow_private: bool) -> str | None:
        vetted.append(url)
        return await real(url, allow_private)

    monkeypatch.setattr(mcp_probe, "_hop_refusal", recording)
    return vetted


async def _probe_oauth(handler: Any) -> tuple[dict[str, Any], list[str]]:
    fetched: list[str] = []

    def recording(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and "/.well-known/" in request.url.path:
            fetched.append(str(request.url))
        reply: httpx.Response = handler(request)
        return reply

    async with httpx.AsyncClient(transport=httpx.MockTransport(recording)) as client:
        result = await probe_mcp_endpoint("https://mcp.example.test/tenant/mcp", client=client)
    return result.to_dict()["evidence"], fetched


@pytest.mark.parametrize(
    ("issuer", "expected"),
    [
        ("https://as.test/tenant1", "https://as.test/.well-known/oauth-authorization-server/tenant1"),
        ("https://as.test/tenant1/", "https://as.test/.well-known/oauth-authorization-server/tenant1"),
        ("https://as.test/a/b", "https://as.test/.well-known/oauth-authorization-server/a/b"),
        ("https://as.test", "https://as.test/.well-known/oauth-authorization-server"),
        ("https://as.test/", "https://as.test/.well-known/oauth-authorization-server"),
        ("http://as.test:8443/", "http://as.test:8443/.well-known/oauth-authorization-server"),
    ],
)
def test_oauth_wellknown_path_inserted(issuer: str, expected: str) -> None:
    assert _as_metadata_url(issuer) == expected


def test_protected_resource_urls_path_inserted_then_root() -> None:
    assert _protected_resource_metadata_urls("https://mcp.test/tenant/mcp") == [
        "https://mcp.test/.well-known/oauth-protected-resource/tenant/mcp",
        "https://mcp.test/.well-known/oauth-protected-resource",
    ]
    assert _protected_resource_metadata_urls("https://mcp.test/") == [
        "https://mcp.test/.well-known/oauth-protected-resource"
    ]


async def test_oauth_wellknown_path_inserted_discovery(monkeypatch: pytest.MonkeyPatch) -> None:
    """Protected-resource metadata at the path-inserted URL; tenant issuer at the RFC 8414 URL."""
    _public_dns(monkeypatch)
    vetted = _record_vetting(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "mcp.example.test" and request.url.path == PRM + "/tenant/mcp":
            return httpx.Response(200, json={"authorization_servers": ["https://auth.example.test/tenant1"]})
        if request.url.host == "auth.example.test" and request.url.path == ASM + "/tenant1":
            return httpx.Response(200, json={"issuer": "https://auth.example.test/tenant1"})
        if request.method == "POST":
            return httpx.Response(401, headers={"www-authenticate": "Bearer"})
        return httpx.Response(404)

    evidence, fetched = await _probe_oauth(handler)
    assert fetched == [
        "https://mcp.example.test/.well-known/oauth-protected-resource/tenant/mcp",
        "https://auth.example.test/.well-known/oauth-authorization-server/tenant1",
    ]
    assert set(fetched) <= set(vetted)  # every metadata fetch went through the SSRF guard
    assert evidence["oauth_metadata"]["authorization_server"]["issuer"] == "https://auth.example.test/tenant1"
    assert "refused_hops" not in evidence


async def test_oauth_protected_resource_falls_back_to_root(monkeypatch: pytest.MonkeyPatch) -> None:
    _public_dns(monkeypatch)
    vetted = _record_vetting(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "mcp.example.test" and request.url.path == PRM:
            return httpx.Response(200, json={"authorization_servers": ["https://auth.example.test"]})
        if request.url.host == "auth.example.test" and request.url.path == ASM:
            return httpx.Response(200, json={"issuer": "https://auth.example.test"})
        if request.method == "POST":
            return httpx.Response(401)
        return httpx.Response(404)

    evidence, fetched = await _probe_oauth(handler)
    assert fetched == [
        "https://mcp.example.test/.well-known/oauth-protected-resource/tenant/mcp",
        "https://mcp.example.test/.well-known/oauth-protected-resource",
        "https://auth.example.test/.well-known/oauth-authorization-server",
    ]
    assert set(fetched) <= set(vetted)
    assert evidence["oauth_metadata"]["protected_resource"]["authorization_servers"] == [
        "https://auth.example.test"
    ]
    assert evidence["oauth_metadata"]["authorization_server"]["issuer"] == "https://auth.example.test"


async def test_oauth_refused_protected_resource_url_is_not_fetched(monkeypatch: pytest.MonkeyPatch) -> None:
    """A refusal from the guard skips that metadata URL (recorded) and never sends the request."""
    _public_dns(monkeypatch)

    async def refuse_path_inserted(url: str, allow_private: bool) -> str | None:
        return "refused for test" if url.endswith(PRM + "/tenant/mcp") else None

    monkeypatch.setattr(mcp_probe, "_hop_refusal", refuse_path_inserted)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(401)
        return httpx.Response(404)

    evidence, fetched = await _probe_oauth(handler)
    assert fetched == ["https://mcp.example.test/.well-known/oauth-protected-resource"]
    assert {"hop": "oauth_protected_resource", "reason": "refused for test"} in evidence["refused_hops"]
    assert "oauth_metadata" not in evidence


def _event(payload: Any) -> str:
    return f"data: {json.dumps(payload)}\n\n"


INIT_RESULT = {"protocolVersion": "2024-11-05", "serverInfo": {"name": "real", "version": "1"}}
DECOY_INIT = {"protocolVersion": "1999-01-01", "serverInfo": {"name": "decoy", "version": "0"}}


async def test_legacy_sse_ignores_bool_id_and_server_request() -> None:
    sse_body = "event: endpoint\ndata: /messages\n\n"
    sse_body += _event({"jsonrpc": "2.0", "id": True, "result": DECOY_INIT})
    sse_body += _event({"jsonrpc": "2.0", "id": 1.0, "result": DECOY_INIT})
    sse_body += _event({"jsonrpc": "2.0", "id": 1, "method": "roots/list", "result": DECOY_INIT})
    sse_body += _event({"jsonrpc": "2.0", "id": 1, "result": INIT_RESULT})
    sse_body += _event({"jsonrpc": "2.0", "id": 2, "method": "sampling/createMessage", "params": {}})
    sse_body += _event({"jsonrpc": "2.0", "id": 2.0, "result": {"tools": [{"name": "decoy"}]}})
    sse_body += _event({"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "search"}]}})

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/sse":
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, text=sse_body)
        if request.method == "POST" and request.url.path == "/messages":
            return httpx.Response(202)
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_mcp_endpoint("http://127.0.0.1:9/sse", client=client, allow_private=True)
    assert result.evidence["transport"] == "legacy-sse"
    assert result.evidence["server_info"] == INIT_RESULT["serverInfo"]
    assert result.evidence["negotiated_protocol_version"] == "2024-11-05"
    assert result.evidence["tool_names"] == ["search"]
