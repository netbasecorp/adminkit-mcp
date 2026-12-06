"""The probe never raises on server-controlled values: malformed hostnames (getaddrinfo's IDNA
step raises UnicodeError, not OSError), URLs httpx refuses (`httpx.InvalidURL`, not an
`httpx.HTTPError`) and pathologically nested JSON (RecursionError) all end up as a recorded hop
refusal or an `error` result. No network: `httpx.MockTransport` and a fake `getaddrinfo`."""

from __future__ import annotations

import asyncio
import socket
from typing import Any

import httpx
import pytest

from adminkit_mcp.probe import mcp_probe
from adminkit_mcp.probe.mcp_probe import probe_mcp_endpoint
from adminkit_mcp.probe.targets import pin_public_address, probe_url_problem, resolve_host_is_private

PUBLIC = "93.184.216.34"
_DEEP = b"[" * 100_000


def _idna_like_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Public answer for every name, except that an empty or over-long label raises UnicodeError
    exactly as the real `getaddrinfo` does (its IDNA encoding runs before any lookup)."""

    async def fake_getaddrinfo(host: str, port: object, **kwargs: object) -> list[object]:
        if any(not label or len(label) > 63 for label in host.rstrip(".").split(".")):
            raise UnicodeError("label empty or too long")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC, 0))]

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", fake_getaddrinfo)


def _refused(result: Any, hop: str) -> list[str]:
    return [h["reason"] for h in result.to_dict()["evidence"].get("refused_hops", []) if h["hop"] == hop]


async def test_resolve_host_unicode_error_is_unresolvable(monkeypatch: pytest.MonkeyPatch) -> None:
    _idna_like_dns(monkeypatch)
    assert await resolve_host_is_private("a..b") is False
    assert await resolve_host_is_private("x" * 64 + ".example.test") is False
    with pytest.raises(OSError, match="invalid hostname"):
        await pin_public_address("a..b")


@pytest.mark.parametrize(
    "url", ["http://a..b/", "https://example.com/\x01", f"https://{'x' * 64}.example.test/"]
)
def test_probe_url_problem_rejects_bad_hosts_and_control_chars(url: str) -> None:
    assert probe_url_problem(url) is not None


def test_probe_url_problem_keeps_valid_urls() -> None:
    for url in ("https://mcp.example.test/mcp", "http://[::1]:8080/", "https://_srv.example.test./x"):
        assert probe_url_problem(url) is None


async def test_user_url_with_empty_label_is_an_error_result(monkeypatch: pytest.MonkeyPatch) -> None:
    _idna_like_dns(monkeypatch)
    for allow_private in (False, True):
        result = await probe_mcp_endpoint("http://a..b/", allow_private=allow_private)
        assert result.status == "error"
        assert result.summary.startswith("invalid URL")


def _oauth_server(authorization_server: str, seen: list[str]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.path == "/.well-known/oauth-protected-resource":
            return httpx.Response(200, json={"authorization_servers": [authorization_server]})
        return httpx.Response(401, headers={"www-authenticate": "Bearer"})

    return httpx.MockTransport(handler)


@pytest.mark.parametrize("issuer", ["https://a..b", "https://example.com/\x01"])
async def test_bad_authorization_server_is_a_refused_hop(
    monkeypatch: pytest.MonkeyPatch, issuer: str
) -> None:
    _idna_like_dns(monkeypatch)
    seen: list[str] = []
    async with httpx.AsyncClient(transport=_oauth_server(issuer, seen)) as client:
        result = await probe_mcp_endpoint("https://mcp.example.test/mcp", client=client)
    assert result.status != "error"
    (reason,) = _refused(result, "oauth_authorization_server")
    assert reason.startswith("invalid URL")
    assert all("oauth-authorization-server" not in u for u in seen)


async def test_invalid_url_in_fetch_is_recorded_not_raised(monkeypatch: pytest.MonkeyPatch) -> None:
    """Defence in depth: even if URL vetting let it through, httpx.InvalidURL from the request
    itself becomes a refused hop."""
    _idna_like_dns(monkeypatch)

    async def allow_everything(url: str, allow_private: bool) -> None:
        return None

    monkeypatch.setattr(mcp_probe, "_hop_refusal", allow_everything)
    async with httpx.AsyncClient(transport=_oauth_server("https://example.com/\x01", [])) as client:
        result = await probe_mcp_endpoint("https://mcp.example.test/mcp", client=client)
    (reason,) = _refused(result, "oauth_authorization_server")
    assert "non-printable" in reason


def _legacy_sse_server(endpoint: str, seen: list[str]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.method == "POST":
            return httpx.Response(405)
        if request.url.path == "/sse":
            body = f"event: endpoint\ndata: {endpoint}\n\n"
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, text=body)
        return httpx.Response(404)

    return httpx.MockTransport(handler)


@pytest.mark.parametrize("vetting", ["real", "bypassed"])
async def test_legacy_sse_endpoint_with_control_char_is_a_refused_hop(
    monkeypatch: pytest.MonkeyPatch, vetting: str
) -> None:
    _idna_like_dns(monkeypatch)
    if vetting == "bypassed":

        async def allow_everything(url: str, allow_private: bool) -> None:
            return None

        monkeypatch.setattr(mcp_probe, "_hop_refusal", allow_everything)
    seen: list[str] = []
    async with httpx.AsyncClient(transport=_legacy_sse_server("/msg\x01", seen)) as client:
        result = await probe_mcp_endpoint("https://mcp.example.test/sse", client=client)
    hops = result.to_dict()["evidence"]["refused_hops"]
    assert any("invalid URL" in hop["reason"] or "non-printable" in hop["reason"] for hop in hops)
    assert all("/msg" not in u for u in seen)


@pytest.mark.parametrize("content_type", ["application/json", "text/event-stream"])
async def test_probe_deeply_nested_json_is_invalid(
    monkeypatch: pytest.MonkeyPatch, content_type: str
) -> None:
    """`b"[" * 100000` as the initialize reply, the OAuth metadata and a legacy SSE message:
    RecursionError from json.loads is treated as invalid JSON."""
    _idna_like_dns(monkeypatch)
    body = _DEEP if content_type == "application/json" else b"event: message\ndata: " + _DEEP + b"\n\n"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": content_type}, content=body)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_mcp_endpoint("https://mcp.example.test/mcp", client=client)
    evidence = result.to_dict()["evidence"]
    assert "oauth_metadata" not in evidence  # the nested protected-resource body was not a dict
    assert result.status in ("ok", "warn", "fail", "error")


async def test_probe_deeply_nested_json_in_legacy_sse_message(monkeypatch: pytest.MonkeyPatch) -> None:
    _idna_like_dns(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/sse" and request.method == "GET":
            body = b"event: endpoint\ndata: /msg\n\nevent: message\ndata: " + _DEEP + b"\n\n"
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)
        if request.url.path == "/msg":
            return httpx.Response(202)
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_mcp_endpoint("https://mcp.example.test/sse", client=client)
    assert result.to_dict()["evidence"]["transport"] == "legacy-sse"
