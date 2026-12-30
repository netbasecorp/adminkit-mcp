"""`probe_mcp_endpoint` turns a URL that cannot be probed (not http(s), bad IPv6 literal, port
out of range, no host) into an `error` result before any DNS lookup or connection."""

from __future__ import annotations

import socket

import httpx
import pytest

from adminkit_mcp.probe import targets
from adminkit_mcp.probe.mcp_probe import probe_mcp_endpoint, url_without_secrets
from adminkit_mcp.probe.targets import probe_url_problem

INVALID_URLS = [
    "http://[::1",
    "https://host:99999/",
    "ftp://example.test/",
    "http://host:abc/mcp",
    "mcp.example.test/mcp",
    "http:///mcp",
    "",
]


def _no_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []

    def fake_getaddrinfo(host: str, *args: object, **kwargs: object) -> list[object]:
        calls.append(host)
        raise AssertionError(f"unexpected DNS lookup for {host!r}")

    monkeypatch.setattr(targets, "_system_getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    return calls


@pytest.mark.parametrize("url", INVALID_URLS)
@pytest.mark.parametrize("allow_private", [False, True])
async def test_invalid_url_is_error_without_network(
    url: str, allow_private: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    dns_calls = _no_network(monkeypatch)
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(500)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_mcp_endpoint(url, client=client, allow_private=allow_private)
    assert result.status == "error"
    assert result.summary.startswith("invalid URL: ")
    assert result.score is None
    assert result.findings == []
    # Reported without credentials; an unparsable URL becomes `<url>`.
    assert result.url == url_without_secrets(url)
    assert requests == []
    assert dns_calls == []


async def test_invalid_url_without_injected_client(monkeypatch: pytest.MonkeyPatch) -> None:
    """The path the MCP tool and the GitHub Action take (no injected client)."""
    dns_calls = _no_network(monkeypatch)
    for url in ("http://[::1", "https://host:99999/", "ftp://example.test/"):
        result = await probe_mcp_endpoint(url)
        assert result.status == "error", url
        assert result.summary.startswith("invalid URL: "), result.summary
    assert dns_calls == []


@pytest.mark.parametrize(
    ("url", "fragment"),
    [
        ("http://[::1", "IPv6"),
        ("https://host:99999/", "out of range"),
        ("ftp://example.test/", "'ftp'"),
        ("http:///mcp", "no host"),
    ],
)
def test_probe_url_problem_explains(url: str, fragment: str) -> None:
    problem = probe_url_problem(url)
    assert problem is not None and fragment in problem


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:9999/mcp",
        "https://mcp.example.test/mcp",
        "HTTPS://MCP.example.test:8443/sse",
        "http://[::1]:8080/mcp",
        "https://user@mcp.example.test/mcp?x=1",
    ],
)
def test_probe_url_problem_accepts_valid(url: str) -> None:
    assert probe_url_problem(url) is None


async def test_valid_url_still_probed() -> None:
    """A valid URL is unchanged: it reaches the transport and gets a normal verdict."""
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(401, headers={"www-authenticate": "Bearer"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_mcp_endpoint("http://127.0.0.1:9/mcp", client=client, allow_private=True)
    assert seen
    assert result.status != "error"
    assert not result.summary.startswith("invalid URL")


@pytest.mark.parametrize("endpoint", ["http://[::1", "http://mcp.example.test:99999/msg"])
async def test_malformed_sse_message_endpoint_is_refused(endpoint: str) -> None:
    """A server-supplied legacy SSE endpoint that does not parse is a refused hop, not a crash."""
    posts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            posts.append(str(request.url))
            return httpx.Response(405)
        if request.url.path == "/sse":
            body = f"event: endpoint\ndata: {endpoint}\n\n"
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, text=body)
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_mcp_endpoint("http://127.0.0.1:9/sse", client=client, allow_private=True)
    hops = result.evidence["refused_hops"]
    assert hops[0]["hop"] == "sse_message_endpoint"
    assert "not a valid URL" in hops[0]["reason"]
    assert all("/msg" not in p and "[::1" not in p for p in posts)
