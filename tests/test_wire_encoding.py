"""The 8 MiB response cap (API client) and the probe's byte caps count bytes on the wire, so they
must never let httpx decompress: httpx inflates each compressed network read with no limit, and a
~64 KiB gzip stream can inflate to 64 MiB inside one decoded chunk before any cap fires. Both
clients ask for `Accept-Encoding: identity` and refuse a body with any other `Content-Encoding`
unread. The "hostile" servers below are synthetic: an asyncio server on 127.0.0.1 and
`httpx.MockTransport` streams; no real host is contacted.
"""

from __future__ import annotations

import asyncio
import tracemalloc
import zlib
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest

from adminkit_mcp.bounds import MAX_RESPONSE_BYTES
from adminkit_mcp.client import RESPONSE_ENCODED, AdminKitClient, ApiOutage, ApiRateLimited
from adminkit_mcp.config import Settings
from adminkit_mcp.probe.mcp_probe import probe_mcp_endpoint
from adminkit_mcp.tools.dns_lookup import dns_lookup
from fakes.fake_api import all_not_implemented_api

API = "https://api.adminkit.net"
SITE = "https://adminkit.net"
INFLATED = 64 * 1024 * 1024  # what the bomb below decompresses to
SLACK = 64 * 1024


def _gzip_bomb(size: int = INFLATED) -> bytes:
    """`size` zero bytes, gzip-compressed (about 1/1000 of `size`), built a MiB at a time."""
    comp = zlib.compressobj(9, zlib.DEFLATED, 31)
    block = bytes(1024 * 1024)
    parts = [comp.compress(block) for _ in range(size // len(block))]
    parts.append(comp.flush())
    return b"".join(parts)


BOMB = _gzip_bomb()


def test_bomb_really_inflates_past_the_cap() -> None:
    assert len(BOMB) < 128 * 1024
    inflated = zlib.decompressobj(31).decompress(BOMB, MAX_RESPONSE_BYTES + 1)
    assert len(inflated) > MAX_RESPONSE_BYTES


class _BombServer:
    """127.0.0.1 HTTP/1.1 server answering every request with the gzip bomb, whatever the
    request's Accept-Encoding said (a hostile probed MCP server). Records each request's
    Accept-Encoding header and how many body bytes it managed to send."""

    def __init__(self, content_type: str) -> None:
        self.content_type = content_type
        self.accept_encodings: list[str | None] = []
        self.bytes_sent = 0
        self.server: asyncio.Server | None = None

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
            headers = dict(
                (name.strip().lower(), value.strip())
                for name, _, value in (line.partition(":") for line in head.split("\r\n")[1:] if line)
            )
            self.accept_encodings.append(headers.get("accept-encoding"))
            length = int(headers.get("content-length", "0") or "0")
            if length:
                await reader.readexactly(length)
            writer.write(
                (
                    "HTTP/1.1 200 OK\r\n"
                    f"Content-Type: {self.content_type}\r\n"
                    "Content-Encoding: gzip\r\n"
                    f"Content-Length: {len(BOMB)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode()
            )
            for start in range(0, len(BOMB), 4096):
                writer.write(BOMB[start : start + 4096])
                await writer.drain()
                self.bytes_sent += 4096
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    async def __aenter__(self) -> str:
        self.server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
        port = self.server.sockets[0].getsockname()[1]
        return f"http://127.0.0.1:{port}"

    async def __aexit__(self, *exc: object) -> None:
        assert self.server is not None
        self.server.close()
        await self.server.wait_closed()


def _limit_notes(payload: dict[str, Any]) -> list[dict[str, Any]]:
    return list(payload["evidence"].get("limits", []))


@pytest.mark.parametrize("content_type", ["application/json", "text/event-stream"])
async def test_probe_gzip_bomb_refused_without_inflating(content_type: str) -> None:
    server = _BombServer(content_type)
    async with server as base:
        tracemalloc.start()
        try:
            result = await probe_mcp_endpoint(base + "/mcp", allow_private=True, timeout=10.0, deadline=15.0)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
    payload = result.to_dict()

    # Every request asked for an uncompressed reply.
    assert server.accept_encodings
    assert set(server.accept_encodings) == {"identity"}
    # The compressed body was refused by its header, not inflated and then capped.
    notes = [note for note in _limit_notes(payload) if note["limit"] == "content_encoding"]
    assert notes, payload
    assert notes[0]["hop"] == "initialize"
    assert notes[0]["detail"] == "response uses a Content-Encoding other than identity; body not read"
    assert "gzip" not in str(payload)  # the server-controlled header value is never repeated
    assert peak <= MAX_RESPONSE_BYTES + SLACK
    assert peak < 4 * 1024 * 1024  # in practice nowhere near the cap


async def test_probe_legacy_sse_gzip_stream_refused() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["accept-encoding"] == "identity"
        if request.method == "POST":
            return httpx.Response(405)
        return httpx.Response(
            200,
            headers={"Content-Type": "text/event-stream", "Content-Encoding": "gzip"},
            stream=_CountingStream([BOMB]),
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        result = await probe_mcp_endpoint("https://mcp.example.test/sse", client=http, allow_private=True)
    hops = [note["hop"] for note in _limit_notes(result.to_dict()) if note["limit"] == "content_encoding"]
    assert hops[0] == "sse_stream"


class _CountingStream(httpx.AsyncByteStream):
    """Response body that records how many bytes the client pulled from it."""

    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks
        self.pulled = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self.chunks:
            self.pulled += len(chunk)
            yield chunk


def _recording_client(
    seen: list[httpx.Request], *, base_url: str, status: int = 200, stream: _CountingStream | None = None
) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if stream is None:
            return httpx.Response(status, json={"status": "ok"})
        return httpx.Response(
            status, headers={"Content-Type": "application/json", "Content-Encoding": "gzip"}, stream=stream
        )

    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url=base_url)


async def test_api_client_sends_identity_encoding() -> None:
    seen: list[httpx.Request] = []
    client = AdminKitClient(_recording_client(seen, base_url=API), _recording_client(seen, base_url=SITE))
    try:
        await client.call_api("POST", "/v1/check/dns", json={"target": "example.com"})
        await client.call_api("GET", "/v1/assets", headers={"Accept-Encoding": "gzip"})  # still identity
        await client.call_site("/api/dns", params={"name": "example.com"})
    finally:
        await client.aclose()
    assert [r.headers["accept-encoding"] for r in seen] == ["identity"] * 3

    # The `from_settings` clients' own defaults ask for identity too (httpx would offer gzip).
    built = AdminKitClient.from_settings(Settings())
    try:
        for http in (built._api_client, built._site_client):
            assert http.build_request("GET", "/x").headers["accept-encoding"] == "identity"
    finally:
        await built.aclose()


async def test_api_client_refuses_compressed_body_unread() -> None:
    seen: list[httpx.Request] = []
    stream = _CountingStream([BOMB])
    api = _recording_client(seen, base_url=API, stream=stream)
    client = AdminKitClient(api, all_not_implemented_api(base_url=SITE))
    try:
        with pytest.raises(ApiOutage) as info:
            await client.call_api("GET", "/v1/x")
    finally:
        await client.aclose()
    assert info.value.detail == RESPONSE_ENCODED
    assert stream.pulled == 0


async def test_api_client_compressed_error_body_keeps_status_mapping() -> None:
    seen: list[httpx.Request] = []
    stream = _CountingStream([BOMB])
    api = _recording_client(seen, base_url=API, status=429, stream=stream)
    client = AdminKitClient(api, all_not_implemented_api(base_url=SITE))
    try:
        with pytest.raises(ApiRateLimited) as info:
            await client.call_api("GET", "/v1/x")
    finally:
        await client.aclose()
    assert info.value.retry_after_seconds is None
    assert stream.pulled == 0


async def test_compressed_site_fallback_is_an_outage_for_tools() -> None:
    seen: list[httpx.Request] = []
    site = _recording_client(seen, base_url=SITE, stream=_CountingStream([BOMB]))
    client = AdminKitClient(all_not_implemented_api(), site)
    try:
        result = await dns_lookup(client, "example.com")
    finally:
        await client.aclose()
    assert result.status == "not_available"


async def test_identity_content_encoding_is_read_normally() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            content=b'{"ok": true}',
            headers={"Content-Type": "application/json", "Content-Encoding": "identity"},
        )

    api = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url=API)
    client = AdminKitClient(api, all_not_implemented_api(base_url=SITE))
    try:
        response = await client.call_api("GET", "/v1/x")
    finally:
        await client.aclose()
    assert response.json() == {"ok": True}
