"""The probe recognises an SSE reply by its media type, which is case-insensitive (RFC 9110
§8.3.1) and may carry parameters: both the streamable-HTTP body reader and the legacy `/sse`
session must accept `Text/Event-Stream; charset=utf-8`.

Streamable HTTP goes through `httpx.MockTransport` (no network); the legacy session uses the
`fake_mcp_server` fixture, bound to 127.0.0.1 only and probed with `allow_private=True`.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from adminkit_mcp.probe.mcp_probe import probe_mcp_endpoint
from fakes.fake_mcp_server import FakeMcpConfig

URL = "http://127.0.0.1:9/mcp"
CONTENT_TYPES = ("TEXT/EVENT-STREAM", "Text/Event-Stream; charset=utf-8", " text/event-stream ;charset=UTF-8")


@pytest.mark.parametrize("content_type", CONTENT_TYPES)
async def test_probe_sse_content_type_is_case_insensitive(content_type: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/mcp":
            body = json.loads(request.content)
            result: dict[str, Any]
            if body["method"] == "initialize":
                result = {"protocolVersion": "2025-11-25", "serverInfo": {"name": "fake", "version": "0"}}
            elif body["method"] == "tools/list":
                result = {"tools": [{"name": "search"}]}
            else:
                return httpx.Response(202)
            event = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": result})
            return httpx.Response(200, headers={"content-type": content_type}, text=f"data: {event}\n\n")
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_mcp_endpoint(URL, client=client, allow_private=True)
    assert result.evidence["transport"] == "streamable-http"
    assert result.evidence["server_info"] == {"name": "fake", "version": "0"}
    assert "search" in result.to_dict()["evidence"]["tool_names"]


@pytest.mark.parametrize("content_type", CONTENT_TYPES)
async def test_probe_legacy_sse_content_type_is_case_insensitive(
    fake_mcp_server: Callable[[FakeMcpConfig], str],
    content_type: str,
) -> None:
    config = FakeMcpConfig(
        tool_names=("search",),
        support_streamable_http=False,
        support_legacy_sse=True,
        sse_content_type=content_type,
    )
    base_url = fake_mcp_server(config)
    result = await probe_mcp_endpoint(base_url + "/mcp", allow_private=True)
    assert result.evidence["transport"] == "legacy-sse"
    assert "tools/list" in config.received_methods


async def test_probe_non_sse_media_type_is_not_read_as_sse() -> None:
    """A media type that merely contains the SSE one is not SSE."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/mcp":
            body = json.loads(request.content)
            reply = {"jsonrpc": "2.0", "id": body["id"], "result": {"protocolVersion": "2025-11-25"}}
            event = json.dumps(reply)
            return httpx.Response(
                200, headers={"content-type": "application/x-text/event-stream"}, text=f"data: {event}\n\n"
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_mcp_endpoint(URL, client=client, allow_private=True)
    assert result.status == "error"
    assert "server_info" not in result.evidence
