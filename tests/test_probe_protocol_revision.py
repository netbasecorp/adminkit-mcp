"""The probe against both MCP protocol eras (spec revisions 2025-11-25 and 2026-07-28).

2025-11-25 and earlier open with an `initialize` handshake; 2026-07-28 removed it: every
request carries `_meta["io.modelcontextprotocol/protocolVersion"]` plus the matching
`MCP-Protocol-Version` / `Mcp-Method` headers, and `server/discover` is mandatory. A
modern-only server rejects `initialize` (400 HeaderMismatch / UnsupportedProtocolVersion, or
404 method not found); the probe must then retry statelessly and still reach a verdict.

Every server here is a synthetic `httpx.MockTransport` handler modelled on the spec text (no
network); the target is a 127.0.0.1 literal probed with `allow_private=True`.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from adminkit_mcp.probe import mcp_probe
from adminkit_mcp.probe.mcp_probe import McpProbeResult, probe_mcp_endpoint

URL = "http://127.0.0.1:9/mcp"
TOOLS = [{"name": "search"}, {"name": "shell_exec"}]
META_VERSION = "io.modelcontextprotocol/protocolVersion"
ANONYMOUS_WITH_SHELL = {
    "mcp.no_auth_required",
    "mcp.no_tls",
    "mcp.tools_exposed_anonymously",
    "mcp.dangerous_tool_exposed",
}

Handler = Callable[[httpx.Request, dict[str, Any]], httpx.Response]


def _rpc_error(id_: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": id_, "error": error}


def _rpc_result(id_: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": id_, "result": result}


async def _probe(post: Handler) -> tuple[McpProbeResult, list[httpx.Request]]:
    """Probe URL; POST /mcp goes to `post(request, body)`, everything else (GET /sse, OAuth
    metadata) answers 404. Returns the result and every request the probe sent."""
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        if request.method == "POST" and request.url.path == "/mcp":
            return post(request, json.loads(request.content))
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_mcp_endpoint(URL, client=client, allow_private=True)
    return result, sent


def _methods(sent: list[httpx.Request]) -> list[str]:
    out = []
    for request in sent:
        if request.method == "POST":
            out.append(json.loads(request.content)["method"])
        else:
            out.append(f"{request.method} {request.url.path}")
    return out


def _ids(result: McpProbeResult) -> set[str]:
    return {f.id for f in result.findings}


# --- 2025-11-25 server (handshake era) -------------------------------------------------------


def legacy_2025_11_25_server(request: httpx.Request, body: dict[str, Any]) -> httpx.Response:
    """Stateful streamable HTTP per 2025-11-25: `initialize` mints `Mcp-Session-Id`, which
    every later request must carry; anything else without a session is a 400."""
    if body["method"] == "initialize":
        result = {
            "protocolVersion": "2025-11-25",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "legacy-fake", "version": "1.0"},
        }
        return httpx.Response(200, json=_rpc_result(body["id"], result), headers={"Mcp-Session-Id": "s-1"})
    if request.headers.get("mcp-session-id") != "s-1":
        return httpx.Response(400, json=_rpc_error(None, -32000, "Bad Request: No valid session ID provided"))
    if body["method"] == "tools/list":
        return httpx.Response(200, json=_rpc_result(body["id"], {"tools": TOOLS}))
    return httpx.Response(200, json=_rpc_error(body["id"], -32601, "Method not found"))


async def test_2025_11_25_server_negotiates_with_initialize() -> None:
    result, sent = await _probe(legacy_2025_11_25_server)
    assert _ids(result) == ANONYMOUS_WITH_SHELL
    assert result.evidence["transport"] == "streamable-http"
    assert result.evidence["protocol_era"] == "legacy"
    assert result.evidence["protocol_version"] == "2025-11-25"
    assert result.evidence["negotiated_protocol_version"] == "2025-11-25"
    assert result.evidence["server_info"] == {"name": "legacy-fake", "version": "1.0"}
    assert result.evidence["tool_names"] == ["search", "shell_exec"]
    assert "discover" not in result.evidence
    methods = _methods(sent)
    assert methods[:2] == ["initialize", "tools/list"]
    assert "server/discover" not in methods
    assert "tools/call" not in methods
    # The probe asks for the latest handshake-era revision it speaks.
    assert json.loads(sent[0].content)["params"]["protocolVersion"] == "2025-11-25"


# --- 2026-07-28-only server (stateless) ------------------------------------------------------


def modern_server(
    *,
    supported: tuple[str, ...] = ("2026-07-28",),
    initialize_reply: str = "header_mismatch",
    tools: list[dict[str, Any]] | None = None,
    seen_versions: list[str] | None = None,
) -> Handler:
    """A 2026-07-28 server validating requests as the spec's Streamable HTTP page says:
    `MCP-Protocol-Version` must be present and match `_meta`, `Mcp-Method` must match the
    body, unsupported versions get a 400 UnsupportedProtocolVersionError listing `supported`,
    unknown methods (`initialize`) a 404 -32601."""

    def handle(request: httpx.Request, body: dict[str, Any]) -> httpx.Response:
        id_ = body.get("id")
        header_version = request.headers.get("mcp-protocol-version")
        meta = (body.get("params") or {}).get("_meta") or {}
        if body["method"] == "initialize" and initialize_reply == "method_not_found":
            return httpx.Response(404, json=_rpc_error(id_, -32601, "Method not found"))
        if body["method"] == "initialize" and initialize_reply == "unsupported_version":
            data = {"supported": list(supported), "requested": body["params"].get("protocolVersion")}
            return httpx.Response(400, json=_rpc_error(id_, -32022, "Unsupported protocol version", data))
        if header_version is None or header_version != meta.get(META_VERSION):
            return httpx.Response(400, json=_rpc_error(id_, -32020, "Header mismatch"))
        if request.headers.get("mcp-method") != body["method"]:
            return httpx.Response(400, json=_rpc_error(id_, -32020, "Header mismatch"))
        if "io.modelcontextprotocol/clientCapabilities" not in meta:
            return httpx.Response(400, json=_rpc_error(id_, -32602, "Invalid params"))
        if seen_versions is not None:
            seen_versions.append(header_version)
        if header_version not in supported:
            data = {"supported": list(supported), "requested": header_version}
            return httpx.Response(400, json=_rpc_error(id_, -32022, "Unsupported protocol version", data))
        server_meta = {"io.modelcontextprotocol/serverInfo": {"name": "modern-fake", "version": "2.0"}}
        if body["method"] == "server/discover":
            result = {
                "resultType": "complete",
                "supportedVersions": list(supported),
                "capabilities": {"tools": {}},
                "_meta": server_meta,
                "ttlMs": 60000,
                "cacheScope": "public",
            }
            return httpx.Response(200, json=_rpc_result(id_, result))
        if body["method"] == "tools/list":
            result = {
                "resultType": "complete",
                "tools": TOOLS if tools is None else tools,
                "_meta": server_meta,
                "ttlMs": 60000,
                "cacheScope": "public",
            }
            # SSE reply, as a modern server may stream any response.
            text = f"data: {json.dumps(_rpc_result(id_, result))}\n\n"
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, text=text)
        return httpx.Response(404, json=_rpc_error(id_, -32601, "Method not found"))

    return handle


@pytest.mark.parametrize("initialize_reply", ["header_mismatch", "unsupported_version", "method_not_found"])
async def test_2026_07_28_only_server_is_probed_statelessly(initialize_reply: str) -> None:
    result, sent = await _probe(modern_server(initialize_reply=initialize_reply))
    assert result.status == "fail"
    assert _ids(result) == ANONYMOUS_WITH_SHELL
    evidence = result.evidence
    assert evidence["transport"] == "streamable-http"
    assert evidence["protocol_era"] == "modern"
    assert evidence["protocol_version"] == "2026-07-28"
    assert evidence["discover"] == {"status": 200, "supported_versions": ["2026-07-28"]}
    assert evidence["server_info"] == {"name": "modern-fake", "version": "2.0"}
    assert evidence["tool_names"] == ["search", "shell_exec"]
    assert evidence["initialize_status"] in (400, 404)
    assert "negotiated_protocol_version" not in evidence
    no_auth = next(f for f in result.findings if f.id == "mcp.no_auth_required")
    assert "`server/discover`" in no_auth.title
    methods = _methods(sent)
    assert methods[:3] == ["initialize", "server/discover", "tools/list"]
    assert "tools/call" not in methods
    assert "GET /sse" not in methods  # a modern server is not sent down the legacy SSE path
    for request in sent[1:3]:
        body = json.loads(request.content)
        assert request.headers["mcp-protocol-version"] == "2026-07-28"
        assert request.headers["mcp-method"] == body["method"]
        assert body["params"]["_meta"][META_VERSION] == "2026-07-28"
        assert "mcp-session-id" not in request.headers


async def test_2026_07_28_server_with_no_tools_is_still_anonymous() -> None:
    result, _ = await _probe(modern_server(tools=[]))
    assert _ids(result) == {"mcp.no_auth_required", "mcp.no_tls", "mcp.tools_exposed_anonymously"}
    assert result.evidence["tool_names"] == []


async def test_2026_07_28_server_requiring_auth_is_auth_required() -> None:
    """A modern server that 400s the handshake but 401s every real request."""

    def handle(request: httpx.Request, body: dict[str, Any]) -> httpx.Response:
        if body["method"] == "initialize":
            return httpx.Response(400, json=_rpc_error(body["id"], -32020, "Header mismatch"))
        return httpx.Response(401, headers={"www-authenticate": 'Bearer resource_metadata="x"'})

    result, sent = await _probe(handle)
    assert result.status == "warn"
    assert _ids(result) == {"mcp.no_tls"}
    assert result.evidence["auth_required"] is True
    assert result.evidence["www_authenticate"] == 'Bearer resource_metadata="x"'
    assert result.evidence["discover"] == {"status": 401}
    assert "tools/list" not in _methods(sent)


async def test_unsupported_version_is_retried_with_a_mutual_version(monkeypatch: pytest.MonkeyPatch) -> None:
    """UnsupportedProtocolVersionError -> retry with a version from `supported` the probe speaks."""
    monkeypatch.setattr(mcp_probe, "_MODERN_PROTOCOL_VERSIONS", ("2099-01-01", "2026-07-28"))
    seen: list[str] = []
    result, _ = await _probe(modern_server(seen_versions=seen))
    assert seen == ["2099-01-01", "2026-07-28", "2026-07-28"]  # discover, discover retry, tools/list
    assert result.evidence["protocol_version"] == "2026-07-28"
    assert _ids(result) == ANONYMOUS_WITH_SHELL


# --- a server that rejects both eras -> a clear error result ---------------------------------


async def test_server_with_no_common_version_is_a_clear_error() -> None:
    """Rejects `initialize` and the 2026-07-28 request alike: only a future revision is spoken."""
    supported = tuple(f"2099-01-{d:02d}" for d in range(1, 31))  # hostile length: capped at 20
    result, sent = await _probe(modern_server(supported=supported, initialize_reply="unsupported_version"))
    assert result.status == "error"
    assert result.score is None
    assert result.findings == []
    assert "no MCP protocol version in common" in result.summary
    assert "2099-01-01" in result.summary
    assert "2026-07-28" in result.summary
    evidence = result.evidence
    assert evidence["protocol_era"] == "modern"
    assert evidence["initialize_status"] == 400
    assert "initialize_jsonrpc_error" not in evidence
    assert evidence["discover"]["status"] == 400
    assert evidence["discover"]["jsonrpc_error"]["code"] == -32022
    assert evidence["discover"]["supported_versions"] == list(supported[:20])
    assert "auth_required" not in evidence
    methods = _methods(sent)
    assert "tools/list" not in methods
    assert "GET /sse" not in methods


async def test_modern_header_rejection_of_discover_is_a_clear_error() -> None:
    def handle(request: httpx.Request, body: dict[str, Any]) -> httpx.Response:
        return httpx.Response(400, json=_rpc_error(body["id"], -32020, "Header mismatch"))

    result, sent = await _probe(handle)
    assert result.status == "error"
    assert result.findings == []
    assert "`server/discover` returned JSON-RPC error -32020: Header mismatch" in result.summary
    assert result.evidence["protocol_era"] == "modern"
    assert "GET /sse" not in _methods(sent)


async def test_server_rejecting_both_without_modern_error_is_an_error() -> None:
    """400 with no recognisable body to `initialize` and to `server/discover`: neither era."""
    result, sent = await _probe(lambda request, body: httpx.Response(400))
    assert result.status == "error"
    assert result.findings == []
    assert "`initialize` returned HTTP 400" in result.summary
    assert result.evidence["initialize_status"] == 400
    assert "protocol_era" not in result.evidence
    assert _methods(sent)[:3] == ["initialize", "server/discover", "GET /sse"]


async def test_discover_result_without_supported_versions_is_not_modern() -> None:
    """A 200 that is not a DiscoverResult does not count as a modern server."""

    def handle(request: httpx.Request, body: dict[str, Any]) -> httpx.Response:
        if body["method"] == "initialize":
            return httpx.Response(400)
        return httpx.Response(200, json=_rpc_result(body["id"], {}))

    result, _ = await _probe(handle)
    assert result.status == "error"
    assert "mcp.no_auth_required" not in _ids(result)
    assert "protocol_era" not in result.evidence


async def test_dual_era_server_stays_on_initialize() -> None:
    """A server that answers `initialize` is probed in the handshake era; no discover is sent."""

    def handle(request: httpx.Request, body: dict[str, Any]) -> httpx.Response:
        if body["method"] == "initialize":
            return httpx.Response(200, json=_rpc_result(body["id"], {"protocolVersion": "2025-11-25"}))
        return modern_server()(request, body)

    result, sent = await _probe(handle)
    assert result.evidence["protocol_era"] == "legacy"
    assert result.evidence["protocol_version"] == "2025-11-25"
    assert "server/discover" not in _methods(sent)
