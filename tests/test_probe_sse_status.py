"""Streamable-HTTP replies the probe must read correctly: SSE bodies whose first event is not
the response, unexpected `initialize` statuses, and JSON-RPC errors to `initialize`.

HTTP goes through `httpx.MockTransport` (synthetic replies, no network) or, for the CLI case, one
stdlib listener on 127.0.0.1; targets are 127.0.0.1 literals probed with `allow_private=True`.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpx
import pytest

from adminkit_mcp.cli import main
from adminkit_mcp.probe.mcp_probe import McpProbeResult, probe_mcp_endpoint

URL = "http://127.0.0.1:9/mcp"
TOOLS = [{"name": "search"}, {"name": "shell_exec"}]
INIT_RESULT = {"protocolVersion": "2025-11-25", "serverInfo": {"name": "fake", "version": "0"}}
Reply = Callable[[int], httpx.Response]


def _sse(*events: str) -> httpx.Response:
    return httpx.Response(200, headers={"content-type": "text/event-stream"}, text="".join(events))


def _event(payload: Any, *, event_id: str | None = None) -> str:
    head = f"id: {event_id}\n" if event_id is not None else ""
    return f"{head}data: {json.dumps(payload)}\n\n"


PRIMING = "id: 0\ndata:\n\n"  # MCP 2025-11-25: an event id with empty data, sent before the reply
NOTIFICATION = _event({"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info"}})
SERVER_REQUEST = _event({"jsonrpc": "2.0", "id": 2, "method": "roots/list"})


def _result(id_: int, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": id_, "result": result}


def _plain_json(payload: Any) -> httpx.Response:
    return httpx.Response(200, json=payload)


async def _probe(
    initialize: Reply, tools_list: Reply | None = None, other: int = 404
) -> tuple[McpProbeResult, list[str]]:
    """Probe URL; `initialize` / `tools_list` build the reply from the request id, every
    other request (legacy /sse, OAuth metadata) answers `other`."""
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/mcp":
            body = json.loads(request.content)
            seen.append(body["method"])
            if body["method"] == "initialize":
                return initialize(body["id"])
            if body["method"] == "tools/list" and tools_list is not None:
                return tools_list(body["id"])
        seen.append(f"{request.method} {request.url.path}")
        return httpx.Response(other)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_mcp_endpoint(URL, client=client, allow_private=True)
    return result, seen


def _ids(result: McpProbeResult) -> set[str]:
    return {f.id for f in result.findings}


ANONYMOUS_WITH_SHELL = {
    "mcp.no_auth_required",
    "mcp.no_tls",
    "mcp.tools_exposed_anonymously",
    "mcp.dangerous_tool_exposed",
}


async def test_plain_json_baseline_reports_dangerous_tool() -> None:
    result, _ = await _probe(
        lambda i: _plain_json(_result(i, INIT_RESULT)), lambda i: _plain_json(_result(i, {"tools": TOOLS}))
    )
    assert _ids(result) == ANONYMOUS_WITH_SHELL


async def test_priming_event_before_initialize_response_is_skipped() -> None:
    result, _ = await _probe(
        lambda i: _sse(PRIMING, _event(_result(i, INIT_RESULT), event_id="1")),
        lambda i: _sse(PRIMING, _event(_result(i, {"tools": TOOLS}), event_id="2")),
    )
    assert _ids(result) == ANONYMOUS_WITH_SHELL
    assert result.evidence["tool_names"] == ["search", "shell_exec"]
    assert result.evidence["server_info"] == INIT_RESULT["serverInfo"]
    assert result.evidence["negotiated_protocol_version"] == "2025-11-25"
    assert result.status == "fail"


async def test_notification_before_tools_list_response_is_skipped() -> None:
    result, _ = await _probe(
        lambda i: _sse(NOTIFICATION, _event(_result(i, INIT_RESULT))),
        lambda i: _sse(NOTIFICATION, SERVER_REQUEST, _event(_result(i, {"tools": TOOLS}))),
    )
    assert _ids(result) == ANONYMOUS_WITH_SHELL
    assert result.evidence["tool_names"] == ["search", "shell_exec"]


async def test_response_to_another_id_and_bad_json_are_skipped() -> None:
    result, _ = await _probe(
        lambda i: _sse("data: {not json\n\n", _event(_result(i + 100, {})), _event(_result(i, INIT_RESULT))),
        lambda i: _sse(_event(_result(i + 100, {"tools": []})), _event(_result(i, {"tools": TOOLS}))),
    )
    assert result.evidence["tool_names"] == ["search", "shell_exec"]
    assert "mcp.dangerous_tool_exposed" in _ids(result)


async def test_sse_without_matching_response_lists_no_tools() -> None:
    result, _ = await _probe(
        lambda i: _sse(PRIMING, _event(_result(i, INIT_RESULT))),
        lambda i: _sse(PRIMING, NOTIFICATION),
    )
    assert "tool_names" not in result.evidence
    assert _ids(result) == {"mcp.no_auth_required", "mcp.no_tls"}


@pytest.mark.parametrize("status", [500, 502, 503, 400, 418])
async def test_unexpected_initialize_status_is_error_not_auth_required(status: int) -> None:
    result, seen = await _probe(lambda i: httpx.Response(status), other=status)
    assert result.status == "error"
    assert result.score is None
    assert result.findings == []
    assert result.evidence["initialize_status"] == status
    assert "auth_required" not in result.evidence
    assert f"HTTP {status}" in result.summary
    assert "GET /sse" in seen  # a legacy-SSE-only server got its chance first


def test_500_initialize_cli_exits_non_zero(capsys: pytest.CaptureFixture[str]) -> None:
    """End to end over a real 127.0.0.1 listener that answers 500 to everything."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 -- stdlib signature
            pass

        def _fail(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length", "0") or "0"))
            self.send_response(500)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST = _fail  # noqa: N815 -- stdlib handler method names

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        exit_code = main(["probe", f"http://127.0.0.1:{server.server_address[1]}/mcp", "--allow-private"])
    finally:
        server.shutdown()
        server.server_close()
    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert payload["status"] == "error"
    assert payload["score"] is None
    assert payload["evidence"]["initialize_status"] == 500


async def test_500_initialize_with_legacy_sse_server_uses_legacy() -> None:
    """A 500 on the streamable POST does not hide an anonymous legacy-SSE server."""
    sse_body = "event: endpoint\ndata: /messages\n\n" + _event(_result(1, INIT_RESULT))
    sse_body += _event(_result(2, {"tools": TOOLS}))

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/sse":
            return _sse(sse_body)
        if request.method == "POST" and request.url.path == "/messages":
            return httpx.Response(202)
        if request.method == "POST" and request.url.path == "/mcp":
            return httpx.Response(500)
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_mcp_endpoint(URL, client=client, allow_private=True)
    assert result.evidence["transport"] == "legacy-sse"
    assert _ids(result) == ANONYMOUS_WITH_SHELL


async def test_legacy_initialize_5xx_is_error_not_anonymous() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/sse":
            return _sse("event: endpoint\ndata: /messages\n\n")
        if request.method == "POST" and request.url.path == "/messages":
            return httpx.Response(502)
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_mcp_endpoint(URL, client=client, allow_private=True)
    assert result.status == "error"
    assert result.evidence["initialize_status"] == 502
    assert "mcp.no_auth_required" not in _ids(result)


@pytest.mark.parametrize("as_sse", [False, True])
async def test_jsonrpc_auth_error_to_initialize_is_auth_required(as_sse: bool) -> None:
    def init(i: int) -> httpx.Response:
        payload = {"jsonrpc": "2.0", "id": i, "error": {"code": -32001, "message": "Unauthorized"}}
        return _sse(PRIMING, _event(payload)) if as_sse else _plain_json(payload)

    result, seen = await _probe(init)
    assert "mcp.no_auth_required" not in _ids(result)
    assert _ids(result) == {"mcp.no_tls"}
    assert result.evidence["auth_required"] is True
    assert result.evidence["initialize_jsonrpc_error"] == {"code": -32001, "message": "Unauthorized"}
    assert "tools/list" not in seen


async def test_jsonrpc_non_auth_error_to_initialize_is_error() -> None:
    result, seen = await _probe(
        lambda i: _plain_json(
            {"jsonrpc": "2.0", "id": i, "error": {"code": -32603, "message": "Internal error"}}
        )
    )
    assert result.status == "error"
    assert result.findings == []
    assert "mcp.no_auth_required" not in _ids(result)
    assert result.evidence["initialize_status"] == 200
    assert result.evidence["initialize_jsonrpc_error"] == {"code": -32603, "message": "Internal error"}
    assert "-32603" in result.summary
    assert "tools/list" not in seen


async def test_401_and_404_handling_is_unchanged() -> None:
    result, _ = await _probe(lambda i: httpx.Response(401, headers={"www-authenticate": "Bearer"}))
    assert result.evidence["auth_required"] is True
    assert result.evidence["www_authenticate"] == "Bearer"
    assert result.status == "warn"

    result, seen = await _probe(lambda i: httpx.Response(404))
    assert result.status == "error"
    assert "initialize_status" not in result.evidence
    assert "GET /sse" in seen
