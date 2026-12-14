"""Legacy HTTP+SSE verdicts backed by what the stream showed (parity with `checks/`
`mcp.legacy_sse_no_auth`): a 2xx to the `initialize` POST without a JSON-RPC result on the stream,
or a stream with no `endpoint` event, is not anonymous `initialize` access and not "auth required";
only the anonymous stream itself is reported.

No network: `httpx.MockTransport` with synthetic replies; the target is a 127.0.0.1 literal probed
with `allow_private=True`. The streamable-HTTP `initialize` gets 404 so the legacy path runs.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from adminkit_mcp.probe.mcp_probe import McpProbeResult, ProbeLimits, probe_mcp_endpoint

URL = "http://127.0.0.1:9/mcp"
SSE_URL = "http://127.0.0.1:9/sse"
INIT_RESULT = {"protocolVersion": "2024-11-05", "serverInfo": {"name": "fake-legacy", "version": "1.2"}}
ENDPOINT = "event: endpoint\ndata: /messages\n\n"
NO_RESULT = "legacy SSE `initialize` got HTTP 202 but no JSON-RPC result on the stream"
NO_ENDPOINT = "legacy SSE stream sent no `endpoint` event"


def _message(payload: Any) -> str:
    return f"event: message\ndata: {json.dumps(payload)}\n\n"


def _sse(body: str) -> httpx.Response:
    return httpx.Response(200, headers={"content-type": "text/event-stream"}, text=body)


async def _probe(
    sse: httpx.Response, message_status: int = 202, limits: ProbeLimits | None = None
) -> tuple[McpProbeResult, list[str]]:
    """GET /sse answers `sse`; every POST to /messages answers `message_status`."""
    posted: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/sse":
            return sse
        if request.method == "POST" and request.url.path == "/messages":
            posted.append(json.loads(request.content)["method"])
            return httpx.Response(message_status, headers={"www-authenticate": 'Bearer realm="x"'})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_mcp_endpoint(URL, client=client, allow_private=True, limits=limits)
    return result, posted


def _ids(result: McpProbeResult) -> set[str]:
    return {f.id for f in result.findings}


def _assert_stream_only(result: McpProbeResult, incomplete: str) -> None:
    assert _ids(result) == {"mcp.legacy_sse_no_auth", "mcp.no_tls"}
    finding = next(f for f in result.findings if f.id == "mcp.legacy_sse_no_auth")
    assert finding.severity == "high"
    assert finding.title == "Legacy MCP SSE transport opens a stream without authentication"
    assert finding.detail == f"GET {SSE_URL} returned 200 text/event-stream with no credentials."
    assert "disable the deprecated SSE transport" in finding.fix_hint
    assert result.evidence["transport"] == "legacy-sse"
    assert result.evidence["sse_status"] == 200
    assert result.evidence["incomplete"] == incomplete
    assert result.evidence["auth_required"] is not True
    assert result.evidence["auth_required"] is not False
    assert "server_info" not in result.evidence
    assert result.status == "fail"
    assert result.score == 100 - 25 - 15
    json.dumps(result.to_dict())


async def test_legacy_init_2xx_without_result_is_not_no_auth_required() -> None:
    result, posted = await _probe(_sse(ENDPOINT + ": ping\n\n"))
    assert "mcp.no_auth_required" not in _ids(result)
    _assert_stream_only(result, NO_RESULT)
    assert result.evidence["initialize_status"] == 202
    assert posted == ["initialize"]  # no `tools/list` on a session that never initialized


async def test_legacy_init_2xx_with_only_other_messages_is_not_no_auth_required() -> None:
    """Responses to other ids and notifications are no `initialize` result (max-events bound)."""
    noise = _message({"jsonrpc": "2.0", "id": 7, "result": INIT_RESULT})
    noise += _message({"jsonrpc": "2.0", "method": "notifications/message", "params": {}}) * 12
    noise += _message({"jsonrpc": "2.0", "id": 1, "result": INIT_RESULT})  # after the 10-event bound
    result, _ = await _probe(_sse(ENDPOINT + noise))
    _assert_stream_only(result, NO_RESULT)


async def test_legacy_init_2xx_with_jsonrpc_error_is_not_no_auth_required() -> None:
    error = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32603, "message": "Internal error"}}
    result, posted = await _probe(_sse(ENDPOINT + _message(error)))
    assert "mcp.no_auth_required" not in _ids(result)
    _assert_stream_only(result, NO_RESULT)
    assert result.evidence["initialize_jsonrpc_error"] == {"code": -32603, "message": "Internal error"}
    assert posted == ["initialize"]


async def test_legacy_init_result_still_reports_no_auth_required() -> None:
    body = ENDPOINT + _message({"jsonrpc": "2.0", "id": 1, "result": INIT_RESULT})
    body += _message({"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "run_cmd"}]}})
    result, posted = await _probe(_sse(body))
    assert _ids(result) == {
        "mcp.no_auth_required",
        "mcp.no_tls",
        "mcp.tools_exposed_anonymously",
        "mcp.dangerous_tool_exposed",
    }
    no_auth = next(f for f in result.findings if f.id == "mcp.no_auth_required")
    assert no_auth.detail == "`initialize` returned HTTP 202 with no credentials presented."
    evidence = result.evidence
    assert evidence["auth_required"] is False
    assert evidence["initialize_status"] == 202
    assert evidence["server_info"] == {"name": "fake-legacy", "version": "1.2"}
    assert evidence["negotiated_protocol_version"] == "2024-11-05"
    assert evidence["protocol_era"] == "legacy"
    assert evidence["protocol_version"] == "2024-11-05"
    assert evidence["tool_names"] == ["run_cmd"]
    assert "incomplete" not in evidence
    assert posted == ["initialize", "tools/list"]


@pytest.mark.parametrize(
    ("body", "limits"),
    [
        pytest.param(": ping\n\n" * 3, None, id="stream-ends"),
        pytest.param(_message({"jsonrpc": "2.0", "method": "x"}) * 5, None, id="only-messages"),
        pytest.param(": ping\n" * 4096, ProbeLimits(max_sse_stream_bytes=4096), id="stream-cap"),
    ],
)
async def test_legacy_stream_without_endpoint_event_is_not_auth_required(
    body: str, limits: ProbeLimits | None
) -> None:
    result, posted = await _probe(_sse(body), limits=limits)
    assert "mcp.no_auth_required" not in _ids(result)
    _assert_stream_only(result, NO_ENDPOINT)
    assert "initialize_status" not in result.evidence
    assert posted == []
    if limits is not None:
        assert result.evidence["limits"][0]["limit"] == "stream_bytes"


@pytest.mark.parametrize("status", [401, 403])
async def test_legacy_401_on_sse_and_on_initialize_still_auth_required(status: int) -> None:
    # On GET /sse.
    sse = httpx.Response(status, headers={"www-authenticate": 'Bearer realm="sse"'})
    result, posted = await _probe(sse)
    assert _ids(result) == {"mcp.no_tls"}
    assert result.evidence["auth_required"] is True
    assert result.evidence["transport"] == "legacy-sse"
    assert result.evidence["sse_status"] == status
    assert result.evidence["www_authenticate"] == 'Bearer realm="sse"'
    assert "incomplete" not in result.evidence
    assert result.status == "warn"
    assert posted == []

    # On the `initialize` POST to the message endpoint.
    result, posted = await _probe(_sse(ENDPOINT), message_status=status)
    assert _ids(result) == {"mcp.no_tls"}
    assert result.evidence["auth_required"] is True
    assert result.evidence["initialize_status"] == status
    assert result.evidence["www_authenticate"] == 'Bearer realm="x"'
    assert "incomplete" not in result.evidence
    assert result.status == "warn"
    assert posted == ["initialize"]


async def test_legacy_init_5xx_is_still_an_error_result() -> None:
    result, _ = await _probe(_sse(ENDPOINT), message_status=503)
    assert result.status == "error"
    assert result.findings == []
    assert result.evidence["initialize_status"] == 503


async def test_legacy_cross_origin_endpoint_is_still_refused() -> None:
    result, posted = await _probe(_sse("event: endpoint\ndata: http://203.0.113.9/messages\n\n"))
    assert posted == []
    assert result.status == "error"
    assert result.evidence["refused_hops"][0]["hop"] == "sse_message_endpoint"
