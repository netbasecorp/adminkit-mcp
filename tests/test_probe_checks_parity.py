"""Parity with the `checks/` MCP probe on three server-controlled inputs.

1. A JSON integer longer than the int max-str-digits limit (4300) makes `json.loads` raise a
   plain ValueError: invalid JSON, never a crash (plain JSON body, SSE event, legacy SSE).
2. An `initialize` 200 without a JSON-RPC result (HTML SPA, `{"ok": true}`) is an `error`
   result, not `mcp.no_auth_required`.
3. Dangerous tool names are matched on whole tokens, not substrings, with the same verdicts as
   `checks/` (the vectors below are copied from its tests).

No network: `httpx.MockTransport` with a fake `getaddrinfo`, or the 127.0.0.1 fake MCP server.
"""

from __future__ import annotations

import socket

import httpx
import pytest

from adminkit_mcp.probe import targets
from adminkit_mcp.probe.mcp_probe import (
    is_dangerous_tool_name,
    probe_mcp_endpoint,
    tool_name_tokens,
)
from fakes.fake_mcp_server import FakeMcpConfig

PUBLIC = "93.184.216.34"
_HUGE_INT = b"1" * 5000
_HUGE_JSON = b'{"jsonrpc": "2.0", "id": 1, "result": {"n": ' + _HUGE_INT + b"}}"


def _public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host: str, port: object, **kwargs: object) -> list[object]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC, 0))]

    monkeypatch.setattr(targets, "_system_getaddrinfo", fake_getaddrinfo)


@pytest.mark.parametrize("content_type", ["application/json", "text/event-stream"])
async def test_probe_huge_integer_body_is_not_a_crash(
    monkeypatch: pytest.MonkeyPatch, content_type: str
) -> None:
    """The huge integer as initialize reply, tools/list reply and OAuth metadata."""
    _public_dns(monkeypatch)
    sse_body = b"event: message\ndata: " + _HUGE_JSON + b"\n\n"
    body = _HUGE_JSON if content_type == "application/json" else sse_body

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": content_type}, content=body)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_mcp_endpoint("https://mcp.example.test/mcp", client=client)
    evidence = result.to_dict()["evidence"]
    assert "oauth_metadata" not in evidence  # the protected-resource body was not usable JSON
    assert "tool_names" not in evidence
    if content_type == "application/json":
        assert result.status == "error"
        assert "mcp.no_auth_required" not in {f.id for f in result.findings}
    else:
        # The SSE initialize event is skipped; the legacy /sse fallback then sees no endpoint event.
        assert result.status in ("ok", "warn", "fail", "error")


async def test_probe_huge_integer_sse_event_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    """Legacy HTTP+SSE: the hostile event is skipped, not raised; the probe still returns."""
    _public_dns(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/sse" and request.method == "GET":
            body = b"event: endpoint\ndata: /msg\n\nevent: message\ndata: " + _HUGE_JSON + b"\n\n"
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)
        if request.url.path == "/msg":
            return httpx.Response(202)
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_mcp_endpoint("https://mcp.example.test/sse", client=client)
    evidence = result.to_dict()["evidence"]
    assert evidence["transport"] == "legacy-sse"
    assert "server_info" not in evidence or evidence["server_info"] is None
    assert not evidence.get("tool_names")


@pytest.mark.parametrize(
    ("content_type", "body"),
    [
        ("text/html", b"<!doctype html><html><body><div id=app></div></body></html>"),
        ("application/json", b'{"ok": true}'),
        ("application/json", b'{"jsonrpc": "2.0", "id": 1, "result": "ok"}'),
    ],
)
async def test_probe_200_non_jsonrpc_body_is_error_not_no_auth(
    monkeypatch: pytest.MonkeyPatch, content_type: str, body: bytes
) -> None:
    _public_dns(monkeypatch)
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(f"{request.method} {request.url.path}")
        return httpx.Response(200, headers={"content-type": content_type}, content=body)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await probe_mcp_endpoint("https://mcp.example.test/mcp", client=client)
    assert result.status == "error"
    assert "without a valid JSON-RPC result" in result.summary
    assert not result.findings
    assert result.to_dict()["evidence"]["initialize_status"] == 200
    assert "GET /sse" in seen  # incomplete like other unexpected replies: legacy SSE was tried


async def test_probe_200_valid_initialize_still_reports_no_auth(fake_mcp_server) -> None:  # type: ignore[no-untyped-def]
    base_url = fake_mcp_server(FakeMcpConfig(require_auth=False, tool_names=("search_docs",)))
    result = await probe_mcp_endpoint(base_url + "/mcp", allow_private=True)
    assert "mcp.no_auth_required" in {f.id for f in result.findings}


_DANGEROUS = (
    "run_cmd", "runCmd", "exec_shell_command", "shellExec", "do-eval", "os.system", "delete_user",
    "rm_rf", "rm", "run_code", "writeFile", "file_write", "http_fetch", "fetchURL", "fetchUrl", "curl",
    "Execute_SQL", "RunBashScript", "bash",
)  # fmt: skip
_BENIGN = (
    "form_submit", "transform_data", "confirm_order", "retrieval_search", "filesystem_info",
    "search_docs", "get_weather", "systematic_review", "commander_stats", "evaluation_report",
    "evaluate_model", "shellfish_prices", "fetch_weather", "read_file",
)  # fmt: skip


@pytest.mark.parametrize(
    ("name", "dangerous"), [(n, True) for n in _DANGEROUS] + [(n, False) for n in _BENIGN]
)
def test_dangerous_tool_name_matches_checks_tokenizer(name: str, dangerous: bool) -> None:
    assert is_dangerous_tool_name(name) is dangerous


def test_tool_name_tokens_split_on_separators_and_camel_case() -> None:
    assert tool_name_tokens("runShellCMD.v2") == ["run", "shell", "cmd", "v2"]
    assert tool_name_tokens("HTTPFetch-url") == ["http", "fetch", "url"]


async def test_probe_flags_token_matches_only(fake_mcp_server) -> None:  # type: ignore[no-untyped-def]
    names = ("retrieval_search", "form_submit", "filesystem_info", "evaluate_model", "runCmd", "bash")
    base_url = fake_mcp_server(FakeMcpConfig(require_auth=False, tool_names=names))
    result = await probe_mcp_endpoint(base_url + "/mcp", allow_private=True)
    finding = next(f for f in result.findings if f.id == "mcp.dangerous_tool_exposed")
    assert finding.severity == "critical"
    assert finding.detail.endswith(": runCmd, bash")
