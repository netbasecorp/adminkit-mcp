"""A 2xx whose body is not a JSON object (a proxy/CDN HTML page, a JSON list) must be the
standard `error` envelope for every tool that reads a Check API body, never a raw
`JSONDecodeError`/`AttributeError`. All HTTP goes through `httpx.MockTransport` (no network).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import httpx
import pytest

from adminkit_mcp.client import AdminKitClient
from adminkit_mcp.envelope import ToolResponse
from adminkit_mcp.tools.check_mail_auth import check_mail_auth
from adminkit_mcp.tools.check_mcp_endpoint import check_mcp_endpoint
from adminkit_mcp.tools.check_owned_ports import check_owned_ports
from adminkit_mcp.tools.dns_lookup import dns_lookup
from adminkit_mcp.tools.explain_report import explain_report
from fakes.fake_api import Handler, all_not_implemented_api, check_result_payload, json_handler, make_client

_BAD_BODIES: list[Handler] = [
    lambda _r: httpx.Response(
        200, content=b"<html>proxy error</html>", headers={"content-type": "text/html"}
    ),
    lambda _r: httpx.Response(200, json=[]),
]
_IDS = ["html", "json-list"]

ToolCall = Callable[[AdminKitClient], Awaitable[ToolResponse]]

_CHECK_TOOLS: list[tuple[str, str, ToolCall, str]] = [
    ("dns_lookup", "/v1/check/dns", lambda c: dns_lookup(c, "example.com", "A"), "dns-lookup"),
    ("check_mail_auth", "/v1/check/mail", lambda c: check_mail_auth(c, "example.com"), "spf-check"),
    ("check_owned_ports", "/v1/check/ports", lambda c: check_owned_ports(c, "example.com"), "port-check"),
    (
        "check_mcp_endpoint",
        "/v1/check/mcp-endpoint",
        lambda c: check_mcp_endpoint(c, "https://mcp.example.com/mcp"),
        "mcp-check",
    ),
]


async def _run(routes: dict[tuple[str, str], Handler], call: ToolCall) -> ToolResponse:
    api = make_client(routes, base_url="https://api.adminkit.net")
    client = AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))
    try:
        return await call(client)
    finally:
        await client.aclose()


@pytest.mark.parametrize("handler", _BAD_BODIES, ids=_IDS)
@pytest.mark.parametrize(("tool", "path", "call", "page"), _CHECK_TOOLS, ids=[t[0] for t in _CHECK_TOOLS])
async def test_check_tool_non_object_200_is_error_envelope(
    tool: str, path: str, call: ToolCall, page: str, handler: Handler
) -> None:
    result = await _run({("POST", path): handler}, call)
    assert result.tool == tool
    assert result.status == "error"
    assert result.result == {"message": "The Check API returned an unexpected response body."}
    assert result.report_url == f"https://adminkit.net/tools/{page}/?utm_source=mcp"


@pytest.mark.parametrize("handler", _BAD_BODIES, ids=_IDS)
async def test_explain_report_non_object_report_body_is_error_envelope(handler: Handler) -> None:
    calls: list[str] = []

    def explain(_r: httpx.Request) -> httpx.Response:
        calls.append("explain")
        return httpx.Response(200, json={})

    result = await _run(
        {("GET", "/v1/report/rpt_01H8"): handler, ("POST", "/v1/ai/explain"): explain},
        lambda c: explain_report(c, "rpt_01H8"),
    )
    assert result.status == "error"
    assert result.result == {"message": "The report API returned an unexpected response body."}
    assert calls == [], "a broken report body must not be sent to the AI explainer"


@pytest.mark.parametrize("handler", _BAD_BODIES, ids=_IDS)
async def test_explain_report_non_object_explain_body_is_error_envelope(handler: Handler) -> None:
    report = check_result_payload(
        check="spf",
        target="example.com",
        status="ok",
        report_url="https://api.adminkit.net/v1/report/rpt_01H8",
    )
    result = await _run(
        {("GET", "/v1/report/rpt_01H8"): json_handler(200, report), ("POST", "/v1/ai/explain"): handler},
        lambda c: explain_report(c, "rpt_01H8"),
    )
    assert result.status == "error"
    assert result.result == {"message": "The AI explain API returned an unexpected response body."}
    assert "explanation" not in result.result
    assert result.report_url == "https://api.adminkit.net/v1/report/rpt_01H8?utm_source=mcp"
