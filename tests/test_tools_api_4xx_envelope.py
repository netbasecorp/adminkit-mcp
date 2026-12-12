"""A Check API 4xx other than 404/429 (e.g. the platform's 422 problem+json for an invalid
target, `platform/adminkit/check/validation.py`) is returned as an `error` envelope carrying the
problem `detail`, never as a raw `httpx.HTTPStatusError`. All HTTP goes through
`httpx.MockTransport` (no network).
"""

from __future__ import annotations

import httpx
import pytest

from adminkit_mcp.client import AdminKitClient
from adminkit_mcp.envelope import ToolResponse
from adminkit_mcp.server import build_server
from adminkit_mcp.tools._common import run_check
from adminkit_mcp.tools.check_mail_auth import MAIL_AUTH_PAGE, check_mail_auth
from adminkit_mcp.tools.check_mcp_endpoint import MCP_CHECK_PAGE, check_mcp_endpoint
from adminkit_mcp.tools.check_owned_ports import check_owned_ports
from fakes.fake_api import Handler, json_handler, make_recording_client, problem_payload

API = "https://api.adminkit.net"
SITE = "https://adminkit.net"


def _client(calls: list[str], path: str, handler: Handler) -> AdminKitClient:
    api = make_recording_client(calls, {("POST", path): handler}, base_url=API)
    site = make_recording_client(calls, {}, base_url=SITE)
    return AdminKitClient(api, site)


def _assert_error(result: ToolResponse, *, tool: str, message: str, http_status: int = 422) -> None:
    assert result.tool == tool
    assert result.status == "error"
    assert result.result == {"message": message, "http_status": http_status}
    assert result.fix_hint == message


@pytest.mark.parametrize(
    ("name", "detail"),
    [
        ("intranet", "target must be a fully qualified public domain name"),
        ("foo_bar.example.com", "target is not a valid hostname"),
    ],
)
async def test_dns_lookup_api_422_maps_to_error_envelope(name: str, detail: str) -> None:
    calls: list[str] = []
    client = _client(calls, "/v1/check/dns", json_handler(422, problem_payload(detail=detail)))
    server = build_server(client)
    try:
        # Through the registered MCP tool, as an agent calls it: no tool error, an envelope.
        _, structured = await server.call_tool("dns_lookup", {"name": name, "type": "A"})
    finally:
        await client.aclose()
    assert isinstance(structured, dict)
    assert structured["status"] == "error"
    assert structured["result"] == {"message": detail, "http_status": 422}
    assert structured["report_url"].startswith("https://adminkit.net/tools/dns-lookup/")
    assert calls == ["POST /v1/check/dns"]  # a 422 is an answer: no site fallback


async def test_check_mail_auth_api_422_maps_to_error_envelope() -> None:
    calls: list[str] = []
    detail = "target is not a valid hostname"
    client = _client(calls, "/v1/check/mail", json_handler(422, problem_payload(detail=detail)))
    try:
        result = await check_mail_auth(client, "foo_bar.example.com")
    finally:
        await client.aclose()
    _assert_error(result, tool="check_mail_auth", message=detail)
    assert result.report_url is not None and result.report_url.startswith(MAIL_AUTH_PAGE)
    assert calls == ["POST /v1/check/mail"]


async def test_check_mcp_endpoint_api_422_maps_to_error_envelope() -> None:
    calls: list[str] = []
    detail = "target must be a public https URL"
    client = _client(calls, "/v1/check/mcp-endpoint", json_handler(422, problem_payload(detail=detail)))
    try:
        result = await check_mcp_endpoint(client, "https://intranet/mcp")
    finally:
        await client.aclose()
    _assert_error(result, tool="check_mcp_endpoint", message=detail)
    assert result.report_url is not None and result.report_url.startswith(MCP_CHECK_PAGE)
    # The refused target is not probed locally either (the network guard would also fail it).
    assert calls == ["POST /v1/check/mcp-endpoint"]


async def test_check_owned_ports_api_403_maps_to_error_envelope() -> None:
    calls: list[str] = []
    problem = problem_payload(status=403, title="Forbidden", detail="An API key is required.")
    client = _client(calls, "/v1/check/ports", json_handler(403, problem))
    try:
        result = await check_owned_ports(client, "203.0.113.9")
    finally:
        await client.aclose()
    _assert_error(result, tool="check_owned_ports", message="An API key is required.", http_status=403)


async def test_run_check_api_422_maps_to_error_envelope() -> None:
    calls: list[str] = []
    detail = "target is not a valid hostname"
    client = _client(calls, "/v1/check/tls", json_handler(422, problem_payload(detail=detail)))
    try:
        result = await run_check(client, "check_tls", "tls", "foo_bar.example.com", fallback_report_url=SITE)
    finally:
        await client.aclose()
    assert result is not None
    _assert_error(result, tool="check_tls", message=detail)
    assert result.report_url is not None and result.report_url.startswith(SITE)


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(400, text="<html>Bad Request</html>"),
        httpx.Response(400, json=["not", "an", "object"]),
        httpx.Response(400, json={"type": "about:blank"}),
    ],
    ids=["non-json", "non-object", "no-detail-or-title"],
)
async def test_api_4xx_without_problem_detail_maps_to_generic_error(response: httpx.Response) -> None:
    calls: list[str] = []
    client = _client(calls, "/v1/check/mail", lambda request: response)
    try:
        result = await check_mail_auth(client, "example.com")
    finally:
        await client.aclose()
    _assert_error(
        result,
        tool="check_mail_auth",
        message="The Check API rejected the request (HTTP 400).",
        http_status=400,
    )


async def test_api_4xx_problem_title_used_when_no_detail() -> None:
    calls: list[str] = []
    body = {"type": "about:blank", "title": "Payload Too Large", "status": 413}
    client = _client(calls, "/v1/check/mail", json_handler(413, body))
    try:
        result = await check_mail_auth(client, "example.com")
    finally:
        await client.aclose()
    _assert_error(result, tool="check_mail_auth", message="Payload Too Large", http_status=413)
