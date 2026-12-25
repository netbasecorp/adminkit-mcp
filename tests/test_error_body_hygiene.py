"""Untrusted error bodies and header values never leak into tool results: a CDN/proxy HTML error
page is not echoed to the agent, and an over-long Retry-After/RateLimit-Reset is ignored instead
of crashing `int()` (Python's 4300-digit limit) or producing an absurd wait. Mocked HTTP only."""

from __future__ import annotations

import json

import httpx
import pytest

from adminkit_mcp.client import AdminKitClient, ApiOutage, ApiUnavailable, retry_after_seconds
from adminkit_mcp.tools.subnet_calc import subnet_calc
from fakes.fake_api import Handler, all_not_implemented_api, json_handler, make_client, problem_payload

API = "https://api.adminkit.net"
SITE = "https://adminkit.net"
HTML_404 = (
    "<!DOCTYPE html><html><head><title>404 Not Found</title></head>"
    "<body><h1>Not Found</h1><script>alert(1)</script></body></html>"
)


def _html(status: int) -> httpx.Response:
    return httpx.Response(status, text=HTML_404, headers={"Content-Type": "text/html"})


def _client(handler: Handler) -> AdminKitClient:
    api = make_client({("GET", "/v1/tools/subnet"): handler}, base_url=API)
    return AdminKitClient(api, all_not_implemented_api(base_url=SITE))


def _response(headers: dict[str, str]) -> httpx.Response:
    return httpx.Response(429, headers=headers, request=httpx.Request("GET", f"{API}/v1/check/x"))


# --- task 7: over-long delta-seconds ---


@pytest.mark.parametrize("header", ["Retry-After", "RateLimit-Reset"])
@pytest.mark.parametrize("digits", [5000, 20, 19])
def test_retry_after_overlong_digits_ignored(header: str, digits: int) -> None:
    assert retry_after_seconds(_response({header: "9" * digits})) is None


@pytest.mark.parametrize("header", ["Retry-After", "RateLimit-Reset"])
def test_retry_after_18_digits_still_parsed(header: str) -> None:
    assert retry_after_seconds(_response({header: "9" * 18})) == 10**18 - 1


def test_overlong_retry_after_falls_through_to_reset() -> None:
    resp = _response({"Retry-After": "1" * 5000, "RateLimit-Reset": "12"})
    assert retry_after_seconds(resp) == 12


async def test_overlong_retry_after_429_tool_result_has_no_hint() -> None:
    client = _client(lambda _r: httpx.Response(429, headers={"Retry-After": "7" * 5000}))
    try:
        result = await subnet_calc(client, "192.0.2.0/24")
    finally:
        await client.aclose()
    assert result.status == "error"
    assert result.result["rate_limited"] is True
    assert result.result["retry_after_seconds"] is None
    assert "ValueError" not in json.dumps(result.result)
    assert "777" not in (result.fix_hint or "")


# --- task 8: raw error bodies ---


@pytest.mark.parametrize("status", [404, 501])
async def test_tools_api_404_html_not_echoed(status: int) -> None:
    client = _client(lambda _r: _html(status))
    try:
        result = await subnet_calc(client, "192.0.2.0/24")
    finally:
        await client.aclose()
    assert result.status == "not_available"
    dumped = json.dumps(result.to_dict())
    assert "<" not in dumped
    assert "Not Found" not in dumped
    assert f"HTTP {status}" in result.result["message"]


async def test_tools_api_404_problem_detail_still_surfaced() -> None:
    problem = problem_payload(status=404, title="Not Found", detail="Tool route is disabled.")
    client = _client(json_handler(404, problem))
    try:
        result = await subnet_calc(client, "192.0.2.0/24")
    finally:
        await client.aclose()
    assert result.status == "not_available"
    assert "Tool route is disabled." in result.result["message"]


async def test_tools_api_404_problem_title_used_when_detail_missing() -> None:
    client = _client(json_handler(404, {"type": "about:blank", "title": "Not Found", "status": 404}))
    try:
        result = await subnet_calc(client, "192.0.2.0/24")
    finally:
        await client.aclose()
    assert "(Not Found)" in result.result["message"]


async def test_tools_api_404_non_string_detail_uses_fixed_message() -> None:
    client = _client(json_handler(404, {"detail": [{"msg": "<b>x</b>"}]}))
    try:
        result = await subnet_calc(client, "192.0.2.0/24")
    finally:
        await client.aclose()
    assert "<" not in result.result["message"]
    assert "HTTP 404" in result.result["message"]


@pytest.mark.parametrize("status", [404, 502])
async def test_call_api_exception_detail_never_raw_html(status: int) -> None:
    client = _client(lambda _r: _html(status))
    try:
        with pytest.raises(ApiUnavailable) as info:
            await client.call_api("GET", "/v1/tools/subnet")
    finally:
        await client.aclose()
    assert info.value.detail == f"AdminKit API returned HTTP {status}"
    assert "<" not in str(info.value)
    assert isinstance(info.value, ApiOutage) == (status == 502)


async def test_call_site_5xx_exception_detail_never_raw_html() -> None:
    site = make_client({("GET", "/api/x"): lambda _r: _html(503)}, base_url=SITE)
    client = AdminKitClient(all_not_implemented_api(), site)
    try:
        with pytest.raises(ApiOutage) as info:
            await client.call_site("/api/x")
    finally:
        await client.aclose()
    assert info.value.detail == "AdminKit API returned HTTP 503"


async def test_problem_detail_is_truncated() -> None:
    client = _client(json_handler(404, problem_payload(status=404, detail="x" * 5000)))
    try:
        with pytest.raises(ApiUnavailable) as info:
            await client.call_api("GET", "/v1/tools/subnet")
    finally:
        await client.aclose()
    assert info.value.detail == "x" * 200
