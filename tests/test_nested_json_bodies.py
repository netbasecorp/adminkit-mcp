"""A server body nested deeper than CPython's JSON decoder can recurse (`b"[" * 100_000`) raises
`RecursionError`, not `ValueError`. Every place that parses an API or site body goes through
`adminkit_mcp.jsonbody`, so such a body gets the normal envelope: the rate-limit envelope on a
429, the problem / unexpected-body / outage handling otherwise. All HTTP is mocked; the API key
is a fake placeholder."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from adminkit_mcp import jsonbody
from adminkit_mcp.client import (
    API_KEY_HEADER,
    AdminKitClient,
    ApiOutage,
    ApiRateLimited,
    error_detail,
    problem_detail,
    retry_after_seconds,
)
from adminkit_mcp.envelope import ToolResponse
from adminkit_mcp.tools._common import call_site_json, call_tools_api, run_check, site_error_body
from adminkit_mcp.tools.get_asset import get_asset
from adminkit_mcp.tools.list_assets import list_assets
from fakes.fake_api import all_not_implemented_api, make_client

DEEP = b"[" * 100_000
API = "https://api.adminkit.net"
SITE = "https://adminkit.net"
KEY_HEADERS = {API_KEY_HEADER: "ak_test_FAKE_PLACEHOLDER"}
ASSET_ID = "3f0c1d2e-0000-4000-8000-000000000001"


def _deep(status: int, headers: dict[str, str] | None = None) -> Any:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status, content=DEEP, headers={"Content-Type": "application/problem+json", **(headers or {})}
        )

    return handler


def _api_client(
    path: str, status: int, *, method: str = "POST", headers: dict[str, str] | None = None
) -> Any:
    api = make_client({(method, path): _deep(status, headers)}, base_url=API)
    api.headers.update(KEY_HEADERS)
    return AdminKitClient(api, all_not_implemented_api(base_url=SITE))


def test_deep_body_really_overflows_the_decoder() -> None:
    import json

    with pytest.raises(RecursionError):
        json.loads(DEEP)
    with pytest.raises(ValueError, match="nested too deeply"):
        jsonbody.loads(DEEP)
    response = httpx.Response(429, content=DEEP)
    assert problem_detail(response) is None
    assert retry_after_seconds(response) is None
    assert error_detail(response) == "AdminKit API returned HTTP 429"


async def _run_check(client: AdminKitClient) -> dict[str, Any]:
    try:
        result = await run_check(
            client, "check_domain", "tls", "example.com", fallback_report_url=SITE + "/t/"
        )
    finally:
        await client.aclose()
    assert result is not None
    return result.to_dict()


async def _tools_api(client: AdminKitClient) -> dict[str, Any]:
    try:
        result = await call_tools_api(
            client, "subnet_calc", "subnet", params={"cidr": "10.0.0.0/24"}, report_url=SITE + "/t/"
        )
    finally:
        await client.aclose()
    assert isinstance(result, ToolResponse)
    return result.to_dict()


async def test_deeply_nested_429_body_gives_rate_limit_envelope() -> None:
    out = await _tools_api(_api_client("/v1/tools/subnet", 429, method="GET"))
    assert out["status"] == "error"
    assert out["result"] == {
        "message": "Rate limited by the AdminKit API (HTTP 429); no retry time was given, retry later.",
        "rate_limited": True,
        "retry_after_seconds": None,
    }

    # The header still wins when it is there; the body is just ignored.
    out = await _tools_api(_api_client("/v1/tools/subnet", 429, method="GET", headers={"Retry-After": "7"}))
    assert out["result"]["rate_limited"] is True
    assert out["result"]["retry_after_seconds"] == 7

    # Raised straight from the client, and from the site fallback, as ApiRateLimited.
    client = _api_client("/v1/check/tls", 429)
    try:
        with pytest.raises(ApiRateLimited) as info:
            await client.call_api("POST", "/v1/check/tls", json={})
    finally:
        await client.aclose()
    assert info.value.retry_after_seconds is None and info.value.detail is None

    site = make_client({("GET", "/api/dns"): _deep(429)}, base_url=SITE)
    client = AdminKitClient(all_not_implemented_api(), site)
    try:
        with pytest.raises(ApiRateLimited):
            await call_site_json(client, "/api/dns", params={"name": "example.com"})
    finally:
        await client.aclose()

    # The assets tools map their 429 themselves (`map_error`).
    out = (await _with(list_assets, _api_client("/v1/assets", 429, method="GET"))).to_dict()
    assert out["status"] == "error"
    assert "Rate limit reached" in out["result"]["message"]
    assert "Wait a moment and retry" in out["fix_hint"]


async def _with(tool: Any, client: AdminKitClient, *args: Any) -> Any:
    try:
        return await tool(client, *args)
    finally:
        await client.aclose()


async def test_deeply_nested_problem_body_handled() -> None:
    # A 4xx problem body: the fixed "rejected (HTTP 422)" text, no crash.
    out = await _run_check(_api_client("/v1/check/tls", 422))
    assert out["status"] == "error"
    assert out["result"] == {"message": "The Check API rejected the request (HTTP 422).", "http_status": 422}

    # A 2xx body: the unexpected-body envelope.
    out = await _run_check(_api_client("/v1/check/tls", 200))
    assert out["result"] == {"message": "The Check API returned an unexpected response body."}

    # A 5xx: an outage with the fixed detail (the tools then report "could not be reached").
    client = _api_client("/v1/check/tls", 503)
    try:
        with pytest.raises(ApiOutage) as outage:
            await client.call_api("POST", "/v1/check/tls", json={})
    finally:
        await client.aclose()
    assert outage.value.detail == "AdminKit API returned HTTP 503"

    for tool, path, args in (
        (list_assets, "/v1/assets", ()),
        (get_asset, f"/v1/assets/{ASSET_ID}", (ASSET_ID,)),
    ):
        result = (await _with(tool, _api_client(path, 200, method="GET"), *args)).to_dict()
        assert result["status"] == "error"
        assert result["result"]["message"] == "The assets API returned an unexpected response body."
        result = (await _with(tool, _api_client(path, 400, method="GET"), *args)).to_dict()
        assert result["status"] == "error"
        assert "HTTP 400" in result["result"]["message"]

    # Site functions: 2xx -> invalid-response body, 4xx -> synthetic http-error body.
    assert site_error_body(httpx.Response(400, content=DEEP)) is None
    for status, expected in ((200, "invalid-response"), (400, "http-error")):
        site = make_client({("GET", "/api/dns"): _deep(status)}, base_url=SITE)
        client = AdminKitClient(all_not_implemented_api(), site)
        try:
            outcome = await call_site_json(client, "/api/dns", params={"name": "example.com"})
        finally:
            await client.aclose()
        assert outcome is not None
        assert outcome[0]["status"] == expected
        assert outcome[1] is False
