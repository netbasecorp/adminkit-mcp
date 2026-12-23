"""A 2xx whose body is not a JSON object (a proxy/CDN HTML page, a JSON list) is answered with
the standard `error` envelope by the shared helpers in `tools/_common.py`, never a raw
`JSONDecodeError`/`AttributeError`. All HTTP goes through `httpx.MockTransport` (no network).
"""

from __future__ import annotations

import httpx
import pytest

from adminkit_mcp.client import AdminKitClient
from adminkit_mcp.envelope import ToolResponse
from adminkit_mcp.tools._common import call_site_json, call_tools_api, map_check_result, run_check
from fakes.fake_api import Handler, all_not_implemented_api, make_client

_BAD_BODIES: list[Handler] = [
    lambda _r: httpx.Response(
        200, content=b"<html>proxy error</html>", headers={"content-type": "text/html"}
    ),
    lambda _r: httpx.Response(200, json=["not", "an", "object"]),
]
_IDS = ["html", "json-list"]


@pytest.mark.parametrize("handler", _BAD_BODIES, ids=_IDS)
async def test_run_check_non_object_200_is_error_envelope(handler: Handler) -> None:
    api = make_client({("POST", "/v1/check/tls"): handler}, base_url="https://api.adminkit.net")
    client = AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))
    try:
        result = await run_check(
            client, "some_tool", "tls", "example.com", fallback_report_url="https://adminkit.net/tools/tls/"
        )
    finally:
        await client.aclose()
    assert isinstance(result, ToolResponse)
    assert result.status == "error"
    assert result.result == {"message": "The Check API returned an unexpected response body."}
    assert result.report_url == "https://adminkit.net/tools/tls/?utm_source=mcp"


@pytest.mark.parametrize("handler", _BAD_BODIES, ids=_IDS)
async def test_call_tools_api_non_object_200_is_error_envelope(handler: Handler) -> None:
    api = make_client({("GET", "/v1/tools/subnet"): handler}, base_url="https://api.adminkit.net")
    client = AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))
    try:
        result = await call_tools_api(
            client,
            "subnet_calc",
            "subnet",
            params={"cidr": "10.0.0.0/24"},
            report_url="https://adminkit.net/x/",
        )
    finally:
        await client.aclose()
    assert isinstance(result, ToolResponse)
    assert result.status == "error"
    assert "unexpected response body" in result.result["message"]


async def test_call_site_json_non_json_200_is_error_body() -> None:
    site = make_client({("GET", "/api/dns"): _BAD_BODIES[0]}, base_url="https://adminkit.net")
    client = AdminKitClient(all_not_implemented_api(), site)
    try:
        outcome = await call_site_json(client, "/api/dns", params={"name": "example.com", "type": "A"})
    finally:
        await client.aclose()
    assert outcome is not None
    payload, ok = outcome
    assert ok is False
    assert payload["status"] == "invalid-response"
    assert "non-JSON body" in payload["message"]


@pytest.mark.parametrize("findings", [{"0": {"fix_hint": "x"}}, {"a": 1}, "oops", 7])
def test_map_check_result_non_list_findings_are_empty(findings: object) -> None:
    payload = {"check": "dns", "target": "example.com", "status": "warn", "findings": findings}
    result = map_check_result("dns_lookup", payload)
    assert result.status == "warn"
    assert result.result["findings"] == []
    assert result.fix_hint is None
