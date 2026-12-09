from __future__ import annotations

import json
from collections.abc import Callable

import httpx
import pytest

from adminkit_mcp.client import AdminKitClient, ApiRateLimited
from adminkit_mcp.envelope import ToolResponse
from adminkit_mcp.server import build_server
from adminkit_mcp.tools.dns_lookup import ALLOWED_TYPES, dns_lookup
from fakes.fake_api import (
    all_not_implemented_api,
    check_result_payload,
    dns_payload,
    json_handler,
    make_client,
)


async def test_dns_lookup_uses_live_api_when_available() -> None:
    payload = check_result_payload(check="dns.lookup", target="example.com")
    api = make_client(
        {("POST", "/v1/check/dns"): json_handler(200, payload)}, base_url="https://api.adminkit.net"
    )
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await dns_lookup(client, "example.com", "A")
    finally:
        await client.aclose()
    assert result.status == "ok"


async def test_dns_lookup_falls_back_to_site() -> None:
    api = all_not_implemented_api()
    answers = [{"name": "example.com", "type": "A", "ttl": 300, "data": "93.184.216.34"}]
    site = make_client(
        {("GET", "/api/dns"): json_handler(200, dns_payload(name="example.com", type_="A", answers=answers))},
        base_url="https://adminkit.net",
    )
    client = AdminKitClient(api, site)
    try:
        result = await dns_lookup(client, "example.com", "A")
    finally:
        await client.aclose()
    assert result.status == "ok"
    assert result.result["answers"] == answers


async def test_dns_lookup_rejects_disallowed_type() -> None:
    api = all_not_implemented_api()
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await dns_lookup(client, "example.com", "ANY")
    finally:
        await client.aclose()
    assert result.status == "error"
    assert "type must be one of" in result.result["message"]


async def test_dns_lookup_normalizes_type_case() -> None:
    api = all_not_implemented_api()
    site = make_client(
        {("GET", "/api/dns"): json_handler(200, dns_payload(name="example.com", type_="MX"))},
        base_url="https://adminkit.net",
    )
    client = AdminKitClient(api, site)
    try:
        result = await dns_lookup(client, "example.com", "mx")
    finally:
        await client.aclose()
    assert result.status == "ok"
    assert result.result["type"] == "MX"


async def _dns_via_site(
    handler: Callable[[httpx.Request], httpx.Response], name: str = "example.com"
) -> ToolResponse:
    site = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="https://adminkit.net")
    client = AdminKitClient(all_not_implemented_api(), site)
    try:
        return await dns_lookup(client, name, "A")
    finally:
        await client.aclose()


async def test_dns_lookup_site_400_invalid_name_maps_to_error() -> None:
    # site/functions/api/dns.ts answers invalid-name with HTTP 400 and the usual JSON body.
    body = {
        "name": "bad..name",
        "type": "A",
        "status": "invalid-name",
        "answers": [],
        "message": "name must be a valid hostname",
    }
    result = await _dns_via_site(json_handler(400, body), name="bad..name")
    assert result.status == "error"
    assert result.fix_hint == "name must be a valid hostname"
    assert result.result["name"] == "bad..name"
    assert result.evidence["status"] == "invalid-name"


async def test_dns_lookup_site_400_invalid_type_maps_to_error() -> None:
    body = {
        "name": "example.com",
        "type": "X",
        "status": "invalid-type",
        "answers": [],
        "message": "bad type",
    }
    result = await _dns_via_site(json_handler(400, body))
    assert result.status == "error"
    assert result.fix_hint == "bad type"


async def test_dns_lookup_site_502_upstream_error_is_error_not_outage() -> None:
    body = {
        "name": "example.com",
        "type": "A",
        "status": "upstream-error",
        "answers": [],
        "message": "DNS server returned RCODE 2, try again shortly",
    }
    result = await _dns_via_site(json_handler(502, body))
    assert result.status == "error"
    assert result.fix_hint == "DNS server returned RCODE 2, try again shortly"
    assert "could not be reached" not in str(result.result)


@pytest.mark.parametrize("status_code", [502, 503])
async def test_dns_lookup_site_non_json_5xx_is_outage(status_code: int) -> None:
    result = await _dns_via_site(lambda _r: httpx.Response(status_code, text="<html>Bad gateway</html>"))
    assert result.status == "not_available"
    assert "could not be reached" in result.result["message"]


async def test_dns_lookup_site_5xx_json_without_status_is_outage() -> None:
    result = await _dns_via_site(lambda _r: httpx.Response(502, json={"error": "bad gateway"}))
    assert result.status == "not_available"


async def test_dns_lookup_site_transport_error_is_outage() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused (mocked)", request=request)

    result = await _dns_via_site(refuse)
    assert result.status == "not_available"
    assert "could not be reached" in result.result["message"]


async def test_dns_lookup_site_non_json_4xx_is_error_not_exception() -> None:
    result = await _dns_via_site(lambda _r: httpx.Response(403, text="Forbidden"))
    assert result.status == "error"
    assert result.fix_hint is not None
    assert "HTTP 403" in result.fix_hint


async def test_dns_lookup_site_429_still_raises_rate_limited() -> None:
    body = {
        "name": "example.com",
        "type": "A",
        "status": "rate-limited",
        "answers": [],
        "message": "slow down",
    }
    with pytest.raises(ApiRateLimited):
        await _dns_via_site(json_handler(429, body))


async def test_dns_lookup_accepts_srv_sshfp_tlsa_and_sends_types_option() -> None:
    import json

    import httpx

    seen: list[dict[str, object]] = []
    payload = check_result_payload(check="dns.lookup", target="_443._tcp.example.com")

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json=payload)

    api = make_client({("POST", "/v1/check/dns"): record}, base_url="https://api.adminkit.net")
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        results = [
            await dns_lookup(client, "_443._tcp.example.com", rtype) for rtype in ("srv", "SSHFP", "TLSA")
        ]
    finally:
        await client.aclose()
    assert [r.status for r in results] == ["ok", "ok", "ok"]
    assert [body["options"] for body in seen] == [
        {"types": ["SRV"]},
        {"types": ["SSHFP"]},
        {"types": ["TLSA"]},
    ]


async def test_dns_lookup_site_fallback_for_tlsa() -> None:
    api = all_not_implemented_api()
    answers = [{"name": "_443._tcp.example.com", "type": "TLSA", "ttl": 300, "data": "3 1 1 ab12"}]
    site = make_client(
        {
            ("GET", "/api/dns"): json_handler(
                200, dns_payload(name="_443._tcp.example.com", type_="TLSA", answers=answers)
            )
        },
        base_url="https://adminkit.net",
    )
    client = AdminKitClient(api, site)
    try:
        result = await dns_lookup(client, "_443._tcp.example.com", "TLSA")
    finally:
        await client.aclose()
    assert result.status == "ok"
    assert result.result["type"] == "TLSA"
    assert result.result["answers"] == answers


async def test_dns_lookup_still_rejects_any_and_axfr() -> None:
    api = all_not_implemented_api()
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        results = [await dns_lookup(client, "example.com", rtype) for rtype in ("ANY", "axfr", "IXFR")]
    finally:
        await client.aclose()
    assert all(r.status == "error" for r in results)
    assert all("type must be one of" in r.result["message"] for r in results)


async def test_dns_lookup_tool_description_lists_all_13_types() -> None:
    client = AdminKitClient(
        all_not_implemented_api(), all_not_implemented_api(base_url="https://adminkit.net")
    )
    try:
        tools = {tool.name: tool for tool in await build_server(client).list_tools()}
    finally:
        await client.aclose()
    description = tools["dns_lookup"].description or ""
    listed = description.split("`type` is one of ", 1)[1].split(".", 1)[0]
    assert {t.strip() for t in listed.replace("\n", " ").split(",")} == ALLOWED_TYPES
    assert len(ALLOWED_TYPES) == 13


async def test_dns_lookup_tool_tlsa_on_underscore_owner_name_round_trips() -> None:
    seen: list[dict[str, object]] = []
    payload = check_result_payload(check="dns.lookup", target="_443._tcp.example.com")

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json=payload)

    api = make_client({("POST", "/v1/check/dns"): record}, base_url="https://api.adminkit.net")
    client = AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))
    try:
        _, structured = await build_server(client).call_tool(
            "dns_lookup", {"name": "_443._tcp.example.com", "type": "TLSA"}
        )
    finally:
        await client.aclose()
    assert isinstance(structured, dict)
    assert structured["status"] == "ok"
    assert seen == [{"target": "_443._tcp.example.com", "options": {"types": ["TLSA"]}}]


async def test_dns_lookup_accepts_naptr_and_sends_types_option() -> None:
    seen: list[dict[str, object]] = []
    naptr = '50 50 "s" "SIPS+D2T" "" _sips._tcp.example.com.'
    payload = check_result_payload(check="dns.lookup", target="example.com")
    payload["evidence"] = {"records": {"NAPTR": [naptr]}}

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json=payload)

    api = make_client({("POST", "/v1/check/dns"): record}, base_url="https://api.adminkit.net")
    client = AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))
    try:
        results = [await dns_lookup(client, "example.com", rtype) for rtype in ("naptr", "NAPTR")]
    finally:
        await client.aclose()
    assert "NAPTR" in ALLOWED_TYPES
    assert [r.status for r in results] == ["ok", "ok"]
    assert seen == [{"target": "example.com", "options": {"types": ["NAPTR"]}}] * 2
    assert results[0].evidence["records"] == {"NAPTR": [naptr]}


async def test_dns_lookup_site_fallback_for_naptr() -> None:
    """The site `/api/dns` DoH proxy accepts NAPTR, so it falls back like every other type."""
    seen: list[dict[str, str]] = []
    answers = [
        {
            "name": "example.com",
            "type": "NAPTR",
            "ttl": 3600,
            "data": '50 50 "s" "SIPS+D2T" "" _sips._tcp.example.com.',
        }
    ]

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(dict(request.url.params))
        return httpx.Response(200, json=dns_payload(name="example.com", type_="NAPTR", answers=answers))

    site = make_client({("GET", "/api/dns"): record}, base_url="https://adminkit.net")
    client = AdminKitClient(all_not_implemented_api(), site)
    try:
        result = await dns_lookup(client, "example.com", "naptr")
    finally:
        await client.aclose()
    assert result.status == "ok"
    assert seen == [{"name": "example.com", "type": "NAPTR"}]
    assert result.result["type"] == "NAPTR"
    assert result.result["answers"] == answers


async def test_dns_lookup_falls_back_on_connect_error() -> None:
    """An unreachable Check API (connection refused / DNS failure / timeout) must reach the site
    fallback the README promises, not escape as a tool error."""

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused (mocked)", request=request)

    api = httpx.AsyncClient(transport=httpx.MockTransport(refuse), base_url="https://api.adminkit.net")
    answers = [{"name": "example.com", "type": "A", "ttl": 300, "data": "192.0.2.10"}]
    site = make_client(
        {("GET", "/api/dns"): json_handler(200, dns_payload(name="example.com", type_="A", answers=answers))},
        base_url="https://adminkit.net",
    )
    client = AdminKitClient(api, site)
    try:
        result = await dns_lookup(client, "example.com", "A")
    finally:
        await client.aclose()
    assert result.status == "ok"
    assert result.result["answers"] == answers


async def test_dns_lookup_falls_back_on_api_503() -> None:
    api = make_client(
        {("POST", "/v1/check/dns"): json_handler(503, {"title": "Service Unavailable", "status": 503})},
        base_url="https://api.adminkit.net",
    )
    answers = [{"name": "example.com", "type": "A", "ttl": 300, "data": "192.0.2.10"}]
    site = make_client(
        {("GET", "/api/dns"): json_handler(200, dns_payload(name="example.com", type_="A", answers=answers))},
        base_url="https://adminkit.net",
    )
    client = AdminKitClient(api, site)
    try:
        result = await dns_lookup(client, "example.com", "A")
    finally:
        await client.aclose()
    assert result.status == "ok"
    assert result.result["answers"] == answers
