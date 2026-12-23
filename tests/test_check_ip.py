from __future__ import annotations

import httpx
import pytest

from adminkit_mcp.client import AdminKitClient, ApiRateLimited
from adminkit_mcp.tools.check_ip import check_ip
from fakes.fake_api import (
    Handler,
    all_not_implemented_api,
    check_result_payload,
    ip_payload,
    json_handler,
    make_client,
)


async def test_check_ip_uses_live_api_when_available() -> None:
    payload = check_result_payload(check="my-ip", target="self", status="ok")
    api = make_client(
        {("GET", "/v1/check/my-ip"): json_handler(200, payload)}, base_url="https://api.adminkit.net"
    )
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await check_ip(client)
    finally:
        await client.aclose()
    assert result.status == "ok"
    assert result.result["check"] == "my-ip"


async def test_check_ip_falls_back_to_site_on_501() -> None:
    api = all_not_implemented_api()
    site = make_client({("GET", "/api/ip"): json_handler(200, ip_payload())}, base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await check_ip(client)
    finally:
        await client.aclose()
    assert result.status == "ok"
    assert result.result["ip"] == "203.0.113.5"
    assert result.report_url == "https://adminkit.net/tools/my-ip/?utm_source=mcp"


async def test_check_ip_falls_back_to_site_on_404() -> None:
    api = make_client({}, base_url="https://api.adminkit.net")  # unmatched routes -> 404
    site = make_client({("GET", "/api/ip"): json_handler(200, ip_payload())}, base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await check_ip(client)
    finally:
        await client.aclose()
    assert result.status == "ok"


async def test_check_ip_cgnat_hint_surfaces_as_fix_hint() -> None:
    api = all_not_implemented_api()
    site = make_client(
        {("GET", "/api/ip"): json_handler(200, ip_payload(cgnat_hint=True))}, base_url="https://adminkit.net"
    )
    client = AdminKitClient(api, site)
    try:
        result = await check_ip(client)
    finally:
        await client.aclose()
    assert result.result["cgnat_hint"] is True
    assert result.fix_hint is not None and "shared" in result.fix_hint.lower()


async def test_check_ip_with_explicit_ip_is_not_available() -> None:
    api = all_not_implemented_api()
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await check_ip(client, "198.51.100.7")
    finally:
        await client.aclose()
    assert result.status == "not_available"
    assert "198.51.100.7" not in result.result["message"]  # never echoes an unsupported lookup as if done


def _html(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, content=b"<html>cdn error</html>", headers={"content-type": "text/html"})


@pytest.mark.parametrize(
    ("code", "detail"),
    [(401, "API key revoked."), (422, "Unprocessable request.")],
)
async def test_check_ip_api_4xx_is_error_envelope(code: int, detail: str) -> None:
    api = make_client(
        {
            ("GET", "/v1/check/my-ip"): json_handler(
                code, {"title": "Rejected", "detail": detail, "status": code}
            )
        },
        base_url="https://api.adminkit.net",
    )
    client = AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))
    try:
        result = await check_ip(client)
    finally:
        await client.aclose()
    assert result.status == "error"
    assert result.result == {"message": detail, "http_status": code}
    assert result.report_url == "https://adminkit.net/tools/my-ip/?utm_source=mcp"


async def test_check_ip_api_429_still_raises_rate_limited() -> None:
    api = make_client(
        {("GET", "/v1/check/my-ip"): json_handler(429, {"title": "Too Many Requests", "status": 429})},
        base_url="https://api.adminkit.net",
    )
    client = AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))
    try:
        with pytest.raises(ApiRateLimited):
            await check_ip(client)
    finally:
        await client.aclose()


async def test_check_ip_api_non_json_200_is_error_envelope() -> None:
    api = make_client({("GET", "/v1/check/my-ip"): _html}, base_url="https://api.adminkit.net")
    client = AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))
    try:
        result = await check_ip(client)
    finally:
        await client.aclose()
    assert result.status == "error"
    assert "unexpected response body" in result.result["message"]


@pytest.mark.parametrize(
    "handler",
    [_html, lambda _r: httpx.Response(200, json=["not", "an", "object"])],
    ids=["html", "json-list"],
)
async def test_check_ip_site_fallback_bad_body_is_error_envelope(handler: Handler) -> None:
    site = make_client({("GET", "/api/ip"): handler}, base_url="https://adminkit.net")
    client = AdminKitClient(all_not_implemented_api(), site)
    try:
        result = await check_ip(client)
    finally:
        await client.aclose()
    assert result.status == "error"
    assert "unexpected response body" in result.result["message"]
    assert result.report_url == "https://adminkit.net/tools/my-ip/?utm_source=mcp"


async def test_check_ip_site_fallback_4xx_is_error_envelope() -> None:
    site = make_client(
        {("GET", "/api/ip"): json_handler(403, {"title": "Forbidden", "status": 403})},
        base_url="https://adminkit.net",
    )
    client = AdminKitClient(all_not_implemented_api(), site)
    try:
        result = await check_ip(client)
    finally:
        await client.aclose()
    assert result.status == "error"
    assert result.result["http_status"] == 403
