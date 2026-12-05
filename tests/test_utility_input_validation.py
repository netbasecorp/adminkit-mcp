"""Local input validation for the single-argument offline utility tools: empty, blank or
oversized arguments are refused before any HTTP request (README "checked locally first")."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pytest

from adminkit_mcp.client import AdminKitClient
from adminkit_mcp.envelope import ToolResponse
from adminkit_mcp.tools.ip_info import MAX_IP_LENGTH as IP_INFO_MAX
from adminkit_mcp.tools.ip_info import ip_info
from adminkit_mcp.tools.ipv6_info import MAX_IP_LENGTH as IPV6_INFO_MAX
from adminkit_mcp.tools.ipv6_info import ipv6_info
from adminkit_mcp.tools.mac_vendor import MAX_MAC_LENGTH, mac_vendor
from adminkit_mcp.tools.subnet_calc import MAX_CIDR_LENGTH, subnet_calc
from adminkit_mcp.tools.user_agent import MAX_UA_LENGTH, user_agent
from fakes.fake_api import (
    all_not_implemented_api,
    ip_info_payload,
    ipv6_info_payload,
    mac_vendor_payload,
    subnet_payload,
    user_agent_payload,
)

API_BASE = "https://api.adminkit.net"
SITE_BASE = "https://adminkit.net"

ToolFn = Callable[[AdminKitClient, str], Awaitable[ToolResponse]]

# (tool fn, argument name, cap, report page, API path, valid argument, fake 200 payload)
TOOLS: list[tuple[ToolFn, str, int, str, str, str, dict[str, Any]]] = [
    (
        subnet_calc,
        "cidr",
        MAX_CIDR_LENGTH,
        "https://adminkit.net/tools/subnet-calculator/?utm_source=mcp",
        "/v1/tools/subnet",
        "192.0.2.0/24",
        subnet_payload(),
    ),
    (
        ip_info,
        "ip",
        IP_INFO_MAX,
        "https://adminkit.net/tools/ip-info/?utm_source=mcp",
        "/v1/tools/ip-info",
        "203.0.113.9",
        ip_info_payload(),
    ),
    (
        ipv6_info,
        "ip",
        IPV6_INFO_MAX,
        "https://adminkit.net/tools/ipv6-info/?utm_source=mcp",
        "/v1/tools/ipv6-info",
        "2001:db8::1",
        ipv6_info_payload(),
    ),
    (
        mac_vendor,
        "mac",
        MAX_MAC_LENGTH,
        "https://adminkit.net/tools/mac-lookup/?utm_source=mcp",
        "/v1/tools/mac-vendor",
        "00:1A:2B:3C:4D:5E",
        mac_vendor_payload(),
    ),
    (
        user_agent,
        "ua",
        MAX_UA_LENGTH,
        "https://adminkit.net/tools/user-agent/?utm_source=mcp",
        "/v1/tools/user-agent",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/119.0.0.0",
        user_agent_payload(),
    ),
]
TOOL_IDS = [tool.__name__ for tool, *_ in TOOLS]


def _failing_api() -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        pytest.fail(f"no request may be sent for refused input, got {request.method} {request.url}")

    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url=API_BASE)


def _failing_site() -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        pytest.fail(f"no site request may be sent, got {request.method} {request.url}")

    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url=SITE_BASE)


def test_caps_match_platform_and_sibling_limits() -> None:
    # UA: platform `_UA_MAX_LENGTH`; the rest have no platform cap, so use the sibling caps
    # (ip_in_cidr: 64 for ip/cidr, ipv6_eui64: 32 for mac).
    assert MAX_UA_LENGTH == 512
    assert MAX_CIDR_LENGTH == IP_INFO_MAX == IPV6_INFO_MAX == 64
    assert MAX_MAC_LENGTH == 32


@pytest.mark.parametrize("case", ["empty", "whitespace", "over_cap"])
@pytest.mark.parametrize(("tool", "arg", "cap", "page", "path", "valid", "payload"), TOOLS, ids=TOOL_IDS)
async def test_utility_tool_rejects_bad_input_without_a_request(
    case: str,
    tool: ToolFn,
    arg: str,
    cap: int,
    page: str,
    path: str,
    valid: str,
    payload: dict[str, Any],
) -> None:
    value, message = {
        "empty": ("", f"{arg} must not be empty."),
        "whitespace": ("  \t\n ", f"{arg} must not be empty."),
        "over_cap": ("1" * (cap + 1), f"{arg} must be at most {cap} characters."),
    }[case]
    client = AdminKitClient(_failing_api(), _failing_site())
    try:
        result = await tool(client, value)
    finally:
        await client.aclose()
    assert result.tool == tool.__name__
    assert result.status == "error"
    assert result.result == {"message": message}
    assert result.report_url == page


@pytest.mark.parametrize(("tool", "arg", "cap", "page", "path", "valid", "payload"), TOOLS, ids=TOOL_IDS)
async def test_utility_tool_valid_input_reaches_api(
    tool: ToolFn,
    arg: str,
    cap: int,
    page: str,
    path: str,
    valid: str,
    payload: dict[str, Any],
) -> None:
    seen: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.path, request.url.params[arg]))
        return httpx.Response(200, json=payload)

    api = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url=API_BASE)
    client = AdminKitClient(api, all_not_implemented_api(base_url=SITE_BASE))
    try:
        result = await tool(client, valid)
        # Exactly at the cap is still sent (the fake API answers 200 regardless of content).
        at_cap = await tool(client, "1" * cap)
    finally:
        await client.aclose()
    assert result.status == "ok"
    assert at_cap.status == "ok"
    assert seen == [(path, valid), (path, "1" * cap)]
