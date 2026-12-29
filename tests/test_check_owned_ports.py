from __future__ import annotations

import json
from typing import Any, cast

import httpx
import pytest

from adminkit_mcp.client import AdminKitClient
from adminkit_mcp.config import Settings, for_hosted_http
from adminkit_mcp.server import build_server
from adminkit_mcp.tools.check_owned_ports import check_owned_ports
from fakes.fake_api import all_not_implemented_api, check_result_payload, json_handler, make_client


async def test_check_owned_ports_not_available_yet() -> None:
    api = all_not_implemented_api()
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await check_owned_ports(client, "203.0.113.9")
    finally:
        await client.aclose()
    assert result.status == "not_available"
    assert result.report_url == "https://adminkit.net/tools/port-check/?utm_source=mcp"


async def test_check_owned_ports_uses_live_api_when_available() -> None:
    api = make_client(
        {
            ("POST", "/v1/check/ports"): json_handler(
                200,
                check_result_payload(
                    check="ports",
                    target="203.0.113.9",
                    status="warn",
                    findings=[{"fix_hint": "Close Telnet (23) on this host."}],
                ),
            )
        },
        base_url="https://api.adminkit.net",
    )
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await check_owned_ports(client, "203.0.113.9")
    finally:
        await client.aclose()
    assert result.status == "warn"
    assert result.fix_hint == "Close Telnet (23) on this host."


def _recording_api(seen: list[httpx.Request]) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=check_result_payload(check="ports", target="203.0.113.9"))

    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="https://api.adminkit.net")


@pytest.mark.parametrize("target", ["example.com", "example.com:8443", "203.0.113.9", "127.0.0.1"])
async def test_hosted_check_owned_ports_sends_no_request_and_skips(target: str) -> None:
    """Hosted mode: the platform would treat this server's egress IP as "the caller's own IP", so
    the tool never forwards any target (hostname or IP) and answers `skipped` instead."""
    api_seen: list[httpx.Request] = []
    site_seen: list[httpx.Request] = []
    client = AdminKitClient(_recording_api(api_seen), _recording_api(site_seen))
    mcp = build_server(client, settings=for_hosted_http(Settings()))
    try:
        result = await mcp.call_tool("check_owned_ports", {"target": target})
    finally:
        await client.aclose()
    structured = cast("dict[str, Any]", result[1])  # type: ignore[index]
    assert api_seen == [] and site_seen == [], "hosted check_owned_ports must send no request"
    assert structured["status"] == "skipped"
    assert "cannot check your own ports" in structured["result"]["message"]
    assert structured["report_url"] == "https://adminkit.net/tools/port-check/?utm_source=mcp"


@pytest.mark.parametrize(
    "target", ["example.com", "verified-asset.example.com", "203.0.113.9:22", "fe80::1%eth0", ""]
)
async def test_local_check_owned_ports_rejects_hostname(target: str) -> None:
    """Local mode: `/v1/check/ports` only accepts an IP literal (platform `validate_ip`), so a
    hostname is refused locally with a clear message and no request."""
    seen: list[httpx.Request] = []
    client = AdminKitClient(_recording_api(seen), _recording_api(seen))
    mcp = build_server(client, settings=Settings())
    try:
        result = await mcp.call_tool("check_owned_ports", {"target": target})
    finally:
        await client.aclose()
    structured = cast("dict[str, Any]", result[1])  # type: ignore[index]
    assert seen == []
    assert structured["status"] == "error"
    assert "is not an IP address" in structured["result"]["message"]


async def test_local_check_owned_ports_forwards_canonical_ip() -> None:
    seen: list[httpx.Request] = []
    client = AdminKitClient(_recording_api(seen), all_not_implemented_api(base_url="https://adminkit.net"))
    mcp = build_server(client, settings=Settings())
    try:
        await mcp.call_tool("check_owned_ports", {"target": " 2001:DB8:0::1 "})
    finally:
        await client.aclose()
    assert [json.loads(r.content)["target"] for r in seen] == ["2001:db8::1"]
