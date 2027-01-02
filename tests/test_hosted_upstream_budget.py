"""Hosted endpoint fair share of the Check API (plan row A14 follow-up): the opt-in service key
`ADMINKIT_MCP_HOSTED_API_KEY`, the global upstream budget (`upstream.UpstreamBudget`), each
client's half share of it, and upstream 429s reported as "hosted endpoint busy". Every Check API
call goes to an `httpx.MockTransport`; HTTP-level tests drive the ASGI app in process."""

from __future__ import annotations

import json
import logging
from typing import Any, cast

import httpx
import pytest

from adminkit_mcp.client import API_KEY_HEADER, AdminKitClient
from adminkit_mcp.config import Settings, for_hosted_http, hosted_upstream_budget_per_minute
from adminkit_mcp.hosted import build_hosted_http_app
from adminkit_mcp.server import build_server
from adminkit_mcp.upstream import UPSTREAM_CLIENT, UpstreamBudget
from fakes.fake_api import all_not_implemented_api, make_recording_client, subnet_payload
from test_hosted_http import _BASE_URL, _MCP_HEADERS, _run_asgi_lifespan

# Obviously fake placeholders (AGENTS.md: no real secrets, even in fixtures).
_GENERIC_KEY = "generic-key-placeholder-not-for-hosted"
_SERVICE_KEY = "hosted-service-key-placeholder-0000"


def _subnet_api(
    calls: list[str], *, status: int = 200, headers: dict[str, str] | None = None
) -> httpx.AsyncClient:
    def handler(_req: httpx.Request) -> httpx.Response:
        if status == 200:
            return httpx.Response(200, json=subnet_payload())
        return httpx.Response(status, headers=headers, json={"title": "Too Many Requests", "status": status})

    return make_recording_client(
        calls, {("GET", "/v1/tools/subnet"): handler}, base_url="https://api.adminkit.net"
    )


def _hosted_client(api: httpx.AsyncClient, per_minute: float | None) -> AdminKitClient:
    site = all_not_implemented_api(base_url="https://adminkit.net")
    return AdminKitClient(api, site, upstream_budget=UpstreamBudget(per_minute))


async def _call(client: AdminKitClient, tool: str, args: dict[str, Any]) -> dict[str, Any]:
    mcp = build_server(client, settings=for_hosted_http(Settings()))
    result = await mcp.call_tool(tool, args)
    return cast("dict[str, Any]", result[1])  # type: ignore[index]


def _assert_busy(structured: dict[str, Any]) -> None:
    assert structured["status"] == "error"
    result = structured["result"]
    assert result["busy"] is True
    assert result["retryable"] is True
    assert "hosted AdminKit MCP endpoint is busy" in result["message"]
    assert "pip install adminkit-mcp" in structured["fix_hint"]
    assert "ADMINKIT_API_KEY" in structured["fix_hint"]
    assert "HTTP 429" not in json.dumps(structured)


# --- service key ---------------------------------------------------------------------------------


async def test_hosted_ignores_generic_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ADMINKIT_API_KEY", _GENERIC_KEY)
    monkeypatch.delenv("ADMINKIT_MCP_HOSTED_API_KEY", raising=False)
    anonymous = for_hosted_http(Settings.from_env())
    assert anonymous.api_key is None
    assert hosted_upstream_budget_per_minute(anonymous) == 18.0

    # With a service key set as well, hosted mode forwards the service key, never the generic one.
    monkeypatch.setenv("ADMINKIT_MCP_HOSTED_API_KEY", _SERVICE_KEY)
    keyed = for_hosted_http(Settings.from_env())
    assert keyed.api_key == _SERVICE_KEY
    client = AdminKitClient.from_settings(keyed)
    try:
        assert client._api_client.headers.get(API_KEY_HEADER) == _SERVICE_KEY  # noqa: SLF001
        assert API_KEY_HEADER.lower() not in {k.lower() for k in client._site_client.headers}  # noqa: SLF001
    finally:
        await client.aclose()

    # Local/stdio use keeps the generic key and ignores the hosted one.
    local = Settings.from_env()
    assert local.api_key == _GENERIC_KEY


async def test_hosted_service_key_sent_upstream_and_redacted(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    monkeypatch.delenv("ADMINKIT_API_KEY", raising=False)
    monkeypatch.setenv("ADMINKIT_MCP_HOSTED_API_KEY", _SERVICE_KEY)
    settings = for_hosted_http(Settings.from_env())
    assert _SERVICE_KEY not in repr(settings)
    assert _SERVICE_KEY not in repr(Settings.from_env())
    assert hosted_upstream_budget_per_minute(settings) is None  # unlimited by default with a key

    seen: list[str | None] = []
    answers = iter(
        [httpx.Response(200, json=subnet_payload()), httpx.Response(429, headers={"Retry-After": "7"})]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get(API_KEY_HEADER))
        return next(answers)

    client = AdminKitClient.from_settings(settings)
    client._api_client._transport = httpx.MockTransport(handler)  # noqa: SLF001 -- no real network
    try:
        mcp = build_server(client, settings=settings)
        ok = await mcp.call_tool("subnet_calc", {"cidr": "192.0.2.0/24"})
        busy = await mcp.call_tool("subnet_calc", {"cidr": "192.0.2.0/24"})
        # Account tools never read the service key's organization.
        assets = await mcp.call_tool("list_assets", {})
    finally:
        await client.aclose()

    assert seen == [_SERVICE_KEY, _SERVICE_KEY]
    assert cast("dict[str, Any]", ok[1])["status"] == "ok"  # type: ignore[index]
    busy_result = cast("dict[str, Any]", busy[1])  # type: ignore[index]
    _assert_busy(busy_result)
    assets_result = cast("dict[str, Any]", assets[1])  # type: ignore[index]
    assert assets_result["status"] == "skipped"
    for output in (ok, busy, assets):
        assert _SERVICE_KEY not in json.dumps(output[1], default=str)  # type: ignore[index]
    assert _SERVICE_KEY not in caplog.text


def test_unlimited_upstream_budget_needs_service_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ADMINKIT_MCP_HOSTED_API_KEY", raising=False)
    monkeypatch.setenv("ADMINKIT_MCP_HOSTED_UPSTREAM_PER_MINUTE", "unlimited")
    with pytest.raises(ValueError, match="ADMINKIT_MCP_HOSTED_API_KEY"):
        Settings.from_env()
    monkeypatch.setenv("ADMINKIT_MCP_HOSTED_API_KEY", _SERVICE_KEY)
    assert hosted_upstream_budget_per_minute(for_hosted_http(Settings.from_env())) is None
    monkeypatch.setenv("ADMINKIT_MCP_HOSTED_UPSTREAM_PER_MINUTE", "120")
    assert hosted_upstream_budget_per_minute(for_hosted_http(Settings.from_env())) == 120.0
    monkeypatch.setenv("ADMINKIT_MCP_HOSTED_UPSTREAM_PER_MINUTE", "0")
    with pytest.raises(ValueError, match="ADMINKIT_MCP_HOSTED_UPSTREAM_PER_MINUTE"):
        Settings.from_env()


# --- global budget and per-client share ----------------------------------------------------------


async def test_hosted_global_budget_busy_error() -> None:
    calls: list[str] = []
    client = _hosted_client(_subnet_api(calls), per_minute=2.0)
    try:
        first = await _call(client, "subnet_calc", {"cidr": "192.0.2.0/24"})
        second = await _call(client, "subnet_calc", {"cidr": "192.0.2.0/24"})
        third = await _call(client, "subnet_calc", {"cidr": "192.0.2.0/24"})
    finally:
        await client.aclose()

    assert first["status"] == second["status"] == "ok"
    _assert_busy(third)
    assert "shared Check API budget is used up" in third["result"]["message"]
    seconds = third["result"]["retry_after_seconds"]
    assert isinstance(seconds, int) and seconds >= 1
    assert f"retry in {seconds} s" in third["result"]["message"]
    assert calls == ["GET /v1/tools/subnet"] * 2, "no request may be sent once the budget is empty"


def test_default_client_share_is_half_the_global_budget() -> None:
    budget = UpstreamBudget(18.0)
    assert budget.client_share_per_minute == 9.0
    for _ in range(9):
        budget.take("203.0.113.5")
    with pytest.raises(Exception, match="this client has used its share"):
        budget.take("203.0.113.5")
    for _ in range(9):
        budget.take("203.0.113.9")
    with pytest.raises(Exception, match="shared Check API budget is used up"):
        budget.take("198.51.100.1")


async def test_one_client_cannot_exhaust_global_budget() -> None:
    """Through the real hosted ASGI app: client A (well inside its inbound rate limit) gets
    only half of the shared upstream budget, so client B still gets through."""
    calls: list[str] = []
    client = _hosted_client(_subnet_api(calls), per_minute=4.0)
    settings = for_hosted_http(Settings())
    app = build_hosted_http_app(build_server(client, settings=settings), settings=settings)

    def tool_call(n: int) -> bytes:
        return json.dumps(
            {
                "jsonrpc": "2.0",
                "id": n,
                "method": "tools/call",
                "params": {"name": "subnet_calc", "arguments": {"cidr": "192.0.2.0/24"}},
            }
        ).encode()

    def structured(resp: httpx.Response) -> dict[str, Any]:
        assert resp.status_code == 200, resp.text
        payload = json.loads(resp.text.split("data:", 1)[1].strip())
        return cast("dict[str, Any]", payload["result"]["structuredContent"])

    async with _run_asgi_lifespan(app):
        transport_a = httpx.ASGITransport(app=app, client=("203.0.113.5", 1))
        transport_b = httpx.ASGITransport(app=app, client=("203.0.113.9", 1))
        async with httpx.AsyncClient(transport=transport_a, base_url=_BASE_URL) as client_a:
            a = [
                structured(await client_a.post("/mcp", content=tool_call(i), headers=_MCP_HEADERS))
                for i in range(3)
            ]
        async with httpx.AsyncClient(transport=transport_b, base_url=_BASE_URL) as client_b:
            b = [
                structured(await client_b.post("/mcp", content=tool_call(i), headers=_MCP_HEADERS))
                for i in range(2)
            ]
    await client.aclose()

    assert [r["status"] for r in a[:2]] == ["ok", "ok"]
    _assert_busy(a[2])
    assert "this client has used its share" in a[2]["result"]["message"]
    assert [r["status"] for r in b] == ["ok", "ok"]
    assert len(calls) == 4
    assert UPSTREAM_CLIENT.get() is None  # reset after each request


# --- upstream 429 --------------------------------------------------------------------------------


async def test_upstream_429_maps_to_busy() -> None:
    calls: list[str] = []
    client = _hosted_client(_subnet_api(calls, status=429, headers={"Retry-After": "17"}), per_minute=18.0)
    try:
        structured = await _call(client, "subnet_calc", {"cidr": "192.0.2.0/24"})
    finally:
        await client.aclose()

    _assert_busy(structured)
    assert structured["result"]["retry_after_seconds"] == 17
    assert "retry in 17 s" in structured["result"]["message"]
    assert "AdminKit API is rate limiting it" in structured["result"]["message"]


async def test_upstream_429_on_every_check_domain_sub_check_maps_to_busy() -> None:
    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(429, headers={"Retry-After": "5"})

    api = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="https://api.adminkit.net")
    client = _hosted_client(api, per_minute=None)
    try:
        # A public IP literal: the hosted target guard needs no DNS lookup for it.
        structured = await _call(client, "check_domain", {"domain": "8.8.8.8"})
    finally:
        await client.aclose()

    _assert_busy(structured)
    assert structured["result"]["retry_after_seconds"] == 5


async def test_local_mode_upstream_429_stays_rate_limited() -> None:
    """Regression guard: stdio/local use keeps the standard rate-limited envelope."""
    calls: list[str] = []
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(_subnet_api(calls, status=429, headers={"Retry-After": "3"}), site)
    try:
        result = await build_server(client).call_tool("subnet_calc", {"cidr": "192.0.2.0/24"})
    finally:
        await client.aclose()
    structured = cast("dict[str, Any]", result[1])  # type: ignore[index]
    assert structured["result"]["rate_limited"] is True
    assert "busy" not in structured["result"]
    assert structured["result"]["retry_after_seconds"] == 3
