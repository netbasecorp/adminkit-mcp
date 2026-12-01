"""`AdminKitClient.call_api` outage mapping: transport errors and 5xx become `ApiOutage` (an
`ApiUnavailable`), so every tool's documented fallback runs. Mocked HTTP only."""

from __future__ import annotations

import httpx
import pytest

from adminkit_mcp.client import AdminKitClient, ApiOutage, ApiRateLimited, ApiUnavailable
from adminkit_mcp.tools.explain_report import explain_report
from adminkit_mcp.tools.list_assets import list_assets
from adminkit_mcp.tools.subnet_calc import subnet_calc
from fakes.fake_api import all_not_implemented_api, json_handler, make_client


def _client(api: httpx.AsyncClient) -> AdminKitClient:
    return AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))


@pytest.mark.parametrize("status", [500, 502, 503, 504])
async def test_call_api_maps_5xx_to_unavailable(status: int) -> None:
    api = make_client(
        {("GET", "/v1/x"): json_handler(status, {"title": "boom", "status": status})},
        base_url="https://api.adminkit.net",
    )
    client = _client(api)
    try:
        with pytest.raises(ApiUnavailable) as info:
            await client.call_api("GET", "/v1/x")
    finally:
        await client.aclose()
    assert isinstance(info.value, ApiOutage)
    assert info.value.status_code == status
    assert info.value.response is not None and info.value.response.status_code == status


@pytest.mark.parametrize(
    "exc_type", [httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout, httpx.RemoteProtocolError]
)
async def test_call_api_maps_transport_error_to_unavailable(exc_type: type[httpx.TransportError]) -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise exc_type("mocked transport failure", request=request)

    client = _client(
        httpx.AsyncClient(transport=httpx.MockTransport(fail), base_url="https://api.adminkit.net")
    )
    try:
        with pytest.raises(ApiOutage) as info:
            await client.call_api("GET", "/v1/x")
    finally:
        await client.aclose()
    assert info.value.status_code == 0
    assert info.value.response is None
    assert info.value.detail == exc_type.__name__


async def test_call_api_keeps_404_501_429_and_4xx_mapping() -> None:
    api = make_client(
        {
            ("GET", "/v1/nf"): json_handler(404, {"status": 404}),
            ("GET", "/v1/ni"): json_handler(501, {"status": 501}),
            ("GET", "/v1/rl"): json_handler(429, {"status": 429}),
            ("GET", "/v1/bad"): json_handler(422, {"status": 422}),
        },
        base_url="https://api.adminkit.net",
    )
    client = _client(api)
    try:
        for path in ("/v1/nf", "/v1/ni"):
            with pytest.raises(ApiUnavailable) as info:
                await client.call_api("GET", path)
            assert not isinstance(info.value, ApiOutage)
        with pytest.raises(ApiRateLimited):
            await client.call_api("GET", "/v1/rl")
        with pytest.raises(httpx.HTTPStatusError) as status_info:
            await client.call_api("GET", "/v1/bad")
        assert status_info.value.response.status_code == 422
    finally:
        await client.aclose()


async def test_explain_report_outage_is_not_reported_as_missing_report() -> None:
    api = make_client(
        {("GET", "/v1/report/rpt_01H8"): json_handler(500, {"status": 500})},
        base_url="https://api.adminkit.net",
    )
    client = _client(api)
    try:
        result = await explain_report(client, "rpt_01H8")
    finally:
        await client.aclose()
    assert result.status == "not_available"
    assert "could not be reached" in result.result["message"]
    assert "No saved report" not in result.result["message"]


async def test_offline_and_account_tools_answer_not_available_on_outage() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused (mocked)", request=request)

    api = httpx.AsyncClient(
        transport=httpx.MockTransport(refuse),
        base_url="https://api.adminkit.net",
        headers={"X-API-Key": "test-placeholder"},
    )
    client = _client(api)
    try:
        subnet = await subnet_calc(client, "192.0.2.0/24")
        assets = await list_assets(client)
    finally:
        await client.aclose()
    assert subnet.status == "not_available"
    assert "could not be reached" in subnet.result["message"]
    assert assets.status == "not_available"
