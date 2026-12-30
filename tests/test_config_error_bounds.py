"""Bounds on two env settings and on API error text. `ADMINKIT_MCP_TIMEOUT_SECONDS` and
`ADMINKIT_MCP_HOSTED_MAX_BODY_BYTES` used to bypass validation (0, negative, nan, inf reached
httpx / the MCP SDK); now they exit with code 2 like the other settings. Every API error text
that reaches a tool result is a stripped string of at most 200 chars -- never a 5000-char
detail or the repr() of a FastAPI 422 `detail` list. Mocked HTTP only; the key below is a fake
placeholder, not a credential."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from adminkit_mcp.cli import main
from adminkit_mcp.client import API_KEY_HEADER, AdminKitClient, ApiRateLimited, problem_detail
from adminkit_mcp.config import DEFAULT_HOSTED_MAX_BODY_BYTES, DEFAULT_TIMEOUT_SECONDS, Settings
from adminkit_mcp.ratelimit import RateLimiter
from adminkit_mcp.tools.dns_lookup import dns_lookup
from adminkit_mcp.tools.explain_report import explain_report
from adminkit_mcp.tools.list_assets import list_assets
from adminkit_mcp.tools.subnet_calc import subnet_calc
from fakes.fake_api import (
    Handler,
    all_not_implemented_api,
    json_handler,
    make_client,
    make_recording_client,
    problem_payload,
)

API = "https://api.adminkit.net"
SITE = "https://adminkit.net"
FAKE_KEY = "ak_test_FAKE_PLACEHOLDER"
LONG = "x" * 5000
FASTAPI_422 = {
    "detail": [
        {
            "type": "missing",
            "loc": ["body", "target"],
            "msg": "Field required",
            "input": {"secret": "y" * 300},
        }
    ]
}

# --- config: timeout and max body ---


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("ADMINKIT_MCP_TIMEOUT_SECONDS", "0"),
        ("ADMINKIT_MCP_TIMEOUT_SECONDS", "-1"),
        ("ADMINKIT_MCP_TIMEOUT_SECONDS", "nan"),
        ("ADMINKIT_MCP_TIMEOUT_SECONDS", "inf"),
        ("ADMINKIT_MCP_TIMEOUT_SECONDS", "slow"),
        ("ADMINKIT_MCP_HOSTED_MAX_BODY_BYTES", "0"),
        ("ADMINKIT_MCP_HOSTED_MAX_BODY_BYTES", "-5"),
        ("ADMINKIT_MCP_HOSTED_MAX_BODY_BYTES", "1.5"),
        ("ADMINKIT_MCP_HOSTED_MAX_BODY_BYTES", "big"),
    ],
)
def test_invalid_timeout_or_max_body_is_a_startup_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=name):
        Settings.from_env()
    assert main([]) == 2
    assert name in capsys.readouterr().err


@pytest.mark.parametrize(
    ("name", "value", "attr", "expected"),
    [
        ("ADMINKIT_MCP_TIMEOUT_SECONDS", "0.5", "timeout_seconds", 0.5),
        ("ADMINKIT_MCP_TIMEOUT_SECONDS", " 30 ", "timeout_seconds", 30.0),
        ("ADMINKIT_MCP_TIMEOUT_SECONDS", "", "timeout_seconds", DEFAULT_TIMEOUT_SECONDS),
        ("ADMINKIT_MCP_HOSTED_MAX_BODY_BYTES", "1", "hosted_max_body_bytes", 1),
        ("ADMINKIT_MCP_HOSTED_MAX_BODY_BYTES", "131072", "hosted_max_body_bytes", 131072),
        ("ADMINKIT_MCP_HOSTED_MAX_BODY_BYTES", "", "hosted_max_body_bytes", DEFAULT_HOSTED_MAX_BODY_BYTES),
    ],
)
def test_valid_timeout_and_max_body_accepted(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str, attr: str, expected: float
) -> None:
    monkeypatch.setenv(name, value)
    assert getattr(Settings.from_env(), attr) == expected


# --- error text bounds ---


def _response(status: int, body: Any) -> httpx.Response:
    return httpx.Response(status, json=body, request=httpx.Request("GET", f"{API}/v1/x"))


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ({"detail": LONG}, "x" * 200),
        ({"detail": "  padded  "}, "padded"),
        ({"detail": FASTAPI_422["detail"], "title": "Unprocessable Entity"}, "Unprocessable Entity"),
        (FASTAPI_422, None),
        ({"detail": {"msg": "nested"}}, None),
        ({"detail": 42}, None),
        ({"detail": "   ", "title": "  "}, None),
        ([LONG], None),
    ],
)
def test_problem_detail_is_agent_safe(body: Any, expected: str | None) -> None:
    assert problem_detail(_response(422, body)) == expected


def _assert_safe(result: dict[str, Any]) -> None:
    """The API-sourced part of each text is <= 200 chars; fixed tool wording (e.g. "... is not
    reachable on the public API right now (<detail>).") may frame it."""
    for key in ("message", "detail"):
        text = result.get(key)
        if text is not None:
            assert isinstance(text, str)
            assert text.count("x") <= 200
            assert len(text) <= 300
            assert "[{" not in text and "{'" not in text
    dumped = json.dumps(result)
    assert "x" * 201 not in dumped
    assert "Field required" not in dumped


def _tools_client(handler: Handler) -> AdminKitClient:
    api = make_client({("GET", "/v1/tools/subnet"): handler}, base_url=API)
    return AdminKitClient(api, all_not_implemented_api(base_url=SITE))


async def test_api_rate_limited_detail_truncated() -> None:
    exc = ApiRateLimited(_response(429, {"detail": LONG}))
    assert exc.detail == "x" * 200
    assert ApiRateLimited(_response(429, FASTAPI_422)).detail is None


@pytest.mark.parametrize(
    ("status", "body"), [(429, {"detail": LONG}), (404, {"detail": LONG}), (422, FASTAPI_422)]
)
async def test_tools_api_error_text_bounded(status: int, body: Any) -> None:
    client = _tools_client(json_handler(status, body))
    try:
        result = await subnet_calc(client, "192.0.2.0/24")
    finally:
        await client.aclose()
    _assert_safe(result.result)
    if status == 429:
        assert result.result["detail"] == "x" * 200
    if status == 422:
        assert result.result["message"] == "Invalid input (HTTP 422)."


@pytest.mark.parametrize(
    ("status", "body"), [(429, {"detail": LONG}), (422, FASTAPI_422), (400, {"detail": LONG})]
)
async def test_api_error_response_bounded(status: int, body: Any) -> None:
    api = make_client({("POST", "/v1/check/dns"): json_handler(status, body)}, base_url=API)
    client = AdminKitClient(api, all_not_implemented_api(base_url=SITE))
    try:
        result = await dns_lookup(client, "example.com")
    finally:
        await client.aclose()
    _assert_safe(result.result)
    _assert_safe({"message": result.fix_hint})
    if status == 422:
        assert result.result["message"] == "The Check API rejected the request (HTTP 422)."


@pytest.mark.parametrize(
    ("status", "body"), [(429, {"detail": LONG}), (422, FASTAPI_422), (400, {"detail": LONG})]
)
async def test_assets_map_error_bounded(status: int, body: Any) -> None:
    api = make_recording_client(
        [],
        {("GET", "/v1/assets"): json_handler(status, body)},
        base_url=API,
        headers={API_KEY_HEADER: FAKE_KEY},
    )
    client = AdminKitClient(api, all_not_implemented_api(base_url=SITE))
    try:
        result = await list_assets(client)
    finally:
        await client.aclose()
    _assert_safe(result.result)
    if status == 422:
        assert result.result["message"] == "Listing assets failed (HTTP 422)."


@pytest.mark.parametrize(
    ("status", "body"),
    [(429, {"detail": LONG}), (422, FASTAPI_422), (503, {"detail": LONG}), (400, {"detail": LONG})],
)
async def test_explain_report_error_text_bounded(status: int, body: Any) -> None:
    report = {"check": "spf", "target": "example.com", "status": "ok", "summary": "ok", "evidence": []}
    api = make_recording_client(
        [],
        {
            ("GET", "/v1/report/rpt_01H8"): json_handler(200, report),
            ("POST", "/v1/ai/explain"): json_handler(status, body),
        },
        base_url=API,
        headers={API_KEY_HEADER: FAKE_KEY},
    )
    client = AdminKitClient(
        api, all_not_implemented_api(base_url=SITE), rate_limiter=RateLimiter(rate=100, burst=100)
    )
    try:
        result = await explain_report(client, "rpt_01H8")
    finally:
        await client.aclose()
    _assert_safe(result.result)


async def test_explain_report_fetch_422_list_uses_fixed_message() -> None:
    api = make_client({("GET", "/v1/report/rpt_01H8"): json_handler(422, FASTAPI_422)}, base_url=API)
    client = AdminKitClient(api, all_not_implemented_api(base_url=SITE))
    try:
        result = await explain_report(client, "rpt_01H8")
    finally:
        await client.aclose()
    assert result.result["message"] == "The report API rejected the request (HTTP 422)."


def test_problem_payload_helper_still_round_trips() -> None:
    assert problem_detail(_response(404, problem_payload(status=404, detail="gone"))) == "gone"
