from __future__ import annotations

import httpx
import pytest

from adminkit_mcp.client import AdminKitClient, ApiRateLimited
from adminkit_mcp.tools.check_domain import check_domain
from fakes.fake_api import Handler, all_not_implemented_api, check_result_payload, json_handler, make_client


async def test_check_domain_not_available_when_all_sub_checks_are_501() -> None:
    api = all_not_implemented_api()
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await check_domain(client, "example.com")
    finally:
        await client.aclose()
    assert result.status == "not_available"
    assert result.report_url == "https://adminkit.net/tools/whois/?utm_source=mcp"


async def test_check_domain_aggregates_available_sub_checks() -> None:
    api = make_client(
        {
            ("POST", "/v1/check/whois"): json_handler(
                200, check_result_payload(check="whois", target="example.com", status="ok")
            ),
            ("POST", "/v1/check/tls"): json_handler(
                200, check_result_payload(check="tls", target="example.com", status="warn")
            ),
        },
        base_url="https://api.adminkit.net",
    )
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await check_domain(client, "example.com")
    finally:
        await client.aclose()
    assert result.status == "warn"
    assert set(result.result["checks"].keys()) == {"whois", "tls"}


async def test_check_domain_uses_http_headers_kind() -> None:
    """Regression test for the http -> http-headers wiring bug: the HTTP sub-check must hit
    `/v1/check/http-headers`, never the nonexistent `/v1/check/http`, and its findings must
    surface in the aggregate."""
    seen_paths: list[str] = []

    def recording_handler(check: str, status: str, findings: list[dict[str, object]]) -> Handler:
        def handler(request: httpx.Request) -> httpx.Response:
            seen_paths.append(request.url.path)
            return httpx.Response(
                200,
                json=check_result_payload(
                    check=check, target="example.com", status=status, findings=findings
                ),
            )

        return handler

    api = make_client(
        {
            ("POST", "/v1/check/whois"): recording_handler("whois", "ok", []),
            ("POST", "/v1/check/tls"): recording_handler("tls", "ok", []),
            ("POST", "/v1/check/http-headers"): recording_handler(
                "http-headers",
                "warn",
                [{"id": "http.missing_hsts", "fix_hint": "Add Strict-Transport-Security."}],
            ),
        },
        base_url="https://api.adminkit.net",
    )
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await check_domain(client, "example.com")
    finally:
        await client.aclose()

    assert "/v1/check/http-headers" in seen_paths
    assert "/v1/check/http" not in seen_paths
    assert set(result.result["checks"].keys()) == {"whois", "tls", "http-headers"}
    http_headers_result = result.result["checks"]["http-headers"]
    assert http_headers_result["result"]["findings"] == [
        {"id": "http.missing_hsts", "fix_hint": "Add Strict-Transport-Security."}
    ]
    assert result.status == "warn"


async def test_check_domain_fail_outranks_warn() -> None:
    api = make_client(
        {
            ("POST", "/v1/check/whois"): json_handler(
                200, check_result_payload(check="whois", target="example.com", status="warn")
            ),
            ("POST", "/v1/check/tls"): json_handler(
                200, check_result_payload(check="tls", target="example.com", status="fail")
            ),
            ("POST", "/v1/check/http-headers"): json_handler(
                200, check_result_payload(check="http-headers", target="example.com", status="ok")
            ),
        },
        base_url="https://api.adminkit.net",
    )
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await check_domain(client, "example.com")
    finally:
        await client.aclose()
    assert result.status == "fail"
    assert set(result.result["checks"].keys()) == {"whois", "tls", "http-headers"}


async def test_check_domain_drops_sub_check_returning_500() -> None:
    api = make_client(
        {
            ("POST", "/v1/check/whois"): json_handler(500, {"title": "Internal Server Error", "status": 500}),
            ("POST", "/v1/check/tls"): json_handler(
                200, check_result_payload(check="tls", target="example.com", status="ok")
            ),
            ("POST", "/v1/check/http-headers"): json_handler(
                200, check_result_payload(check="http-headers", target="example.com", status="warn")
            ),
        },
        base_url="https://api.adminkit.net",
    )
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await check_domain(client, "example.com")
    finally:
        await client.aclose()
    assert result.status == "warn"
    assert set(result.result["checks"].keys()) == {"tls", "http-headers"}


async def test_check_domain_keeps_rejected_sub_checks_as_errors() -> None:
    """A 4xx and a non-JSON 200 are kept as `error` entries (never dropped as unreachable), so
    the overview is `error`, not `ok`; the sub-check that answered is still aggregated."""

    def not_json(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"<html>proxy error</html>")

    api = make_client(
        {
            ("POST", "/v1/check/whois"): json_handler(400, {"title": "Bad Request", "status": 400}),
            ("POST", "/v1/check/tls"): not_json,
            ("POST", "/v1/check/http-headers"): json_handler(
                200, check_result_payload(check="http-headers", target="example.com", status="ok")
            ),
        },
        base_url="https://api.adminkit.net",
    )
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await check_domain(client, "example.com")
    finally:
        await client.aclose()
    assert result.status == "error"
    checks = result.result["checks"]
    assert set(checks.keys()) == {"whois", "tls", "http-headers"}
    assert checks["whois"]["status"] == "error"
    assert checks["whois"]["result"] == {"message": "Bad Request", "http_status": 400}
    assert checks["tls"]["status"] == "error"
    assert "unexpected response body" in checks["tls"]["result"]["message"]
    assert checks["http-headers"]["status"] == "ok"


@pytest.mark.parametrize(
    ("code", "detail"),
    [(401, "API key revoked."), (422, "target is not a valid domain name.")],
)
async def test_check_domain_all_sub_checks_4xx_returns_api_error_not_outage(code: int, detail: str) -> None:
    rejected = json_handler(code, {"title": "Rejected", "detail": detail, "status": code})
    api = make_client(
        {("POST", f"/v1/check/{kind}"): rejected for kind in ("whois", "tls", "http-headers")},
        base_url="https://api.adminkit.net",
    )
    client = AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))
    try:
        result = await check_domain(client, "example.com")
    finally:
        await client.aclose()
    assert result.status == "error"
    assert result.tool == "check_domain"
    assert result.result["message"] == detail
    assert result.result["http_status"] == code
    assert result.fix_hint == detail
    assert "unavailable" not in (result.fix_hint or "").lower()
    assert result.report_url == "https://adminkit.net/tools/whois/?utm_source=mcp"


async def test_check_domain_4xx_with_outages_returns_api_error() -> None:
    """A 401 on one sub-check and an outage on the others: the 401 reason is reported."""
    api = make_client(
        {
            ("POST", "/v1/check/whois"): json_handler(401, {"title": "Unauthorized", "status": 401}),
            ("POST", "/v1/check/tls"): json_handler(503, {"title": "Unavailable", "status": 503}),
        },
        base_url="https://api.adminkit.net",
    )
    client = AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))
    try:
        result = await check_domain(client, "example.com")
    finally:
        await client.aclose()
    assert result.status == "error"
    assert result.result["http_status"] == 401


async def test_check_domain_4xx_with_rate_limit_still_reports_4xx() -> None:
    api = make_client(
        {
            ("POST", "/v1/check/whois"): json_handler(401, {"detail": "API key revoked.", "status": 401}),
            ("POST", "/v1/check/tls"): json_handler(429, {"title": "Too Many Requests", "status": 429}),
        },
        base_url="https://api.adminkit.net",
    )
    client = AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))
    try:
        result = await check_domain(client, "example.com")
    finally:
        await client.aclose()
    assert result.status == "error"
    assert result.result["message"] == "API key revoked."


async def test_check_domain_all_rate_limited_surfaces_rate_limit() -> None:
    limited = json_handler(429, {"title": "Too Many Requests", "status": 429})
    api = make_client(
        {
            ("POST", "/v1/check/whois"): limited,
            ("POST", "/v1/check/tls"): limited,
            ("POST", "/v1/check/http-headers"): limited,
        },
        base_url="https://api.adminkit.net",
    )
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        with pytest.raises(ApiRateLimited):
            await check_domain(client, "example.com")
    finally:
        await client.aclose()


def _domain_api(statuses: dict[str, str]) -> AdminKitClient:
    api = make_client(
        {
            ("POST", f"/v1/check/{kind}"): json_handler(
                200, check_result_payload(check=kind, target="example.com", status=status)
            )
            for kind, status in statuses.items()
        },
        base_url="https://api.adminkit.net",
    )
    return AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        ({"whois": "ok", "tls": "error", "http-headers": "error"}, "error"),
        ({"whois": "ok", "tls": "skipped", "http-headers": "ok"}, "error"),
        ({"whois": "ok", "tls": "error", "http-headers": "warn"}, "warn"),
        ({"whois": "fail", "tls": "error", "http-headers": "warn"}, "fail"),
        ({"whois": "ok", "tls": "ok", "http-headers": "ok"}, "ok"),
    ],
)
async def test_check_domain_error_sub_check_is_never_rolled_up_to_ok(
    statuses: dict[str, str], expected: str
) -> None:
    client = _domain_api(statuses)
    try:
        result = await check_domain(client, "example.com")
    finally:
        await client.aclose()
    assert result.status == expected
    assert {k: v["status"] for k, v in result.result["checks"].items()} == statuses
