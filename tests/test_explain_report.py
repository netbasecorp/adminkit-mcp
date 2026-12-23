from __future__ import annotations

import httpx

from adminkit_mcp.client import AdminKitClient
from adminkit_mcp.tools.explain_report import explain_report
from fakes.fake_api import (
    ai_explain_payload,
    all_not_implemented_api,
    check_result_payload,
    json_handler,
    make_client,
    make_recording_client,
    problem_payload,
)


async def test_explain_report_fetches_report_then_calls_ai() -> None:
    calls: list[str] = []
    report = check_result_payload(
        check="spf",
        target="example.com",
        status="warn",
        summary="SPF has too many lookups",
        report_url="https://api.adminkit.net/v1/report/rpt_01H8",
    )
    explanation = ai_explain_payload(check="spf", target="example.com")
    api = make_recording_client(
        calls,
        {
            ("GET", "/v1/report/rpt_01H8"): json_handler(200, report),
            ("POST", "/v1/ai/explain"): json_handler(200, explanation),
        },
        base_url="https://api.adminkit.net",
    )
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await explain_report(client, "rpt_01H8")
    finally:
        await client.aclose()

    assert result.status == "ok"
    assert result.result["explanation"] == explanation["explanation"]
    assert result.result["cited_evidence_ids"] == explanation["cited_evidence_ids"]
    assert result.report_url == report["report_url"] + "?utm_source=mcp"
    assert calls == ["GET /v1/report/rpt_01H8", "POST /v1/ai/explain"]
    assert "/v1/reports/rpt_01H8/explain" not in calls
    assert not any(path.startswith("/v1/reports/") for _method, path in (c.split(" ", 1) for c in calls))


async def test_explain_report_ai_disabled_returns_honest_not_available() -> None:
    report = check_result_payload(check="spf", target="example.com", status="ok", summary="All clear")
    api = make_client(
        {
            ("GET", "/v1/report/rpt_01H8"): json_handler(200, report),
            ("POST", "/v1/ai/explain"): json_handler(
                503,
                problem_payload(
                    status=503,
                    title="Service Unavailable",
                    detail="AI explanation is disabled: no ADMINKIT_CLAUDE_API_KEY is configured.",
                    type_="https://adminkit.net/problems/ai-disabled",
                ),
            ),
        },
        base_url="https://api.adminkit.net",
    )
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await explain_report(client, "rpt_01H8")
    finally:
        await client.aclose()

    assert result.status == "not_available"
    assert "explanation" not in result.result
    assert "disabled" in result.result["message"].lower() or "key" in result.result["message"].lower()


async def test_explain_report_unknown_token_is_honest_not_available() -> None:
    api = make_client(
        {
            ("GET", "/v1/report/rpt_missing"): json_handler(
                404, problem_payload(status=404, title="Not Found", detail="unknown or expired report link.")
            ),
        },
        base_url="https://api.adminkit.net",
    )
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await explain_report(client, "rpt_missing")
    finally:
        await client.aclose()

    assert result.status == "not_available"
    assert "rpt_missing" in result.result["message"]
    assert "explanation" not in result.result


async def test_explain_report_requires_auth() -> None:
    report = check_result_payload(check="spf", target="example.com", status="ok", summary="All clear")
    api = make_client(
        {
            ("GET", "/v1/report/rpt_01H8"): json_handler(200, report),
            ("POST", "/v1/ai/explain"): json_handler(
                401,
                problem_payload(
                    status=401,
                    title="Unauthorized",
                    detail="an X-API-Key is required for this endpoint.",
                    type_="https://adminkit.net/problems/missing-api-key",
                ),
            ),
        },
        base_url="https://api.adminkit.net",
    )
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await explain_report(client, "rpt_01H8")
    finally:
        await client.aclose()

    assert result.status == "error"
    assert "api key" in result.result["message"].lower() or "X-API-Key" in result.result["message"]
    assert "explanation" not in result.result


async def test_explain_report_daily_cap_is_honest_error() -> None:
    report = check_result_payload(check="spf", target="example.com", status="ok", summary="All clear")
    api = make_client(
        {
            ("GET", "/v1/report/rpt_01H8"): json_handler(200, report),
            ("POST", "/v1/ai/explain"): json_handler(
                429,
                problem_payload(
                    status=429,
                    title="Too Many Requests",
                    detail="daily AI budget exceeded for this organization.",
                    type_="https://adminkit.net/problems/ai-daily-cap",
                ),
            ),
        },
        base_url="https://api.adminkit.net",
    )
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await explain_report(client, "rpt_01H8")
    finally:
        await client.aclose()

    assert result.status == "error"
    assert result.result["message"] == "daily AI budget exceeded for this organization."


async def test_explain_report_citation_invalid_fails_closed() -> None:
    report = check_result_payload(check="spf", target="example.com", status="ok", summary="All clear")
    api = make_client(
        {
            ("GET", "/v1/report/rpt_01H8"): json_handler(200, report),
            ("POST", "/v1/ai/explain"): json_handler(
                502,
                problem_payload(
                    status=502,
                    title="Bad Gateway",
                    detail="AI explanation failed citation validation: missing evidence id.",
                    type_="https://adminkit.net/problems/ai-citation-invalid",
                ),
            ),
        },
        base_url="https://api.adminkit.net",
    )
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await explain_report(client, "rpt_01H8")
    finally:
        await client.aclose()

    assert result.status == "error"
    assert "citation" in result.result["message"].lower()
    assert "explanation" not in result.result


async def test_explain_report_rejects_path_traversal_token_without_request() -> None:
    bad_tokens = [
        "../../v1/account/keys",
        "x?y=1",
        "a/b",
        "",
        "..",
        "a#b",
        "a%2Fb",
        "a\\b",
        "a b",
        "a\x00b",
        "a" * 300,
    ]
    for token in bad_tokens:
        calls: list[str] = []
        api = make_recording_client(
            calls,
            {
                ("GET", "/v1/account/keys"): json_handler(200, {"keys": ["replace-with-test-key"]}),
                ("POST", "/v1/ai/explain"): json_handler(200, ai_explain_payload()),
            },
            base_url="https://api.adminkit.net",
            headers={"X-API-Key": "replace-with-test-key"},
        )
        site_calls: list[str] = []
        site = make_recording_client(site_calls, {}, base_url="https://adminkit.net")
        client = AdminKitClient(api, site)
        try:
            result = await explain_report(client, token)
        finally:
            await client.aclose()

        assert calls == [], token
        assert site_calls == [], token
        assert result.status == "error", token
        assert result.result["message"].startswith("Invalid report_id"), token
        assert "No request was sent" in result.result["message"]
        assert result.evidence == {}
        assert "explanation" not in result.result


async def test_explain_report_percent_encodes_token() -> None:
    seen: list[str] = []
    share_id = "rpt_01H8:x+y@z"
    report = check_result_payload(check="spf", target="example.com", status="ok", summary="All clear")

    def report_handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.raw_path.decode("ascii"))
        return httpx.Response(200, json=report)

    calls: list[str] = []
    api = make_recording_client(
        calls,
        {
            ("GET", "/v1/report/rpt_01H8:x+y@z"): report_handler,
            ("POST", "/v1/ai/explain"): json_handler(
                200, ai_explain_payload(check="spf", target="example.com")
            ),
        },
        base_url="https://api.adminkit.net",
    )
    site = all_not_implemented_api(base_url="https://adminkit.net")
    client = AdminKitClient(api, site)
    try:
        result = await explain_report(client, share_id)
    finally:
        await client.aclose()

    assert result.status == "ok"
    assert seen == ["/v1/report/rpt_01H8%3Ax%2By%40z"]
    assert calls == ["GET /v1/report/rpt_01H8:x+y@z", "POST /v1/ai/explain"]


async def test_explain_report_non_object_4xx_report_body_is_error_with_http_code() -> None:
    api = make_client(
        {("GET", "/v1/report/rpt_01H8"): lambda _r: httpx.Response(400, json=["bad"])},
        base_url="https://api.adminkit.net",
    )
    client = AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))
    try:
        result = await explain_report(client, "rpt_01H8")
    finally:
        await client.aclose()

    assert result.status == "error"
    assert isinstance(result.result["message"], str)
    assert "HTTP 400" in result.result["message"]


async def test_explain_report_4xx_without_detail_or_title_has_fallback_message() -> None:
    api = make_client(
        {("GET", "/v1/report/rpt_01H8"): json_handler(400, {"type": "about:blank"})},
        base_url="https://api.adminkit.net",
    )
    client = AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))
    try:
        result = await explain_report(client, "rpt_01H8")
    finally:
        await client.aclose()

    assert result.status == "error"
    assert result.result["message"] is not None
    assert "HTTP 400" in result.result["message"]


async def test_explain_report_non_object_4xx_explain_body_is_error_with_http_code() -> None:
    report = check_result_payload(check="spf", target="example.com", status="ok", summary="All clear")
    api = make_client(
        {
            ("GET", "/v1/report/rpt_01H8"): json_handler(200, report),
            ("POST", "/v1/ai/explain"): lambda _r: httpx.Response(400, json=["bad"]),
        },
        base_url="https://api.adminkit.net",
    )
    client = AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))
    try:
        result = await explain_report(client, "rpt_01H8")
    finally:
        await client.aclose()

    assert result.status == "error"
    assert "HTTP 400" in result.result["message"]


async def test_explain_report_wording_uses_report_id_parameter_name() -> None:
    """The MCP tool's parameter is `report_id` (server.py); nothing the agent sees may call it
    `report_token`."""
    api = make_client(
        {
            ("GET", "/v1/report/rpt_missing"): json_handler(
                404, problem_payload(status=404, title="Not Found", detail="gone")
            )
        },
        base_url="https://api.adminkit.net",
    )
    client = AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))
    try:
        bad = await explain_report(client, "a/b")
        missing = await explain_report(client, "rpt_missing")
    finally:
        await client.aclose()

    for result in (bad, missing):
        text = repr(result.to_dict())
        assert "report_token" not in text
        assert "token" not in result.result["message"].lower()
    assert bad.result["message"].startswith("Invalid report_id")
    assert "report_id" in (bad.fix_hint or "")
