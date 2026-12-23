"""`explain_report` tool (spec section 18.8): plain-language AI explanation of a saved,
shared check report.

Two real calls, in order, both live on main:
1. `GET /v1/report/{token}` (M5 share-link; public, rate-limited --
   `platform/adminkit/report/router.py`) fetches the saved `CheckResultResponse` for a report
   token minted by passing `options.share` to a check.
2. `POST /v1/ai/explain` (M11; requires an authenticated `X-API-Key` --
   `platform/adminkit/ai/router.py`, `TenantDep`) asks the real Claude-based explainer to
   narrate that result, with every claim cited back to a real finding/evidence id.

`AdminKitClient` only ever attaches the `X-API-Key` a caller already configured (spec section
13.1: AI never auto-applies anything, and this tool never forges or strips auth to make the
call "work" anonymously). Every failure mode below is mapped to an honest `ToolResponse`; this
tool never fabricates or partially returns an explanation.

`report_id` (the share-link token; the MCP tool's argument name, so every message the agent sees
says `report_id`) is validated locally (`validate_path_segment`) and percent-encoded into the
path, so a value such as `../../v1/account/keys` can never redirect the authenticated GET to
another API route; a bad value is refused without any request.
"""

from __future__ import annotations

from urllib.parse import quote

import httpx

from adminkit_mcp.client import (
    AdminKitClient,
    ApiOutage,
    ApiRateLimited,
    ApiUnavailable,
    problem_detail,
    retry_after_seconds,
)
from adminkit_mcp.envelope import ToolResponse, not_available_yet
from adminkit_mcp.tools._common import (
    json_object,
    rate_limit_fix_hint,
    rate_limited_response,
    unexpected_body_response,
    validate_path_segment,
    with_retry_wait,
)

TOOL = "explain_report"
DEFAULT_PAGE = "https://adminkit.net/"
MAX_REPORT_ID_LENGTH = 128


async def explain_report(client: AdminKitClient, report_id: str) -> ToolResponse:
    problem = validate_path_segment("report_id", report_id, max_length=MAX_REPORT_ID_LENGTH)
    if problem is not None:
        return ToolResponse(
            tool=TOOL,
            status="error",
            result={"message": f"Invalid report_id: {problem} No request was sent."},
            fix_hint="Use the report_id from a shared report link (the last part of "
            "https://api.adminkit.net/v1/report/<report_id>).",
            report_url=DEFAULT_PAGE,
        )
    try:
        report_resp = await client.call_api("GET", f"/v1/report/{quote(report_id, safe='')}")
    except ApiOutage:
        return ToolResponse(
            tool=TOOL,
            status="not_available",
            result={"message": "The AdminKit report API could not be reached right now."},
            fix_hint="This is a temporary outage, not a missing report; retry shortly.",
            report_url=DEFAULT_PAGE,
        )
    except ApiUnavailable:
        return ToolResponse(
            tool=TOOL,
            status="not_available",
            result={
                "message": f"No saved report for report_id {report_id!r} (unknown or expired share link)."
            },
            fix_hint="Share links expire after 30 days; re-run the check with sharing enabled "
            "to get a new one.",
        )
    except ApiRateLimited as exc:
        return rate_limited_response(TOOL, exc)
    except httpx.HTTPStatusError as exc:
        code = exc.response.status_code
        return ToolResponse(
            tool=TOOL,
            status="error",
            result={
                "message": problem_detail(exc.response)
                or f"The report API rejected the request (HTTP {code})."
            },
        )

    check_result = json_object(report_resp)
    if check_result is None:
        return unexpected_body_response(TOOL, what="The report API", report_url=DEFAULT_PAGE)
    report_url = check_result.get("report_url")

    try:
        explain_resp = await client.call_api("POST", "/v1/ai/explain", json={"check_result": check_result})
    except ApiOutage as exc:
        # 502/503 carry documented meanings here (citation rejected / AI disabled).
        if exc.response is not None:
            return _map_explain_error(exc.response, report_url)
        return ToolResponse(
            tool=TOOL,
            status="not_available",
            result={"message": "AI explanation is not reachable on the public API right now."},
            fix_hint="This is a temporary outage; retry shortly.",
            report_url=report_url or DEFAULT_PAGE,
        )
    except ApiUnavailable:
        return not_available_yet(
            TOOL,
            report_url=report_url or DEFAULT_PAGE,
            detail="AI explanation is not reachable on the public API right now.",
        )
    except httpx.HTTPStatusError as exc:
        return _map_explain_error(exc.response, report_url)

    payload = json_object(explain_resp)
    if payload is None:
        return unexpected_body_response(
            TOOL, what="The AI explain API", report_url=report_url or DEFAULT_PAGE
        )
    return ToolResponse(
        tool=TOOL,
        status="ok",
        result={
            "check": payload.get("check"),
            "target": payload.get("target"),
            "model": payload.get("model"),
            "explanation": payload.get("explanation"),
            "cited_evidence_ids": payload.get("cited_evidence_ids", []),
        },
        evidence={"check_result": check_result},
        report_url=report_url or DEFAULT_PAGE,
    )


def _map_explain_error(response: httpx.Response, report_url: str | None) -> ToolResponse:
    detail = problem_detail(response)
    report_url = report_url or DEFAULT_PAGE

    if response.status_code == 503:
        return ToolResponse(
            tool=TOOL,
            status="not_available",
            result={
                "message": detail
                or "AI explanations are not enabled on this deployment yet (no AI key configured)."
            },
            fix_hint="AI explanations need an AI provider key configured on this AdminKit "
            "deployment; see the public page for current status.",
            report_url=report_url,
        )
    if response.status_code in (401, 403):
        return ToolResponse(
            tool=TOOL,
            status="error",
            result={"message": "Explaining a report requires an authenticated AdminKit API key (X-API-Key)."},
            report_url=report_url,
        )
    if response.status_code == 429:
        wait = retry_after_seconds(response)
        return ToolResponse(
            tool=TOOL,
            status="error",
            result={
                "message": with_retry_wait(
                    detail or "AI daily cap or rate limit reached; retry later.", wait
                ),
                "rate_limited": True,
                "retry_after_seconds": wait,
            },
            fix_hint=rate_limit_fix_hint(wait),
            report_url=report_url,
        )
    if response.status_code == 502:
        return ToolResponse(
            tool=TOOL,
            status="error",
            result={"message": detail or "The AI explanation failed citation validation and was rejected."},
            report_url=report_url,
        )
    return ToolResponse(
        tool=TOOL,
        status="error",
        result={"message": detail or f"AI explanation request failed (HTTP {response.status_code})."},
        report_url=report_url,
    )
