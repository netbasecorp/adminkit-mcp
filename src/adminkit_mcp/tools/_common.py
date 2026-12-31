"""Shared helpers for the tool modules: calling the Check API and mapping its
`CheckResultResponse` shape (see `platform/openapi.stub.yaml`) into a `ToolResponse`."""

from __future__ import annotations

from typing import Any

import httpx

from adminkit_mcp.bounds import bounded_message, describe, target_length_problem
from adminkit_mcp.client import AdminKitClient, ApiOutage, ApiRateLimited, ApiUnavailable, problem_detail
from adminkit_mcp.envelope import ToolResponse, not_available_yet
from adminkit_mcp.jsonbody import response_json


def map_check_result(
    tool: str, payload: dict[str, Any], *, fallback_report_url: str | None = None
) -> ToolResponse:
    """Maps a `CheckResultResponse` JSON body (platform/openapi.stub.yaml) to a ToolResponse.

    Uses the API-issued `report_url` (a shareable report link) when present; otherwise
    falls back to `fallback_report_url` (the tool's own public page), per plan row A16.
    `findings` that is not a list (a malformed body) is treated as no findings.
    """
    status = payload.get("status", "error")
    findings = payload.get("findings", [])
    if not isinstance(findings, list):
        findings = []
    fix_hint = findings[0].get("fix_hint") if findings and isinstance(findings[0], dict) else None
    return ToolResponse(
        tool=tool,
        status=status,
        result={
            "check": payload.get("check"),
            "target": payload.get("target"),
            "summary": payload.get("summary", ""),
            "findings": findings,
            "score": payload.get("score"),
        },
        evidence=payload.get("evidence", {}),
        fix_hint=fix_hint,
        report_url=payload.get("report_url") or fallback_report_url,
    )


async def run_check(
    client: AdminKitClient,
    tool: str,
    kind: str,
    target: str,
    *,
    options: dict[str, Any] | None = None,
    fallback_report_url: str | None = None,
) -> ToolResponse | None:
    """POSTs `/v1/check/{kind}`. Returns None on 404/501 or an outage (transport error, 5xx)
    so the caller can fall back; any other 4xx (e.g. a 422 invalid target) is an "error"
    envelope (`api_error_response`)."""
    try:
        resp = await client.call_api(
            "POST", f"/v1/check/{kind}", json={"target": target, "options": options or {}}
        )
    except ApiUnavailable:
        return None
    except httpx.HTTPStatusError as exc:
        return api_error_response(tool, exc.response, report_url=fallback_report_url)
    payload = json_object(resp)
    if payload is None:
        return unexpected_body_response(tool, what="The Check API", report_url=fallback_report_url)
    return map_check_result(tool, payload, fallback_report_url=fallback_report_url)


def json_object(response: httpx.Response) -> dict[str, Any] | None:
    """The JSON object body of a 2xx response, or None when it is not JSON (e.g. a proxy/CDN
    HTML page) or not an object, so callers can answer the standard error envelope instead of
    letting `JSONDecodeError`/`AttributeError` escape."""
    try:
        payload = response_json(response)
    except ValueError:
        return None
    return payload if isinstance(payload, dict) else None


def unexpected_body_response(tool: str, *, what: str, report_url: str | None = None) -> ToolResponse:
    """Envelope for a 2xx answer whose body is not a JSON object (`json_object` returned None)."""
    message = f"{what} returned an unexpected response body."
    return ToolResponse(
        tool=tool,
        status="error",
        result={"message": message},
        fix_hint="Retry shortly; if it persists, use the public tool page.",
        report_url=report_url,
    )


def api_error_response(tool: str, response: httpx.Response, *, report_url: str | None = None) -> ToolResponse:
    """Envelope for a Check API 4xx that `call_api` left as `httpx.HTTPStatusError` (anything
    but 404/429): `error`, with the problem+json `detail` (or `title`) as the message, e.g. the
    platform's 422 for an invalid target (`platform/adminkit/check/validation.py`)."""
    code = response.status_code
    message = problem_detail(response) or f"The Check API rejected the request (HTTP {code})."
    return ToolResponse(
        tool=tool,
        status="error",
        result={"message": message, "http_status": code},
        fix_hint=message,
        report_url=report_url,
    )


def rate_limit_fix_hint(seconds: int | None) -> str:
    if seconds is None:
        return "Wait a moment and retry; this tool does not retry automatically."
    return f"Wait {seconds} s, then retry; this tool does not retry automatically."


def rate_limited_response(tool: str, exc: ApiRateLimited, *, report_url: str | None = None) -> ToolResponse:
    """Envelope for an API 429: says it was rate limited and, when the API said, how long to
    wait (`result.retry_after_seconds`, else None). Never sleeps or retries."""
    result: dict[str, Any] = {
        "message": exc.message,
        "rate_limited": True,
        "retry_after_seconds": exc.retry_after_seconds,
    }
    if exc.detail:
        result["detail"] = exc.detail
    return ToolResponse(
        tool=tool,
        status="error",
        result=result,
        fix_hint=rate_limit_fix_hint(exc.retry_after_seconds),
        report_url=report_url,
    )


def with_retry_wait(message: str, seconds: int | None) -> str:
    """Appends "Retry in N s." to a 429 message when the wait is known; unchanged otherwise."""
    if seconds is None:
        return message
    return f"{message.rstrip()} Retry in {seconds} s."


def not_available(tool: str, *, page: str, what: str) -> ToolResponse:
    return not_available_yet(
        tool,
        report_url=f"https://adminkit.net{page}",
        detail=f"{what} is not live on the public Check API yet. See the public tool page for current "
        "status.",
    )


def outage_response(tool: str, *, what: str, report_url: str) -> ToolResponse:
    """Envelope for a check whose Check API route *and* site-function fallback both failed with
    an outage (transport error or 5xx): says it could not be reached, never fabricates data."""
    return ToolResponse(
        tool=tool,
        status="not_available",
        result={"message": f"{what} could not be reached on the Check API or the site right now."},
        fix_hint="This is a temporary outage; retry shortly or use the public tool page.",
        report_url=report_url,
    )


def site_error_body(response: httpx.Response | None) -> dict[str, Any] | None:
    """The JSON error body of a non-2xx site-function response, or None when it has none.

    The site functions answer their own errors (bad input as 400, an upstream DNS failure as
    502) with a JSON object carrying a `status` string and usually a `message`; that is a real
    answer, not an outage. A non-JSON body (a proxy/CDN error page), a non-object body, a
    missing `status` or `status: "ok"` returns None, so the caller keeps its outage handling.
    """
    if response is None:
        return None
    try:
        payload = response_json(response)
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    status = payload.get("status")
    if not isinstance(status, str) or not status or status == "ok":
        return None
    return payload


async def call_site_json(
    client: AdminKitClient, path: str, params: dict[str, Any] | None = None
) -> tuple[dict[str, Any], bool] | None:
    """GETs a site function and returns `(payload, ok)`: the JSON body and whether it was a
    2xx answer. A 4xx/5xx with a JSON error body (`site_error_body`) is returned with
    `ok=False`, and a 4xx without one as a synthetic `{"status": "http-error", "message": ...}`
    body, so no raw `httpx.HTTPStatusError` escapes; a 2xx with a non-JSON body is a synthetic
    `{"status": "invalid-response", ...}` body with `ok=False`. Returns None for an outage (transport
    error, or a 5xx without a JSON error body). A 429 still raises `ApiRateLimited`."""
    try:
        resp = await client.call_site(path, params=params)
    except ApiOutage as exc:
        body = site_error_body(exc.response)
        return None if body is None else (body, False)
    except ApiRateLimited:
        raise
    except httpx.HTTPStatusError as exc:
        body = site_error_body(exc.response)
        if body is None:
            code = exc.response.status_code
            body = {"status": "http-error", "message": f"The AdminKit site answered HTTP {code} for {path}."}
        return body, False
    try:
        payload = response_json(resp)
    except ValueError:
        return {
            "status": "invalid-response",
            "message": f"The AdminKit site answered {path} with a non-JSON body.",
        }, False
    return (payload if isinstance(payload, dict) else {}), True


def site_error_response(tool: str, payload: dict[str, Any], *, report_url: str) -> ToolResponse:
    """Envelope for a site-function error body (`call_site_json` with `ok=False`): `error`,
    with the site's `message` as `fix_hint` (`site_message`: a string only, at most 200 chars)."""
    message = site_message(payload)
    return ToolResponse(
        tool=tool,
        status="error",
        result={"status": payload.get("status"), "message": message},
        evidence=payload,
        fix_hint=message,
        report_url=report_url,
    )


def site_message(payload: dict[str, Any]) -> str:
    """Agent-safe text for a site-function error body: its `message` when that is a non-blank
    string (stripped, cut to `bounds.MAX_MESSAGE_LENGTH`), else a fixed sentence naming the
    `status` (shortened by `bounds.describe`). A number, list or object `message` is never
    stringified into a tool result."""
    return bounded_message(payload.get("message")) or (
        f"The site check returned status {describe(payload.get('status'))}."
    )


def target_too_long(
    tool: str, name: str, value: object, *, max_length: int, report_url: str | None = None
) -> ToolResponse | None:
    """An "error" envelope when target argument `name` is longer than `max_length` (see
    `bounds.target_length_problem`), else None. Checked before any request; never echoes it."""
    problem = target_length_problem(name, value, max_length=max_length)
    return None if problem is None else invalid_input(tool, problem, report_url=report_url)


def validate_text_input(name: str, value: str, *, max_length: int) -> str | None:
    """Returns why a free-text tool argument is unacceptable (empty/blank or longer than
    `max_length`), or None if it may be sent. Checked locally so no request is made for it."""
    if not isinstance(value, str) or not value.strip():
        return f"{name} must not be empty."
    if len(value) > max_length:
        return f"{name} must be at most {max_length} characters."
    return None


_FORBIDDEN_PATH_CHARS = frozenset("/?#%\\")


def validate_path_segment(name: str, value: str, *, max_length: int) -> str | None:
    """Returns why `value` cannot safely be one URL path segment (empty, longer than
    `max_length`, containing '..', '/', '?', '#', '%', '\\', whitespace or control
    characters), or None if it may be sent. Callers still percent-encode it with
    `quote(value, safe='')`; this check refuses such values before any request is made."""
    if not value:
        return f"{name} must not be empty."
    if len(value) > max_length:
        return f"{name} must be at most {max_length} characters."
    if ".." in value:
        return f"{name} must not contain '..'."
    for ch in value:
        if ch in _FORBIDDEN_PATH_CHARS:
            return f"{name} must not contain {ch!r}."
        if ch.isspace() or not ch.isprintable():
            return f"{name} must not contain whitespace or control characters."
    return None


def invalid_input(tool: str, message: str, *, report_url: str | None = None) -> ToolResponse:
    """Envelope for an argument refused locally by `validate_text_input` (no API call made)."""
    return ToolResponse(tool=tool, status="error", result={"message": message}, report_url=report_url)


async def call_tools_api(
    client: AdminKitClient, tool: str, path: str, *, params: dict[str, Any], report_url: str
) -> dict[str, Any] | ToolResponse:
    """GETs `/v1/tools/{path}` (spec section 18.1 offline utilities: subnet/ip/mac/UA math).

    These routes are always live and never fall back to a site function, but they do
    reject malformed input with a 422 problem document (`platform/adminkit/tools/service.py`).
    Returns the parsed JSON body on success, or an "error"/"not_available" `ToolResponse` —
    callers must check `isinstance(result, ToolResponse)` before treating it as a payload.
    """
    try:
        resp = await client.call_api("GET", f"/v1/tools/{path}", params=params)
    except ApiOutage:
        return ToolResponse(
            tool=tool,
            status="not_available",
            result={"message": f"/v1/tools/{path} could not be reached on the public API right now."},
            fix_hint="This is a temporary outage; retry shortly or use the public tool page.",
            report_url=report_url,
        )
    except ApiUnavailable as exc:
        return not_available_yet(
            tool,
            report_url=report_url,
            detail=f"/v1/tools/{path} is not reachable on the public API right now ({exc.detail}).",
        )
    except ApiRateLimited as exc:
        return rate_limited_response(tool, exc, report_url=report_url)
    except httpx.HTTPStatusError as exc:
        return ToolResponse(
            tool=tool,
            status="error",
            result={
                "message": problem_detail(exc.response) or f"Invalid input (HTTP {exc.response.status_code})."
            },
            report_url=report_url,
        )
    payload = json_object(resp)
    if payload is None:
        return unexpected_body_response(tool, what=f"/v1/tools/{path}", report_url=report_url)
    return payload
