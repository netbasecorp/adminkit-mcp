"""`check_domain` tool (spec section 18.8): an aggregate domain health overview.

Runs whois, TLS, and HTTP-header checks against the live Check API (`/v1/check/whois`,
`/v1/check/tls`, `/v1/check/http-headers`) in parallel and combines them into one result.
There is no site-function fallback for this tool (only `ip`, `dns`, `mailauth` have one),
so a sub-check that cannot be reached (404/501 or an outage) is dropped from the aggregate
rather than fabricated, without affecting the other two. A sub-check the API rejected with a
4xx (e.g. 401 revoked key, 422 invalid target) or answered with a non-JSON body is kept as an
`error` entry, so the overview is never `ok`. If no sub-check answered and at least one was
rejected with a 4xx, the first such error envelope is returned (it says why, e.g. the key);
only when none of the three could be reached at all is this a "could not be reached" result.
"""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from adminkit_mcp.bounds import MAX_NAME_LENGTH
from adminkit_mcp.client import AdminKitClient, ApiRateLimited, ApiUnavailable
from adminkit_mcp.envelope import ToolResponse, ToolStatus
from adminkit_mcp.tools._common import (
    api_error_response,
    json_object,
    map_check_result,
    target_too_long,
    unexpected_body_response,
)
from adminkit_mcp.upstream import HostedBusy

TOOL = "check_domain"
WHOIS_PAGE = "https://adminkit.net/tools/whois/"
_SUB_CHECKS = ("whois", "tls", "http-headers")


async def check_domain(client: AdminKitClient, domain: str) -> ToolResponse:
    too_long = target_too_long(TOOL, "domain", domain, max_length=MAX_NAME_LENGTH, report_url=WHOIS_PAGE)
    if too_long is not None:
        return too_long
    results = await asyncio.gather(
        *(_run_sub_check(client, domain, kind) for kind in _SUB_CHECKS), return_exceptions=True
    )
    available: dict[str, dict[str, Any]] = {}
    rejected: ToolResponse | None = None
    answered = False
    rate_limited: ApiRateLimited | HostedBusy | None = None
    for kind, result in zip(_SUB_CHECKS, results, strict=True):
        if isinstance(result, ApiRateLimited | HostedBusy):
            rate_limited = result
        elif isinstance(result, BaseException):
            if not isinstance(result, Exception):
                raise result  # never swallow cancellation/KeyboardInterrupt
        elif isinstance(result, _Rejected):
            available[kind] = result.response.to_dict()
            rejected = rejected or result.response
        elif result is not None:
            available[kind] = result
            answered = True

    if rejected is not None and not answered:
        # Nothing answered: the API's own reason (e.g. a revoked key) beats "unavailable".
        return ToolResponse(
            tool=TOOL,
            status="error",
            result={**rejected.result, "domain": domain},
            fix_hint=rejected.fix_hint,
            report_url=WHOIS_PAGE,
        )
    if not available and rate_limited is not None:
        raise rate_limited  # surfaced as the rate-limited / hosted-busy envelope by server.py
    if not available:
        return ToolResponse(
            tool=TOOL,
            status="not_available",
            result={
                "message": "Domain overview (whois/tls/http-headers) could not be reached on the "
                "Check API right now."
            },
            fix_hint="This check is temporarily unavailable; retry shortly or see the public whois "
            "tool page.",
            report_url=WHOIS_PAGE,
        )

    overall = _overall_status([r["status"] for r in available.values()])
    return ToolResponse(
        tool=TOOL,
        status=overall,
        result={"domain": domain, "checks": available},
        evidence={kind: r.get("evidence", {}) for kind, r in available.items()},
        report_url=WHOIS_PAGE,
    )


def _overall_status(statuses: list[str]) -> ToolStatus:
    """fail > warn > error > ok: a sub-check that errored, was skipped or answered an unknown
    status means the overview is incomplete, so it is never rolled up to ok."""
    if "fail" in statuses:
        return "fail"
    if "warn" in statuses:
        return "warn"
    if any(s != "ok" for s in statuses):
        return "error"
    return "ok"


class _Rejected:
    """A sub-check the API answered with a 4xx (or a non-JSON 2xx body): an error envelope."""

    def __init__(self, response: ToolResponse) -> None:
        self.response = response


async def _run_sub_check(client: AdminKitClient, domain: str, kind: str) -> dict[str, Any] | _Rejected | None:
    tool = f"{TOOL}.{kind}"
    try:
        resp = await client.call_api("POST", f"/v1/check/{kind}", json={"target": domain, "options": {}})
    except ApiUnavailable:
        return None
    except ApiRateLimited:
        raise
    except httpx.HTTPStatusError as exc:
        return _Rejected(api_error_response(tool, exc.response))
    payload = json_object(resp)
    if payload is None:
        return _Rejected(unexpected_body_response(tool, what="The Check API"))
    return map_check_result(tool, payload).to_dict()
