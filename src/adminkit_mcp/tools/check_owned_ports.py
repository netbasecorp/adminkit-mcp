"""`check_owned_ports` tool (spec section 18.8, section 8 rule 1): port exposure check.

Active port probing is only safe once AdminKit has verified the caller owns `target`
(DNS TXT / file / OAuth, spec section 8 rule 1) — this tool is a thin client over the
live Check API's ownership-gated endpoint (`/v1/check/ports`), never a local scan. The
ownership gate is enforced server-side (`adminkit.check.service._ports`); an unverified
target still gets a result, just scanned against an empty allow-list rather than refused
outright. If the Check API cannot be reached, this returns a "could not be reached"
result rather than fabricating one.
"""

from __future__ import annotations

import httpx

from adminkit_mcp.client import AdminKitClient, ApiUnavailable
from adminkit_mcp.envelope import ToolResponse
from adminkit_mcp.tools._common import (
    api_error_response,
    json_object,
    map_check_result,
    unexpected_body_response,
)

TOOL = "check_owned_ports"
PORT_CHECK_PAGE = "https://adminkit.net/tools/port-check/"


async def check_owned_ports(client: AdminKitClient, target: str) -> ToolResponse:
    try:
        resp = await client.call_api("POST", "/v1/check/ports", json={"target": target, "options": {}})
    except ApiUnavailable:
        return ToolResponse(
            tool=TOOL,
            status="not_available",
            result={"message": "Owned-port checking could not be reached on the Check API right now."},
            fix_hint="This check is temporarily unavailable; retry shortly or see the public port "
            "check tool page.",
            report_url=PORT_CHECK_PAGE,
        )
    except httpx.HTTPStatusError as exc:
        return api_error_response(TOOL, exc.response, report_url=PORT_CHECK_PAGE)
    payload = json_object(resp)
    if payload is None:
        return unexpected_body_response(TOOL, what="The Check API", report_url=PORT_CHECK_PAGE)
    return map_check_result(TOOL, payload, fallback_report_url=PORT_CHECK_PAGE)
