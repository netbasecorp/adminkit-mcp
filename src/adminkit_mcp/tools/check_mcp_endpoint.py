"""`check_mcp_endpoint` tool (spec section 18.8): MCP server exposure probe.

Prefers `/v1/check/mcp-endpoint` on the live Check API; otherwise runs the local,
own-implementation probe in `adminkit_mcp.probe.mcp_probe`. With `allow_private` (CI probing
its own loopback/private fixtures) the API is skipped entirely: such URLs are internal, the
public API could not reach them anyway, and they must not be sent to api.adminkit.net.
`tools/call` is never sent by either path.
"""

from __future__ import annotations

import httpx

from adminkit_mcp.bounds import MAX_URL_LENGTH
from adminkit_mcp.client import AdminKitClient, ApiUnavailable
from adminkit_mcp.envelope import ToolResponse
from adminkit_mcp.probe.mcp_probe import probe_mcp_endpoint
from adminkit_mcp.tools._common import (
    api_error_response,
    json_object,
    map_check_result,
    target_too_long,
    unexpected_body_response,
)

TOOL = "check_mcp_endpoint"
MCP_CHECK_PAGE = "https://adminkit.net/tools/mcp-check/"


async def check_mcp_endpoint(client: AdminKitClient, url: str, allow_private: bool = False) -> ToolResponse:
    too_long = target_too_long(TOOL, "url", url, max_length=MAX_URL_LENGTH, report_url=MCP_CHECK_PAGE)
    if too_long is not None:
        return too_long
    if not allow_private:
        try:
            resp = await client.call_api(
                "POST", "/v1/check/mcp-endpoint", json={"target": url, "options": {}}
            )
        except ApiUnavailable:
            pass
        except httpx.HTTPStatusError as exc:
            # The API refused the target (e.g. 422): report that, do not probe it locally instead.
            return api_error_response(TOOL, exc.response, report_url=MCP_CHECK_PAGE)
        else:
            # A 2xx that is not a CheckResult (proxy page, JSON list) is an error, not a reason to
            # probe the target locally instead.
            payload = json_object(resp)
            if payload is None:
                return unexpected_body_response(TOOL, what="The Check API", report_url=MCP_CHECK_PAGE)
            return map_check_result(TOOL, payload, fallback_report_url=MCP_CHECK_PAGE)

    # Never reuse `client`'s httpx clients here: they carry the AdminKit API key header,
    # which must not be sent to an arbitrary third-party URL being probed.
    result = await probe_mcp_endpoint(url, allow_private=allow_private)
    top_finding = result.findings[0] if result.findings else None
    return ToolResponse(
        tool=TOOL,
        status=result.status,
        result=result.to_dict(),
        evidence=result.evidence,
        fix_hint=top_finding.fix_hint if top_finding else None,
        report_url=MCP_CHECK_PAGE,
    )
