"""`check_owned_ports` tool (spec section 18.8, section 8 rule 1): port exposure check.

Active port probing is only safe once AdminKit has verified the caller owns `target`
(DNS TXT / file / OAuth, spec section 8 rule 1) — this tool is a thin client over the
live Check API's ownership-gated endpoint (`/v1/check/ports`), never a local scan. The
ownership gate is enforced server-side (`adminkit.check.service._ports`); an unverified
target still gets a result, just scanned against an empty allow-list rather than refused
outright. If the Check API cannot be reached, this returns a "could not be reached"
result rather than fabricating one.

The Check API only accepts an IP literal here (`validate_ip`) and treats the caller's own IP
(the address the request arrives from) as owned, so a hostname is refused locally with a clear
message and no request. On the public hosted `--http` endpoint the request would come from the
hosted server, so "your own IP" would be the server's egress address: hosted mode answers
`hosted_check_owned_ports()` instead and sends no request (same reasoning as `check_ip`).
"""

from __future__ import annotations

import ipaddress

import httpx

from adminkit_mcp.bounds import MAX_NAME_LENGTH, describe
from adminkit_mcp.client import AdminKitClient, ApiUnavailable
from adminkit_mcp.envelope import ToolResponse
from adminkit_mcp.tools._common import (
    api_error_response,
    json_object,
    map_check_result,
    target_too_long,
    unexpected_body_response,
)

TOOL = "check_owned_ports"
PORT_CHECK_PAGE = "https://adminkit.net/tools/port-check/"


def hosted_check_owned_ports() -> ToolResponse:
    """The hosted endpoint's `check_owned_ports` answer: the scan would run with the hosted
    server's egress IP as "the caller", so it can never check the caller's own IP and must not
    scan the server's. It says so and points to the port-check page; no request is sent."""
    return ToolResponse(
        tool=TOOL,
        status="skipped",
        result={
            "message": "The public hosted AdminKit MCP endpoint cannot check your own ports: the "
            "Check API would see the hosted server's address as the caller, not yours. Open the "
            "AdminKit port-check page from your own network, or run `adminkit-mcp` locally "
            "(pip install adminkit-mcp) with an API key for verified IP assets."
        },
        fix_hint=f"Open {PORT_CHECK_PAGE} from the network you want to check.",
        report_url=PORT_CHECK_PAGE,
    )


def _ip_literal(target: str) -> str | None:
    """`target` as a canonical IP literal, or None for a hostname/garbage/zone-indexed IPv6."""
    try:
        address = ipaddress.ip_address(target.strip())
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None:
        return None
    return str(address)


async def check_owned_ports(client: AdminKitClient, target: str) -> ToolResponse:
    too_long = target_too_long(TOOL, "target", target, max_length=MAX_NAME_LENGTH, report_url=PORT_CHECK_PAGE)
    if too_long is not None:
        return too_long
    ip = _ip_literal(target)
    if ip is None:
        return ToolResponse(
            tool=TOOL,
            status="error",
            result={
                "message": f"{describe(target.strip())} is not an IP address. The port check only "
                "scans an IPv4 or IPv6 literal: your own public IP or a verified `ip` asset. "
                "Hostnames are not accepted; no request was sent."
            },
            fix_hint="Pass the IP address itself (e.g. from check_ip), not a hostname.",
            report_url=PORT_CHECK_PAGE,
        )
    try:
        resp = await client.call_api("POST", "/v1/check/ports", json={"target": ip, "options": {}})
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
