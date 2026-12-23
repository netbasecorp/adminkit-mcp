"""`check_ip` tool (spec section 18.8): the caller's own public IP, ASN, and a CGNAT hint.

AdminKit only ever reports on the IP address that is actually making the request (spec
section 18.2: scanning someone else's IP is out of scope without verified ownership), so
the optional `ip` argument is accepted for forward compatibility with a future
verified-asset lookup, but is not usable yet.

On the public hosted `--http` endpoint the request to `/v1/check/my-ip` would come from the
hosted server itself, so the answer would be the server's IP, not the caller's: hosted mode
answers `hosted_check_ip()` instead and sends no request. Forwarding headers are not used to
guess the caller's IP either (they are client-controlled unless a trusted proxy set them, and
the API would still see the server).
"""

from __future__ import annotations

import httpx

from adminkit_mcp.client import AdminKitClient, ApiOutage, ApiRateLimited, ApiUnavailable
from adminkit_mcp.envelope import ToolResponse, not_available_yet
from adminkit_mcp.tools._common import (
    api_error_response,
    json_object,
    map_check_result,
    outage_response,
    unexpected_body_response,
)

TOOL = "check_ip"
MY_IP_PAGE = "https://adminkit.net/tools/my-ip/"


def hosted_check_ip() -> ToolResponse:
    """The hosted endpoint's `check_ip` answer: it cannot see the caller's own public IP, so it
    says so and points to the my-IP page (which the caller's browser reaches directly)."""
    return ToolResponse(
        tool=TOOL,
        status="skipped",
        result={
            "message": "The public hosted AdminKit MCP endpoint cannot see your own public IP: the "
            "lookup would be made by the hosted server, so it would report the server's address, "
            "not yours. Open the AdminKit my-IP page from your own network, or run `adminkit-mcp` "
            "locally (pip install adminkit-mcp) to check it."
        },
        fix_hint=f"Open {MY_IP_PAGE} from the network you want to check.",
        report_url=MY_IP_PAGE,
    )


async def check_ip(client: AdminKitClient, ip: str | None = None) -> ToolResponse:
    if ip is not None:
        return not_available_yet(
            TOOL,
            report_url=MY_IP_PAGE,
            detail=(
                "Looking up a specific third-party IP is not offered: AdminKit only reports on the IP "
                "address making the request, to avoid becoming a reconnaissance tool against other "
                "people's networks (spec section 8 rule 1). Call check_ip() with no argument to check "
                "the caller's own IP."
            ),
        )

    try:
        resp = await client.call_api("GET", "/v1/check/my-ip")
    except ApiUnavailable:
        return await _from_site(client)
    except ApiRateLimited:
        raise  # surfaced as the standard rate-limited envelope by server.py
    except httpx.HTTPStatusError as exc:
        return api_error_response(TOOL, exc.response, report_url=MY_IP_PAGE)
    api_payload = json_object(resp)
    if api_payload is None:
        return unexpected_body_response(TOOL, what="The Check API", report_url=MY_IP_PAGE)
    return map_check_result(TOOL, api_payload, fallback_report_url=MY_IP_PAGE)


async def _from_site(client: AdminKitClient) -> ToolResponse:
    try:
        resp = await client.call_site("/api/ip")
    except ApiOutage:
        return outage_response(TOOL, what="The my-IP check", report_url=MY_IP_PAGE)
    except ApiRateLimited:
        raise
    except httpx.HTTPStatusError as exc:
        return api_error_response(TOOL, exc.response, report_url=MY_IP_PAGE)
    payload = json_object(resp)
    if payload is None:
        return unexpected_body_response(TOOL, what="The AdminKit site", report_url=MY_IP_PAGE)
    findings = []
    if payload.get("cgnatHint"):
        findings.append(
            {
                "fix_hint": (
                    "This IP looks shared (CGNAT or mobile carrier) — port/exposure checks against it may "
                    "reflect a neighbour, not your own device."
                )
            }
        )
    return ToolResponse(
        tool=TOOL,
        status="ok" if payload.get("ip") else "error",
        result={
            "ip": payload.get("ip"),
            "is_ipv6": payload.get("isIPv6"),
            "asn": payload.get("asn"),
            "as_organization": payload.get("asOrganization"),
            "country": payload.get("country"),
            "cgnat_hint": payload.get("cgnatHint"),
            "cgnat_reason": payload.get("cgnatReason"),
        },
        evidence=payload,
        fix_hint=findings[0]["fix_hint"] if findings else None,
        report_url=MY_IP_PAGE,
    )
