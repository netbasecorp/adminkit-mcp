"""`dns_lookup` tool (spec section 18.8): A/AAAA/MX/TXT/NS/CAA/PTR/SOA/CNAME/SRV/SSHFP/TLSA/NAPTR lookup."""

from __future__ import annotations

import httpx

from adminkit_mcp.bounds import MAX_NAME_LENGTH
from adminkit_mcp.client import AdminKitClient, ApiUnavailable
from adminkit_mcp.envelope import ToolResponse
from adminkit_mcp.tools._common import (
    api_error_response,
    call_site_json,
    json_object,
    map_check_result,
    outage_response,
    site_message,
    target_too_long,
    unexpected_body_response,
)

TOOL = "dns_lookup"
DNS_LOOKUP_PAGE = "https://adminkit.net/tools/dns-lookup/"

ALLOWED_TYPES = frozenset(
    {"A", "AAAA", "MX", "TXT", "NS", "CAA", "PTR", "SOA", "CNAME", "SRV", "SSHFP", "TLSA", "NAPTR"}
)


async def dns_lookup(client: AdminKitClient, name: str, type: str = "A") -> ToolResponse:
    too_long = target_too_long(TOOL, "name", name, max_length=MAX_NAME_LENGTH, report_url=DNS_LOOKUP_PAGE)
    if too_long is not None:
        return too_long
    record_type = type.strip().upper()
    if record_type not in ALLOWED_TYPES:
        return ToolResponse(
            tool=TOOL,
            status="error",
            result={"message": f"type must be one of: {', '.join(sorted(ALLOWED_TYPES))}"},
            report_url=DNS_LOOKUP_PAGE,
        )

    try:
        # The platform's dns check reads `options.types` (a list) and ignores unknown keys.
        resp = await client.call_api(
            "POST", "/v1/check/dns", json={"target": name, "options": {"types": [record_type]}}
        )
    except ApiUnavailable:
        return await _from_site(client, name, record_type)
    except httpx.HTTPStatusError as exc:
        # e.g. a 422 for a name the platform refuses ("intranet", "foo_bar.example.com").
        return api_error_response(TOOL, exc.response, report_url=DNS_LOOKUP_PAGE)
    payload = json_object(resp)
    if payload is None:
        return unexpected_body_response(TOOL, what="The Check API", report_url=DNS_LOOKUP_PAGE)
    return map_check_result(TOOL, payload, fallback_report_url=DNS_LOOKUP_PAGE)


async def _from_site(client: AdminKitClient, name: str, record_type: str) -> ToolResponse:
    # /api/dns answers invalid-name/invalid-type with 400 and upstream-error (e.g. "DNS server
    # returned RCODE 2") with 502, each with the same JSON body as a 200: an error, not an outage.
    site = await call_site_json(client, "/api/dns", params={"name": name, "type": record_type})
    if site is None:
        return outage_response(TOOL, what="DNS lookup", report_url=DNS_LOOKUP_PAGE)
    payload, http_ok = site
    status = payload.get("status")
    ok = http_ok and status == "ok"
    answers = payload.get("answers", [])
    fix_hint = None
    if not ok:
        fix_hint = site_message(payload)
    return ToolResponse(
        tool=TOOL,
        status="ok" if ok else "error",
        result={"name": payload.get("name"), "type": payload.get("type"), "answers": answers},
        evidence=payload,
        fix_hint=fix_hint,
        report_url=DNS_LOOKUP_PAGE,
    )
