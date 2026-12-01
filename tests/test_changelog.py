"""mcp/README.md points readers to CHANGELOG.md for what each version contains, so every tool
the server registers must be named there, and the released 0.2.0 must have its own heading."""

from __future__ import annotations

import re
from pathlib import Path

from adminkit_mcp.client import AdminKitClient
from adminkit_mcp.server import build_server
from fakes.fake_api import all_not_implemented_api

CHANGELOG = Path(__file__).resolve().parents[1] / "CHANGELOG.md"


async def test_changelog_mentions_every_registered_tool() -> None:
    client = AdminKitClient(
        all_not_implemented_api(), all_not_implemented_api(base_url="https://adminkit.net")
    )
    try:
        tools = {tool.name for tool in await build_server(client).list_tools()}
    finally:
        await client.aclose()
    text = CHANGELOG.read_text(encoding="utf-8")
    assert len(tools) == 18
    unreleased = text.split("\n## ", 2)[1]
    assert unreleased.startswith("Unreleased")
    for name in ("ip_in_cidr", "ipv6_eui64", "spf_validate"):
        assert f"`{name}" in unreleased, f"{name} missing from the Unreleased section"
    # Tools from 0.1.0 are covered by its "8 AdminKit check tools, 5 offline utility tools" line;
    # every tool added since must be named explicitly.
    since_0_1 = text.split("## 0.1.0", 1)[0]
    original = {
        "check_ip", "dns_lookup", "check_mail_auth", "check_domain", "check_owned_ports",
        "explain_report", "get_radar", "check_mcp_endpoint",
        "subnet_calc", "ip_info", "ipv6_info", "mac_vendor", "user_agent",
    }  # fmt: skip
    for name in sorted(tools - original):
        assert re.search(rf"`{name}\b", since_0_1), f"{name} is registered but not in CHANGELOG.md"
    assert re.search(r"^## 0\.2\.0$", text, re.MULTILINE)
    assert "\n## 0.1.0" in text
