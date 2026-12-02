"""A probed server chooses its own `tools/list`: malformed entries must never make the probe raise.

Non-string names (numbers, null, lists, objects) are dropped, and the kept names are capped in
count and length. End-to-end cases run against the 127.0.0.1 `fake_mcp_server` fixture, which
JSON-serialises whatever names it is given.
"""

from __future__ import annotations

from typing import Any, cast

import pytest

from adminkit_mcp.probe.mcp_probe import (
    MAX_TOOL_NAME_CHARS,
    MAX_TOOL_NAMES,
    _tool_names,
    probe_mcp_endpoint,
)
from fakes.fake_mcp_server import FakeMcpConfig

_NON_STRING_NAMES: tuple[Any, ...] = (123, None, ["shell"], {"x": 1}, 1.5, True)


def _names(*names: Any) -> tuple[str, ...]:
    # FakeMcpConfig is typed for well-formed servers; these tests feed it hostile values on purpose.
    return cast(tuple[str, ...], names)


def test_tool_names_drops_non_string_names_and_non_dict_entries() -> None:
    tools: list[Any] = [{"name": n} for n in _NON_STRING_NAMES]
    tools += ["search", 7, None, {"title": "no name"}, {"name": "exec_shell"}]
    assert _tool_names({"tools": tools}) == ["exec_shell"]


@pytest.mark.parametrize("tools", [None, 5, "abc", {"name": "x"}])
def test_tool_names_non_list_tools_is_empty(tools: Any) -> None:
    assert _tool_names({"tools": tools}) == []


def test_tool_names_none_result_stays_none() -> None:
    assert _tool_names(None) is None


async def test_probe_ignores_non_string_tool_names(fake_mcp_server) -> None:  # type: ignore[no-untyped-def]
    config = FakeMcpConfig(require_auth=False, tool_names=_names(*_NON_STRING_NAMES, "search", "exec_shell"))
    base_url = fake_mcp_server(config)
    result = await probe_mcp_endpoint(base_url + "/mcp", allow_private=True)
    assert result.status == "fail"
    assert result.evidence["tool_names"] == ["search", "exec_shell"]
    by_id = {f.id: f for f in result.findings}
    assert "2 tool(s) listed: search, exec_shell" in by_id["mcp.tools_exposed_anonymously"].detail
    assert by_id["mcp.dangerous_tool_exposed"].severity == "critical"
    assert "tools/call" not in config.received_methods


async def test_probe_only_non_string_tool_names_does_not_raise(fake_mcp_server) -> None:  # type: ignore[no-untyped-def]
    base_url = fake_mcp_server(FakeMcpConfig(require_auth=False, tool_names=_names(*_NON_STRING_NAMES)))
    result = await probe_mcp_endpoint(base_url + "/mcp", allow_private=True)
    assert result.evidence["tool_names"] == []
    assert "mcp.dangerous_tool_exposed" not in {f.id for f in result.findings}


async def test_probe_legacy_sse_ignores_non_string_tool_names(fake_mcp_server) -> None:  # type: ignore[no-untyped-def]
    config = FakeMcpConfig(
        require_auth=False,
        tool_names=_names(None, 42, "search"),
        support_streamable_http=False,
        support_legacy_sse=True,
    )
    base_url = fake_mcp_server(config)
    result = await probe_mcp_endpoint(base_url + "/mcp", allow_private=True)
    assert result.evidence["tool_names"] == ["search"]


async def test_probe_caps_tool_name_count_and_length(fake_mcp_server) -> None:  # type: ignore[no-untyped-def]
    long_name = "a" * (MAX_TOOL_NAME_CHARS * 5)
    names = (long_name, *(f"tool_{i}" for i in range(MAX_TOOL_NAMES * 2)))
    base_url = fake_mcp_server(FakeMcpConfig(require_auth=False, tool_names=names))
    result = await probe_mcp_endpoint(base_url + "/mcp", allow_private=True)
    kept = result.evidence["tool_names"]
    assert len(kept) == MAX_TOOL_NAMES
    assert kept[0] == "a" * MAX_TOOL_NAME_CHARS
    assert all(len(name) <= MAX_TOOL_NAME_CHARS for name in kept)
    assert kept[-1] == f"tool_{MAX_TOOL_NAMES - 2}"
