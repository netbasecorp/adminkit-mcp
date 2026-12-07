"""Server-controlled documents (`serverInfo`, `protocolVersion`, OAuth metadata) are kept as
bounded, flat evidence, never verbatim: a hostile server nesting JSON 400 levels deep must not
break `json.dumps` of the result or bloat it.

All servers are the local 127.0.0.1 `fake_mcp_server` fixture, probed with `allow_private=True`.
"""

from __future__ import annotations

import json
from typing import Any

from adminkit_mcp.probe.mcp_probe import probe_mcp_endpoint
from fakes.fake_mcp_server import FakeMcpConfig

_DEPTH = 400


def _nested(depth: int) -> Any:
    value: Any = "leaf"
    for _ in range(depth):
        value = {"a": [value]}
    return value


def _hostile_initialize() -> dict[str, Any]:
    return {
        "protocolVersion": "v" * 1000,
        "serverInfo": {"name": "n" * 1000, "version": "1.0", "extra": _nested(_DEPTH)},
        "capabilities": {},
    }


async def test_deeply_nested_server_info_is_bounded_streamable_http(fake_mcp_server) -> None:  # type: ignore[no-untyped-def]
    base_url = fake_mcp_server(FakeMcpConfig(initialize_result=_hostile_initialize()))
    result = await probe_mcp_endpoint(base_url + "/mcp", allow_private=True)

    assert result.evidence["transport"] == "streamable-http"
    assert result.evidence["server_info"] == {"name": "n" * 256, "version": "1.0"}
    assert "negotiated_protocol_version" not in result.evidence
    json.dumps(result.to_dict())


async def test_deeply_nested_server_info_is_bounded_legacy_sse(fake_mcp_server) -> None:  # type: ignore[no-untyped-def]
    config = FakeMcpConfig(
        support_streamable_http=False, support_legacy_sse=True, initialize_result=_hostile_initialize()
    )
    base_url = fake_mcp_server(config)
    result = await probe_mcp_endpoint(base_url + "/mcp", allow_private=True)

    assert result.evidence["transport"] == "legacy-sse"
    assert result.evidence["server_info"] == {"name": "n" * 256, "version": "1.0"}
    assert "negotiated_protocol_version" not in result.evidence
    json.dumps(result.to_dict())


async def test_normal_server_info_is_unchanged(fake_mcp_server) -> None:  # type: ignore[no-untyped-def]
    for config in (
        FakeMcpConfig(),
        FakeMcpConfig(support_streamable_http=False, support_legacy_sse=True),
    ):
        base_url = fake_mcp_server(config)
        result = await probe_mcp_endpoint(base_url + "/mcp", allow_private=True)
        assert result.evidence["server_info"] == {"name": "fake-mcp-server", "version": "0.0.1"}
        assert result.evidence["negotiated_protocol_version"] == "2025-06-18"


async def test_non_dict_server_info_is_dropped(fake_mcp_server) -> None:  # type: ignore[no-untyped-def]
    config = FakeMcpConfig(initialize_result={"protocolVersion": 7, "serverInfo": ["x"]})
    base_url = fake_mcp_server(config)
    result = await probe_mcp_endpoint(base_url + "/mcp", allow_private=True)
    assert "server_info" not in result.evidence
    assert "negotiated_protocol_version" not in result.evidence


async def test_deeply_nested_oauth_metadata_is_bounded(fake_mcp_server) -> None:  # type: ignore[no-untyped-def]
    nested = _nested(_DEPTH)
    as_config = FakeMcpConfig()
    as_url = fake_mcp_server(as_config)
    as_config.oauth_authorization_server = {
        "issuer": as_url,
        "token_endpoint": "/token",
        "authorization_endpoint": "a" * 2000,
        "registration_endpoint": nested,
        "x": nested,
    }
    rs_config = FakeMcpConfig(require_auth=True)
    rs_url = fake_mcp_server(rs_config)
    rs_config.oauth_protected_resource = {
        "resource": rs_url + "/mcp",
        "authorization_servers": [as_url, nested, *[f"https://as{i}.test" for i in range(40)]],
        "scopes_supported": [f"s{i}" for i in range(80)],
        "resource_documentation": nested,
        "jwks_uri": nested,
    }

    result = await probe_mcp_endpoint(rs_url + "/mcp", allow_private=True)

    meta = result.evidence["oauth_metadata"]
    pr = meta["protected_resource"]
    assert set(pr) == {"resource", "authorization_servers", "scopes_supported"}
    assert pr["resource"] == rs_url + "/mcp"
    assert pr["authorization_servers"][0] == as_url
    assert len(pr["authorization_servers"]) == 20
    assert len(pr["scopes_supported"]) == 50
    # The second hop still followed authorization_servers[0].
    assert meta["authorization_server"] == {
        "issuer": as_url,
        "token_endpoint": "/token",
        "authorization_endpoint": "a" * 512,
    }
    json.dumps(result.to_dict())
