"""The production deploy files for the hosted endpoint (`platform/deploy/compose.prod.yml`,
`platform/deploy/Dockerfile.mcp`): the container must listen on all of its interfaces, since a
published port reaches it via its bridge IP, never its loopback. Text parsing only; skipped when
the package is tested outside the monorepo (e.g. from an sdist)."""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path

import pytest

from adminkit_mcp.cli import _parse_http_target
from adminkit_mcp.client_ip import parse_trusted_proxies

_DEPLOY = Path(__file__).resolve().parents[2] / "platform" / "deploy"
_COMPOSE = _DEPLOY / "compose.prod.yml"
_DOCKERFILE = _DEPLOY / "Dockerfile.mcp"
_ALL_V4 = "0.0.0.0"  # noqa: S104 -- parsing only, nothing binds

pytestmark = pytest.mark.skipif(not _COMPOSE.is_file(), reason="not inside the adminkit monorepo")


def _mcp_service_block() -> list[str]:
    """Lines of `services.mcp` in compose.prod.yml (two-space-indented key, body indented deeper)."""
    lines = _COMPOSE.read_text(encoding="utf-8").splitlines()
    start = lines.index("  mcp:")
    block = []
    for line in lines[start + 1 :]:
        if line.strip() and not line.startswith("    ") and not line.lstrip().startswith("#"):
            break
        block.append(line)
    return block


def _http_host(argv: list[str]) -> str:
    assert argv[:2] == ["adminkit-mcp", "--http"], argv
    host, port = _parse_http_target(argv[2])
    assert port == 8765
    return host


def test_deploy_mcp_binds_all_interfaces() -> None:
    (command,) = [line for line in _mcp_service_block() if line.startswith("    command:")]
    compose_argv = json.loads(command.split(":", 1)[1])
    assert _http_host(compose_argv) == _ALL_V4

    cmds = [line for line in _DOCKERFILE.read_text(encoding="utf-8").splitlines() if line.startswith("CMD ")]
    assert len(cmds) == 1
    assert _http_host(json.loads(cmds[0][4:])) == _ALL_V4

    # The host side of the publish stays loopback-only, so binding 0.0.0.0 in the container
    # exposes nothing beyond the host.
    ports = [line.strip() for line in _mcp_service_block() if re.match(r'\s+- "[^"]*:8765"', line)]
    assert ports == ['- "127.0.0.1:8765:8765"']


def test_deploy_mcp_trusts_only_docker_bridge_ranges() -> None:
    (setting,) = [line for line in _mcp_service_block() if "ADMINKIT_MCP_TRUSTED_PROXIES:" in line]
    networks = parse_trusted_proxies(json.loads(setting.split(":", 1)[1]))
    assert networks
    pools = (ipaddress.IPv4Network("172.16.0.0/12"), ipaddress.IPv4Network("192.168.0.0/16"))
    for net in networks:
        assert isinstance(net, ipaddress.IPv4Network)
        assert any(net.subnet_of(pool) for pool in pools), net
