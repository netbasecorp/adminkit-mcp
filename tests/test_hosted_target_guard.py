"""Hosted-mode target guard gaps (plan row A14, review 27/12): authority tricks that make
`urlsplit` and a WHATWG parser disagree on the host, forwarding of the normalised host only,
a bounded getaddrinfo, and reverse-DNS names that encode a private address or prefix.
No real DNS or network: getaddrinfo is replaced and the Check API is an `httpx.MockTransport`."""

from __future__ import annotations

import json
import socket
import threading
import time
from typing import Any, cast

import httpx
import pytest

from adminkit_mcp.client import AdminKitClient
from adminkit_mcp.config import Settings, for_hosted_http
from adminkit_mcp.probe import targets
from adminkit_mcp.probe.targets import (
    classify_hosted_target,
    normalize_target_host,
    normalize_target_url,
    reverse_name_network,
)
from adminkit_mcp.server import build_server
from fakes.fake_api import all_not_implemented_api

# tool -> name of its target argument. `check_owned_ports` is not here: hosted mode never vets or
# forwards its target at all (see test_check_owned_ports.py, hosted test).
_HOSTED_TOOLS = {
    "check_domain": "domain",
    "dns_lookup": "name",
    "check_mail_auth": "domain",
    "check_mcp_endpoint": "url",
}

_AUTHORITY_TRICKS = [
    "10.0.0.1\\@example.com",
    "127.0.0.1\\@example.com",
    "//127.0.0.1\\@example.com",
    "user@127.0.0.1",
    "example.com@10.0.0.1",
    "https://127.0.0.1\\@example.com/mcp",
    "https://user@127.0.0.1/mcp",
    "https://example.com@10.0.0.1/mcp",
    "https://example.com/\\@10.0.0.1",
    "exa mple.com",
    "example.com\x00.10.0.0.1",
]


def _fake_resolver(monkeypatch: pytest.MonkeyPatch, answers: dict[str, list[str]]) -> list[str]:
    """Replaces getaddrinfo with a table lookup (no real DNS); unknown names raise OSError."""
    asked: list[str] = []

    def fake_getaddrinfo(host: str, port: object, **kwargs: object) -> list[object]:
        asked.append(host)
        if host not in answers:
            raise OSError("name resolution failed")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, 0)) for addr in answers[host]]

    monkeypatch.setattr(targets, "_system_getaddrinfo", fake_getaddrinfo)
    return asked


def _check_result(target: str) -> dict[str, Any]:
    return {
        "check": "x",
        "target": target,
        "status": "ok",
        "summary": "",
        "findings": [],
        "evidence": {},
        "score": None,
        "duration_ms": 1,
        "version": "1",
        "report_url": None,
    }


def _recording_api(seen: list[tuple[str, Any]]) -> httpx.AsyncClient:
    """Check API fake that records every request's path and JSON `target`."""

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else {}
        target = body.get("target") if isinstance(body, dict) else None
        seen.append((request.url.path, target))
        return httpx.Response(200, json=_check_result(str(target)))

    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="https://api.adminkit.net")


async def _call_hosted(tool: str, value: str, seen: list[tuple[str, Any]]) -> dict[str, Any]:
    client = AdminKitClient(_recording_api(seen), all_not_implemented_api(base_url="https://adminkit.net"))
    mcp = build_server(client, settings=for_hosted_http(Settings()))
    try:
        result = await mcp.call_tool(tool, {_HOSTED_TOOLS[tool]: value})
    finally:
        await client.aclose()
    return cast("dict[str, Any]", result[1])  # type: ignore[index]


@pytest.mark.parametrize("target", _AUTHORITY_TRICKS)
@pytest.mark.parametrize("tool", sorted(_HOSTED_TOOLS))
async def test_hosted_rejects_backslash_at_authority_tricks(
    monkeypatch: pytest.MonkeyPatch, tool: str, target: str
) -> None:
    asked = _fake_resolver(monkeypatch, {"example.com": ["93.184.216.34"]})
    seen: list[tuple[str, Any]] = []

    structured = await _call_hosted(tool, target, seen)

    assert not seen, "the Check API must receive no call for an ambiguous authority"
    assert not asked, "an ambiguous authority is refused before any DNS lookup"
    assert structured["status"] == "skipped"
    assert "not a valid hostname" in structured["result"]["message"]


@pytest.mark.parametrize("target", _AUTHORITY_TRICKS)
def test_normalize_target_rejects_authority_tricks(target: str) -> None:
    assert normalize_target_host(target) is None
    assert normalize_target_url(target) is None


@pytest.mark.parametrize(
    ("tool", "value", "forwarded"),
    [
        ("check_domain", " Example.COM. ", "example.com"),
        ("check_domain", "https://example.com/path?q=1", "example.com"),
        ("dns_lookup", "EXAMPLE.com.", "example.com"),
        ("dns_lookup", "_dmarc.Example.com", "_dmarc.example.com"),
        ("check_mail_auth", "mailto.example.com.", "mailto.example.com"),
        ("check_mcp_endpoint", " https://Example.COM.:8443/mcp?x=1 ", "https://example.com:8443/mcp?x=1"),
        ("check_mcp_endpoint", "https://example.com/mcp", "https://example.com/mcp"),
        ("check_mcp_endpoint", "https://[2606:4700::1111]/mcp", "https://[2606:4700::1111]/mcp"),
    ],
)
async def test_hosted_forwards_normalised_host_only(
    monkeypatch: pytest.MonkeyPatch, tool: str, value: str, forwarded: str
) -> None:
    _fake_resolver(monkeypatch, {"example.com": ["93.184.216.34"], "mailto.example.com": ["93.184.216.34"]})
    seen: list[tuple[str, Any]] = []

    await _call_hosted(tool, value, seen)

    assert seen, "a public target must still reach the Check API"
    assert {target for _path, target in seen} == {forwarded}
    assert all(path.startswith("/v1/check/") for path, _target in seen)


async def test_resolve_timeout_is_unresolvable(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    monkeypatch.setattr(targets, "RESOLVE_TIMEOUT_SECONDS", 0.2)

    unblock = threading.Event()

    def stalled_getaddrinfo(host: str, port: object, **kwargs: object) -> list[object]:
        unblock.wait(30)
        return []

    monkeypatch.setattr(targets, "_system_getaddrinfo", stalled_getaddrinfo)
    request.addfinalizer(unblock.set)

    started = time.monotonic()
    verdict, host = await classify_hosted_target("slow.example.test")
    elapsed = time.monotonic() - started

    assert (verdict, host) == ("unresolvable", "slow.example.test")
    assert elapsed < 2.0

    # Tools that connect to the target fail closed on the timeout, with no Check API call.
    seen: list[tuple[str, Any]] = []
    structured = await _call_hosted("check_domain", "slow.example.test", seen)
    assert not seen
    assert structured["status"] == "skipped"
    assert "does not resolve" in structured["result"]["message"]


def test_resolve_timeout_default_is_small() -> None:
    assert 1.0 <= targets.RESOLVE_TIMEOUT_SECONDS <= 5.0


def _ip6_reverse(prefix_nibbles: str) -> str:
    return ".".join(reversed(prefix_nibbles)) + ".ip6.arpa"


_PRIVATE_REVERSE_NAMES = [
    # full names
    "1.0.0.10.in-addr.arpa",
    "1.0.168.192.in-addr.arpa",
    "1.0.0.127.in-addr.arpa",
    "254.169.254.169.in-addr.arpa",
    "1.0.64.100.in-addr.arpa",
    "1.0.0.10.IN-ADDR.ARPA.",
    _ip6_reverse("fe80" + "0" * 27 + "1"),
    _ip6_reverse("fd00" + "0" * 27 + "1"),
    _ip6_reverse("0" * 31 + "1"),  # ::1
    _ip6_reverse("0" * 20 + "ffff" + "0a000001"),  # ::ffff:10.0.0.1
    # partial names covering a private prefix
    "10.in-addr.arpa",
    "168.192.in-addr.arpa",
    "127.in-addr.arpa",
    "254.169.in-addr.arpa",
    "192.in-addr.arpa",
    "in-addr.arpa",
    "0-25.1.168.192.in-addr.arpa",
    "_x.10.in-addr.arpa",
    _ip6_reverse("fe8"),
    _ip6_reverse("fe"),
    _ip6_reverse("fc"),
    _ip6_reverse("fd"),
    _ip6_reverse("0" * 16),
    "ip6.arpa",
]


@pytest.mark.parametrize("name", _PRIVATE_REVERSE_NAMES)
async def test_hosted_dns_lookup_refuses_private_reverse_names(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    asked = _fake_resolver(monkeypatch, {})
    seen: list[tuple[str, Any]] = []

    client = AdminKitClient(_recording_api(seen), all_not_implemented_api(base_url="https://adminkit.net"))
    mcp = build_server(client, settings=for_hosted_http(Settings()))
    try:
        result = await mcp.call_tool("dns_lookup", {"name": name, "type": "PTR"})
    finally:
        await client.aclose()
    structured = cast("dict[str, Any]", result[1])  # type: ignore[index]

    assert not seen, "a reverse name under a private prefix must not reach the Check API"
    assert not asked
    assert structured["status"] == "skipped"
    assert "private/loopback" in structured["result"]["message"]


@pytest.mark.parametrize(
    ("name", "network"),
    [
        ("8.8.8.8.in-addr.arpa", "8.8.8.8/32"),
        ("1.0.168.192.in-addr.arpa", "192.168.0.1/32"),
        ("168.192.in-addr.arpa", "192.168.0.0/16"),
        ("in-addr.arpa", "0.0.0.0/0"),
        (_ip6_reverse("fe80"), "fe80::/16"),
        ("example.com", None),
        ("arpa", None),
    ],
)
def test_reverse_name_network(name: str, network: str | None) -> None:
    result = reverse_name_network(name)
    assert (str(result) if result is not None else None) == network


@pytest.mark.parametrize(
    "name",
    [
        "8.8.8.8.in-addr.arpa",
        "8.in-addr.arpa",
        "1.1.1.1.in-addr.arpa.",
        _ip6_reverse("2001486048600000" + "0" * 12 + "8888"),  # 2001:4860:4860::8888
        _ip6_reverse("2606"),
    ],
)
async def test_public_reverse_name_still_allowed(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    _fake_resolver(monkeypatch, {})  # PTR owner names have no A record: unresolvable, allowed
    seen: list[tuple[str, Any]] = []

    client = AdminKitClient(_recording_api(seen), all_not_implemented_api(base_url="https://adminkit.net"))
    mcp = build_server(client, settings=for_hosted_http(Settings()))
    try:
        result = await mcp.call_tool("dns_lookup", {"name": name, "type": "PTR"})
    finally:
        await client.aclose()
    structured = cast("dict[str, Any]", result[1])  # type: ignore[index]

    assert structured["status"] != "skipped"
    assert seen == [("/v1/check/dns", name.lower().rstrip("."))]
