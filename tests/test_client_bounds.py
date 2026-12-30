"""Client and tool bounds (mcp-client-bounds-20261230-1): an 8 MiB response body cap, an overall
per-request deadline, validated base URLs, type-checked mail-auth payloads, bounded site messages
and target length limits that never echo the value. Mocked transports and a 127.0.0.1 server only;
no real host is contacted."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Callable, Iterator
from typing import Any

import httpx
import pytest

from adminkit_mcp.bounds import MAX_MESSAGE_LENGTH, MAX_NAME_LENGTH, MAX_RESPONSE_BYTES, MAX_URL_LENGTH
from adminkit_mcp.cli import main
from adminkit_mcp.client import (
    DEADLINE_EXCEEDED,
    RESPONSE_TOO_LARGE,
    AdminKitClient,
    ApiOutage,
    ApiRateLimited,
    ApiUnavailable,
)
from adminkit_mcp.config import DEFAULT_API_BASE, Settings
from adminkit_mcp.envelope import ToolResponse
from adminkit_mcp.hosted import refuse_private_target, vet_hosted_target
from adminkit_mcp.tools._common import site_error_response
from adminkit_mcp.tools.check_domain import check_domain
from adminkit_mcp.tools.check_mail_auth import check_mail_auth
from adminkit_mcp.tools.check_mcp_endpoint import check_mcp_endpoint
from adminkit_mcp.tools.check_owned_ports import check_owned_ports
from adminkit_mcp.tools.dns_lookup import dns_lookup
from adminkit_mcp.tools.spf_validate import spf_validate
from fakes.fake_api import (
    all_not_implemented_api,
    dmarc_payload,
    json_handler,
    make_client,
    make_recording_client,
    spf_payload,
)

API = "https://api.adminkit.net"
SITE = "https://adminkit.net"
CHUNK = 64 * 1024


class _CountingStream(httpx.AsyncByteStream):
    """A body of `total` bytes (None = endless) in 64 KiB chunks that counts what was pulled."""

    def __init__(self, total: int | None) -> None:
        self.total = total
        self.pulled = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        while self.total is None or self.pulled < self.total:
            size = CHUNK if self.total is None else min(CHUNK, self.total - self.pulled)
            self.pulled += size
            yield b" " * size


def _streaming_client(
    status: int, stream: _CountingStream, *, base_url: str = API, headers: dict[str, str] | None = None
) -> httpx.AsyncClient:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, headers=headers, stream=stream)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url=base_url)


# --- response body cap ---


async def test_content_length_over_cap_is_outage_without_reading() -> None:
    stream = _CountingStream(None)
    api = _streaming_client(200, stream, headers={"Content-Length": str(MAX_RESPONSE_BYTES + 1)})
    client = AdminKitClient(api, all_not_implemented_api(base_url=SITE))
    try:
        with pytest.raises(ApiOutage) as info:
            await client.call_api("GET", "/v1/x")
    finally:
        await client.aclose()
    assert info.value.detail == RESPONSE_TOO_LARGE
    assert info.value.response is None
    assert stream.pulled == 0


@pytest.mark.parametrize("declared", ["9" * 19, "99999999999999999999999999999999999999999"])
async def test_huge_content_length_digits_are_over_cap(declared: str) -> None:
    stream = _CountingStream(None)
    api = _streaming_client(200, stream, headers={"Content-Length": declared})
    client = AdminKitClient(api, all_not_implemented_api(base_url=SITE))
    try:
        with pytest.raises(ApiOutage, match="exceeds"):
            await client.call_api("GET", "/v1/x")
    finally:
        await client.aclose()
    assert stream.pulled == 0


async def test_streamed_body_over_cap_is_outage_without_reading_it_all() -> None:
    stream = _CountingStream(None)  # endless, no Content-Length
    client = AdminKitClient(_streaming_client(200, stream), all_not_implemented_api(base_url=SITE))
    try:
        with pytest.raises(ApiOutage) as info:
            await client.call_api("GET", "/v1/x")
    finally:
        await client.aclose()
    assert info.value.detail == RESPONSE_TOO_LARGE
    assert stream.pulled <= MAX_RESPONSE_BYTES + CHUNK


async def test_site_body_over_cap_is_outage() -> None:
    stream = _CountingStream(None)
    site = _streaming_client(200, stream, base_url=SITE)
    client = AdminKitClient(all_not_implemented_api(), site)
    try:
        with pytest.raises(ApiOutage) as info:
            await client.call_site("/api/dns", params={"name": "example.com"})
        # The tool sees the oversized fallback as an outage, not an exception.
        result = await dns_lookup(client, "example.com")
    finally:
        await client.aclose()
    assert info.value.detail == RESPONSE_TOO_LARGE
    assert result.status == "not_available"


async def test_body_at_cap_still_decodes() -> None:
    body = json.dumps({"pad": "x" * (MAX_RESPONSE_BYTES - 20)}).encode()
    assert len(body) <= MAX_RESPONSE_BYTES

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body, headers={"Content-Type": "application/json"})

    api = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url=API)
    client = AdminKitClient(api, all_not_implemented_api(base_url=SITE))
    try:
        response = await client.call_api("GET", "/v1/x")
    finally:
        await client.aclose()
    assert len(response.json()["pad"]) == MAX_RESPONSE_BYTES - 20


@pytest.mark.parametrize(("status", "expected"), [(429, ApiRateLimited), (404, ApiUnavailable)])
async def test_error_body_over_cap_keeps_status_mapping(status: int, expected: type[Exception]) -> None:
    stream = _CountingStream(None)
    client = AdminKitClient(_streaming_client(status, stream), all_not_implemented_api(base_url=SITE))
    try:
        with pytest.raises(expected) as info:
            await client.call_api("GET", "/v1/x")
    finally:
        await client.aclose()
    assert not isinstance(info.value, ApiOutage)
    assert stream.pulled <= MAX_RESPONSE_BYTES + CHUNK


# --- overall per-request deadline ---


class _DripServer:
    """127.0.0.1 HTTP server that sends headers, then one body byte every `interval` seconds,
    forever: each read is quick, so only an overall deadline ends the request."""

    def __init__(self, interval: float = 0.05) -> None:
        self.interval = interval
        self.server: asyncio.Server | None = None
        self.handlers: set[asyncio.Task[None]] = set()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        assert task is not None
        self.handlers.add(task)
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100000\r\n\r\n"
            )
            while True:
                writer.write(b" ")
                await writer.drain()
                await asyncio.sleep(self.interval)
        except (ConnectionError, asyncio.IncompleteReadError, asyncio.CancelledError):
            pass
        finally:
            writer.close()

    async def __aenter__(self) -> str:
        self.server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
        port = self.server.sockets[0].getsockname()[1]
        return f"http://127.0.0.1:{port}"

    async def __aexit__(self, *exc: object) -> None:
        assert self.server is not None
        self.server.close()
        for task in self.handlers:
            task.cancel()
        await asyncio.gather(*self.handlers, return_exceptions=True)


async def test_slow_drip_body_hits_overall_deadline() -> None:
    async with _DripServer() as base:
        settings = Settings(api_base=base, site_base=base, timeout_seconds=0.4)
        client = AdminKitClient.from_settings(settings)
        started = time.monotonic()
        try:
            with pytest.raises(ApiOutage) as info:
                await client.call_api("GET", "/v1/x")
            with pytest.raises(ApiOutage) as site_info:
                await client.call_site("/api/dns")
        finally:
            await client.aclose()
    elapsed = time.monotonic() - started
    assert info.value.detail == DEADLINE_EXCEEDED
    assert site_info.value.detail == DEADLINE_EXCEEDED
    # Two requests of 0.4 s each; per-read timeouts alone would never have fired.
    assert elapsed < 5.0


async def test_slow_mock_stream_hits_deadline() -> None:
    class Slow(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            while True:
                await asyncio.sleep(0.05)
                yield b" "

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=Slow())

    api = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url=API, timeout=0.3)
    client = AdminKitClient(api, all_not_implemented_api(base_url=SITE))
    try:
        with pytest.raises(ApiOutage, match="overall timeout"):
            await client.call_api("GET", "/v1/x")
    finally:
        await client.aclose()


# --- base URL validation ---

BAD_BASES = [
    "http://api.example.com",
    "http://10.0.0.5:8000",
    "ftp://api.adminkit.net",
    "https://user:SECRET-PW@api.adminkit.net",
    "https://api.adminkit.net?x=1",
    "https://api.adminkit.net/#frag",
    "https://",
    "https://api.adminkit.net:99999",
    "api.adminkit.net",
]


@pytest.mark.parametrize("name", ["ADMINKIT_API_BASE", "ADMINKIT_SITE_BASE"])
@pytest.mark.parametrize("value", BAD_BASES)
def test_bad_base_url_is_a_startup_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=name) as info:
        Settings.from_env()
    assert "SECRET-PW" not in str(info.value)
    assert main([]) == 2
    err = capsys.readouterr().err
    assert name in err
    assert "SECRET-PW" not in err


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("http://localhost:8000", "http://localhost:8000"),
        ("http://127.0.0.1:8787/", "http://127.0.0.1:8787"),
        ("http://[::1]:8000", "http://[::1]:8000"),
        ("https://api.example.com/base/", "https://api.example.com/base"),
        ("", DEFAULT_API_BASE),
    ],
)
def test_https_or_loopback_http_base_accepted(
    monkeypatch: pytest.MonkeyPatch, value: str, expected: str
) -> None:
    monkeypatch.setenv("ADMINKIT_API_BASE", value)
    assert Settings.from_env().api_base == expected


# --- malformed mail-auth payloads ---


def _mailauth_site(spf: dict[str, Any], dmarc: dict[str, Any]) -> httpx.AsyncClient:
    return make_client(
        {
            ("GET", "/api/mailauth"): lambda request: json_handler(
                200, spf if request.url.params.get("kind") == "spf" else dmarc
            )(request)
        },
        base_url=SITE,
    )


def _spf(**overrides: Any) -> dict[str, Any]:
    return {**spf_payload(domain="example.com"), **overrides}


def _dmarc(**overrides: Any) -> dict[str, Any]:
    return {**dmarc_payload(domain="example.com"), **overrides}


@pytest.mark.parametrize(
    ("spf", "dmarc"),
    [
        (_spf(findings="not a list"), _dmarc()),
        (_spf(), _dmarc(findings={"a": 1})),
        (_spf(), {key: value for key, value in _dmarc(tags=["p", "reject"]).items() if key != "policy"}),
        (_spf(), _dmarc(tags="p=reject")),
    ],
)
async def test_malformed_mail_auth_payload_is_error_envelope(
    spf: dict[str, Any], dmarc: dict[str, Any]
) -> None:
    client = AdminKitClient(all_not_implemented_api(), _mailauth_site(spf, dmarc))
    try:
        result = await check_mail_auth(client, "example.com")
    finally:
        await client.aclose()
    assert isinstance(result, ToolResponse)
    assert result.status == "error"
    assert "unexpected response body" in result.result["message"]


async def test_well_formed_mail_auth_still_ok() -> None:
    client = AdminKitClient(all_not_implemented_api(), _mailauth_site(_spf(), _dmarc()))
    try:
        result = await check_mail_auth(client, "example.com")
    finally:
        await client.aclose()
    assert result.status == "ok"
    assert isinstance(result.result["findings"], list)


# --- site messages ---

LONG = "m" * 5000


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        (LONG, "m" * MAX_MESSAGE_LENGTH),
        ("  bad name  ", "bad name"),
        (12345, "The site check returned status 'invalid-name'."),
        (["a", "b"], "The site check returned status 'invalid-name'."),
        ({"nested": LONG}, "The site check returned status 'invalid-name'."),
        ("   ", "The site check returned status 'invalid-name'."),
    ],
)
def test_site_error_message_is_string_and_capped(message: Any, expected: str) -> None:
    result = site_error_response("t", {"status": "invalid-name", "message": message}, report_url=SITE)
    assert result.result["message"] == expected
    assert result.fix_hint == expected


def test_site_error_status_echo_is_bounded() -> None:
    result = site_error_response("t", {"status": "s" * 5000}, report_url=SITE)
    assert result.fix_hint is not None and len(result.fix_hint) < 120


@pytest.mark.parametrize("message", [LONG, ["x"] * 100, {"x": LONG}, 7])
async def test_dns_lookup_site_message_capped(message: Any) -> None:
    site = make_client(
        {("GET", "/api/dns"): json_handler(400, {"status": "invalid-name", "message": message})},
        base_url=SITE,
    )
    client = AdminKitClient(all_not_implemented_api(), site)
    try:
        result = await dns_lookup(client, "example.com")
    finally:
        await client.aclose()
    assert result.status == "error"
    assert result.fix_hint is not None and len(result.fix_hint) <= MAX_MESSAGE_LENGTH
    assert "[" not in result.fix_hint and "{" not in result.fix_hint


@pytest.mark.parametrize(("message", "expected"), [(LONG, "m" * MAX_MESSAGE_LENGTH), ({"x": 1}, None)])
async def test_spf_validate_finding_message_capped(message: Any, expected: str | None) -> None:
    body = {"record": "v=spf1", "verdict": "invalid", "findings": [{"severity": "error", "message": message}]}
    api = make_client({("GET", "/v1/tools/spf-validate"): json_handler(200, body)}, base_url=API)
    client = AdminKitClient(api, all_not_implemented_api(base_url=SITE))
    try:
        result = await spf_validate(client, "v=spf1")
    finally:
        await client.aclose()
    assert result.fix_hint == expected


# --- target length limits ---

ToolCall = Callable[[AdminKitClient, str], Any]


def _tools() -> Iterator[tuple[str, ToolCall, int]]:
    yield "dns_lookup", lambda c, v: dns_lookup(c, v), MAX_NAME_LENGTH
    yield "check_mail_auth", lambda c, v: check_mail_auth(c, v), MAX_NAME_LENGTH
    yield "check_domain", lambda c, v: check_domain(c, v), MAX_NAME_LENGTH
    yield "check_owned_ports", lambda c, v: check_owned_ports(c, v), MAX_NAME_LENGTH
    yield "check_mcp_endpoint", lambda c, v: check_mcp_endpoint(c, v), MAX_URL_LENGTH


@pytest.mark.parametrize(("tool", "call", "limit"), list(_tools()), ids=[t[0] for t in _tools()])
async def test_overlong_target_rejected_without_request_or_echo(
    tool: str, call: ToolCall, limit: int
) -> None:
    calls: list[str] = []
    api = make_recording_client(calls, {}, base_url=API)
    site = make_recording_client(calls, {}, base_url=SITE)
    client = AdminKitClient(api, site)
    value = ("https://" if limit == MAX_URL_LENGTH else "") + "a" * (limit + 1) + ".example"
    try:
        result = await call(client, value)
    finally:
        await client.aclose()
    assert calls == []
    assert result.status == "error"
    text = json.dumps(result.to_dict())
    assert "a" * 64 not in text
    assert f"at most {limit} characters" in result.result["message"]


async def test_name_at_limit_with_root_dot_is_sent() -> None:
    calls: list[str] = []
    api = make_recording_client(calls, {}, base_url=API)
    site = make_recording_client(calls, {}, base_url=SITE)
    client = AdminKitClient(api, site)
    name = ("a" * 63 + ".") * 3 + "a" * 61 + "."
    assert len(name) == MAX_NAME_LENGTH + 1
    try:
        await dns_lookup(client, name)
    finally:
        await client.aclose()
    assert calls  # not refused locally


async def test_owned_ports_non_ip_echo_is_short() -> None:
    client = AdminKitClient(all_not_implemented_api(), all_not_implemented_api(base_url=SITE))
    try:
        result = await check_owned_ports(client, "h" * 200)
    finally:
        await client.aclose()
    assert result.status == "error"
    assert "h" * 64 not in result.result["message"]
    assert "a str of 200 characters" in result.result["message"]


async def test_hosted_vet_rejects_overlong_without_echo() -> None:
    refused, forwarded = await vet_hosted_target("dns_lookup", "a" * 1000 + ".com", report_url=SITE)
    assert refused is not None and forwarded == ""
    assert refused.status == "error"
    assert "a" * 64 not in json.dumps(refused.to_dict())

    refused_url, _ = await vet_hosted_target(
        "check_mcp_endpoint", "https://" + "a" * 3000 + ".com/", report_url=SITE, is_url=True
    )
    assert refused_url is not None and "a" * 64 not in json.dumps(refused_url.to_dict())

    refused_plain = await refuse_private_target("check_domain", "b" * 600, report_url=SITE)
    assert refused_plain is not None and "b" * 64 not in json.dumps(refused_plain.to_dict())


async def test_hosted_invalid_target_echo_is_bounded() -> None:
    refused = await refuse_private_target("check_domain", "bad host " + "c" * 150, report_url=SITE)
    assert refused is not None
    assert "c" * 64 not in json.dumps(refused.to_dict())
