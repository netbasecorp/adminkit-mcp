"""Hosted-target lookups run on a small dedicated resolver pool (M7 hardening, 27/12): a zone whose
nameserver never answers can tie up at most `RESOLVER_POOL_SIZE` threads, never the loop's shared
default executor, and a lookup that cannot get a pool slot within the timeout is refused rather than
queued. No real DNS: the blocking lookup is a fake that waits on a `threading.Event`."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from collections.abc import Awaitable, Callable, Iterator
from functools import partial
from typing import Any, cast

import httpx
import pytest

from adminkit_mcp.client import AdminKitClient
from adminkit_mcp.config import Settings, for_hosted_http
from adminkit_mcp.hosted import build_hosted_http_app, vet_hosted_target
from adminkit_mcp.probe import targets
from adminkit_mcp.probe.targets import classify_hosted_target
from adminkit_mcp.server import build_server
from fakes.fake_api import all_not_implemented_api, make_recording_client
from test_hosted_http import _MCP_HEADERS, _run_asgi_lifespan

_TOOLS_CALL = json.dumps(
    {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "check_domain", "arguments": {"domain": "example.com"}},
    }
).encode()

PUBLIC = "93.184.216.34"
TIMEOUT = 0.3


class _StallingResolver:
    """Names under `stall.example.test` block until `unblock` is set; others answer at once."""

    def __init__(self) -> None:
        self.unblock = threading.Event()
        self.lock = threading.Lock()
        self.blocked = 0
        self.max_blocked = 0
        self.asked: list[str] = []

    def __call__(self, host: str, port: object, **kwargs: object) -> list[object]:
        with self.lock:
            self.asked.append(host)
        if host.endswith(".stall.example.test"):
            with self.lock:
                self.blocked += 1
                self.max_blocked = max(self.max_blocked, self.blocked)
            try:
                self.unblock.wait(30)
            finally:
                with self.lock:
                    self.blocked -= 1
            raise OSError("name resolution failed")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC, 0))]


@pytest.fixture
def stalling(monkeypatch: pytest.MonkeyPatch) -> Iterator[_StallingResolver]:
    fake = _StallingResolver()
    monkeypatch.setattr(targets, "RESOLVE_TIMEOUT_SECONDS", TIMEOUT)
    monkeypatch.setattr(targets, "_system_getaddrinfo", fake)
    try:
        yield fake
    finally:
        fake.unblock.set()  # frees the pool threads for later tests


async def _wait_until(predicate: Callable[[], bool], limit: float = 2.0) -> None:
    deadline = time.monotonic() + limit
    while not predicate():
        assert time.monotonic() < deadline, "condition not reached"
        await asyncio.sleep(0.01)


async def test_stalled_resolver_does_not_starve_other_lookups(stalling: _StallingResolver) -> None:
    loop = asyncio.get_running_loop()
    # More stalled lookups than the default executor has threads (min(32, cpu + 4)).
    started = time.monotonic()
    verdicts = await asyncio.gather(*(classify_hosted_target(f"n{i}.stall.example.test") for i in range(40)))
    elapsed = time.monotonic() - started

    assert {verdict for verdict, _host in verdicts} == {"unresolvable"}
    assert elapsed < TIMEOUT + 1.5
    # Still blocked, but only on the dedicated pool.
    assert stalling.blocked == targets.RESOLVER_POOL_SIZE
    assert stalling.max_blocked == targets.RESOLVER_POOL_SIZE

    # Anything else on the shared default executor runs promptly meanwhile.
    started = time.monotonic()
    infos = await asyncio.wait_for(
        loop.run_in_executor(None, targets._system_getaddrinfo, "ok.example.test", None), 1.0
    )
    assert infos[0][4][0] == PUBLIC
    assert time.monotonic() - started < 1.0

    # Once the stalled lookups return, their slots come back and hosted lookups work again.
    stalling.unblock.set()
    await _wait_until(lambda: stalling.blocked == 0)
    assert await classify_hosted_target("ok.example.test") == ("public", "ok.example.test")


async def test_resolver_pool_full_is_refused_not_queued(stalling: _StallingResolver) -> None:
    holders = [
        asyncio.create_task(targets._resolve(f"h{i}.stall.example.test"))
        for i in range(targets.RESOLVER_POOL_SIZE)
    ]
    await _wait_until(lambda: stalling.blocked == targets.RESOLVER_POOL_SIZE)

    started = time.monotonic()
    verdict = await classify_hosted_target("new.example.test")
    elapsed = time.monotonic() - started

    assert verdict == ("unresolvable", "new.example.test")
    assert TIMEOUT * 0.9 <= elapsed < TIMEOUT + 1.0
    assert "new.example.test" not in stalling.asked  # refused, never handed to the pool

    # The holders' callers have timed out too, yet their threads still hold the slots: a slot is
    # freed when the blocking call returns, not when its caller gives up.
    for holder in holders:
        with pytest.raises(OSError, match="timed out"):
            await holder
    with pytest.raises(OSError, match="timed out"):
        await targets._resolve("later.example.test")
    assert "later.example.test" not in stalling.asked

    stalling.unblock.set()
    await _wait_until(lambda: stalling.blocked == 0)
    await asyncio.sleep(0.05)  # slot releases are scheduled back onto the loop
    assert await targets._resolve("later.example.test") == [PUBLIC]


def test_resolver_pool_is_small_and_dedicated() -> None:
    assert 1 <= targets.RESOLVER_POOL_SIZE <= 16
    assert targets._RESOLVER_POOL._max_workers == targets.RESOLVER_POOL_SIZE


# --- per-client cap (mcp-bounds-r2): one client cannot hold the whole shared pool ---

CLIENT_A = "198.51.100.7"
CLIENT_B = "2001:db8:1::/64"


async def _as_client[T](key: str | None, lookup: Callable[[], Awaitable[T]]) -> T:
    """Runs `lookup` with `RESOLVER_CLIENT` set to `key`, as the hosted middleware does per request."""
    token = targets.RESOLVER_CLIENT.set(key)
    try:
        return await lookup()
    finally:
        targets.RESOLVER_CLIENT.reset(token)


async def test_hosted_resolver_per_client_cap(stalling: _StallingResolver) -> None:
    limit = targets.RESOLVER_PER_CLIENT_LIMIT
    assert 1 <= limit < targets.RESOLVER_POOL_SIZE
    holders = [
        asyncio.create_task(_as_client(CLIENT_A, partial(classify_hosted_target, f"a{i}.stall.example.test")))
        for i in range(limit)
    ]
    await _wait_until(lambda: stalling.blocked == limit)

    # Client A's next lookup is refused at once, as retryable "busy", and never reaches the pool.
    started = time.monotonic()
    verdict = await _as_client(CLIENT_A, lambda: classify_hosted_target("next.example.test"))
    assert verdict == ("busy", "next.example.test")
    assert time.monotonic() - started < TIMEOUT
    assert "next.example.test" not in stalling.asked
    assert stalling.blocked == limit  # A took no more than its share

    # Client B, and a caller with no client key (stdio / self-hosted), still resolve.
    assert await _as_client(CLIENT_B, lambda: classify_hosted_target("b.example.test")) == (
        "public",
        "b.example.test",
    )
    assert await classify_hosted_target("local.example.test") == ("public", "local.example.test")

    # A's callers time out ("unresolvable"), but its lookups still block, so A stays capped: the
    # slot is held until getaddrinfo returns, exactly like the global pool slot.
    assert {await holder for holder in holders} == {
        ("unresolvable", f"a{i}.stall.example.test") for i in range(limit)
    }
    assert await _as_client(CLIENT_A, lambda: classify_hosted_target("again.example.test")) == (
        "busy",
        "again.example.test",
    )
    assert await _as_client(CLIENT_B, lambda: classify_hosted_target("b2.example.test")) == (
        "public",
        "b2.example.test",
    )

    # Once A's blocked lookups return, A may resolve again and no per-client count is left over.
    stalling.unblock.set()
    await _wait_until(lambda: stalling.blocked == 0)
    await asyncio.sleep(0.05)  # releases are scheduled back onto the loop
    assert await _as_client(CLIENT_A, lambda: classify_hosted_target("a.example.test")) == (
        "public",
        "a.example.test",
    )
    assert not targets._client_lookups.get(asyncio.get_running_loop())


async def test_per_client_slot_released_when_pool_wait_times_out(stalling: _StallingResolver) -> None:
    """A lookup that never got a global slot (pool full, caller timed out) gives its per-client
    slot back at once: nothing else would release it."""
    holders = [
        asyncio.create_task(targets._resolve(f"h{i}.stall.example.test"))
        for i in range(targets.RESOLVER_POOL_SIZE)
    ]
    await _wait_until(lambda: stalling.blocked == targets.RESOLVER_POOL_SIZE)
    for _ in range(targets.RESOLVER_PER_CLIENT_LIMIT + 1):
        verdict = await _as_client(CLIENT_A, lambda: classify_hosted_target("queued.example.test"))
        assert verdict == ("unresolvable", "queued.example.test")  # the global cap, never "busy"
    assert not targets._client_lookups.get(asyncio.get_running_loop())
    for holder in holders:
        with pytest.raises(OSError):
            await holder


async def test_busy_hosted_target_is_a_retryable_refusal(stalling: _StallingResolver) -> None:
    """Over its cap the hosted guard refuses with a retryable error (not "does not resolve"),
    for DNS-only tools too: a name that was never looked up was never vetted as public."""
    holders = [
        asyncio.create_task(_as_client(CLIENT_A, partial(targets._resolve, f"a{i}.stall.example.test")))
        for i in range(targets.RESOLVER_PER_CLIENT_LIMIT)
    ]
    await _wait_until(lambda: stalling.blocked == targets.RESOLVER_PER_CLIENT_LIMIT)
    for require_resolvable in (True, False):
        refused, forwarded = await _as_client(
            CLIENT_A,
            partial(
                vet_hosted_target,
                "dns_lookup",
                "example.com",
                report_url=None,
                require_resolvable=require_resolvable,
            ),
        )
        assert forwarded == ""
        assert refused is not None
        out = refused.to_dict()
        assert out["status"] == "error"
        assert out["result"]["retryable"] is True
        assert "already resolving 2 other names for this client" in out["result"]["message"]
        assert "does not resolve" not in out["result"]["message"]
        assert out["fix_hint"].startswith("Retry in a few seconds")
    stalling.unblock.set()
    for holder in holders:
        with pytest.raises(OSError):
            await holder


async def test_hosted_app_keys_resolver_cap_by_client(stalling: _StallingResolver) -> None:
    """End to end through the real hosted ASGI app: the rate-limit middleware's client key reaches
    the target guard inside the tool call, so client A over its cap is told to retry while
    client B's call goes ahead."""
    calls: list[str] = []
    api = make_recording_client(calls, {}, base_url="https://api.adminkit.net")
    client = AdminKitClient(api, all_not_implemented_api(base_url="https://adminkit.net"))
    settings = for_hosted_http(Settings())
    app = build_hosted_http_app(build_server(client, settings=settings), settings=settings)

    holders = [
        asyncio.create_task(_as_client(CLIENT_A, partial(targets._resolve, f"a{i}.stall.example.test")))
        for i in range(targets.RESOLVER_PER_CLIENT_LIMIT)
    ]
    await _wait_until(lambda: stalling.blocked == targets.RESOLVER_PER_CLIENT_LIMIT)

    async def call_check_domain(peer: str) -> dict[str, Any]:
        transport = httpx.ASGITransport(app=app, client=(peer, 12345))
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8765") as http:
            resp = await http.post("/mcp", content=_TOOLS_CALL, headers=_MCP_HEADERS)
        assert resp.status_code == 200, resp.text
        payload = json.loads(resp.text.split("data:", 1)[1].strip())
        return cast("dict[str, Any]", payload["result"]["structuredContent"])

    try:
        async with _run_asgi_lifespan(app):
            busy = await call_check_domain(CLIENT_A)
            other = await call_check_domain("192.0.2.44")
    finally:
        stalling.unblock.set()
        await client.aclose()
        for holder in holders:
            with pytest.raises(OSError):
                await holder

    assert busy["status"] == "error"
    assert busy["result"]["retryable"] is True
    assert "for this client" in busy["result"]["message"]
    assert "example.com" in stalling.asked  # client B's lookup went ahead (A's never did)
    assert stalling.asked.count("example.com") == 1
    assert other["status"] != "skipped"
    assert not (other["status"] == "error" and other["result"].get("retryable"))
