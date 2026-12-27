"""Hosted-target lookups run on a small dedicated resolver pool (M7 hardening, 27/12): a zone whose
nameserver never answers can tie up at most `RESOLVER_POOL_SIZE` threads, never the loop's shared
default executor, and a lookup that cannot get a pool slot within the timeout is refused rather than
queued. No real DNS: the blocking lookup is a fake that waits on a `threading.Event`."""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from collections.abc import Callable, Iterator

import pytest

from adminkit_mcp.probe import targets
from adminkit_mcp.probe.targets import classify_hosted_target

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
