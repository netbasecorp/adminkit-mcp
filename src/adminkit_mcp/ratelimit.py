"""A tiny token bucket, used both to rate-limit every outbound call this server makes
(`acquire`, waits its turn) and to rate-limit inbound hosted-HTTP requests per client IP
(`try_acquire`, never waits — a public endpoint must answer 429 immediately, not queue
strangers' requests)."""

from __future__ import annotations

import asyncio
import math
import time
from collections import OrderedDict


class RateLimiter:
    """Limits callers to `rate` acquisitions per second, with a burst of `burst` tokens."""

    def __init__(self, rate: float, burst: float | None = None) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        self._rate = rate
        self._capacity = burst if burst is not None else max(1.0, rate)
        self._tokens = self._capacity
        self._updated_at = time.monotonic()
        self._lock = asyncio.Lock()

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self._updated_at
        self._updated_at = now
        self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)

    async def acquire(self) -> None:
        while True:
            async with self._lock:
                self._refill()
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                wait_for = (1.0 - self._tokens) / self._rate
            await asyncio.sleep(wait_for)

    def try_acquire(self) -> bool:
        """Non-blocking: takes a token and returns True if one is available right now,
        otherwise returns False immediately without consuming one or waiting. Safe to call
        without the asyncio lock: single-threaded cooperative code never context-switches
        between `_refill()` and the token check below."""
        self._refill()
        if self._tokens >= 1.0:
            self._tokens -= 1.0
            return True
        return False

    def seconds_until_available(self) -> float:
        """Seconds until one token is available (0.0 if one is available now). Read-only:
        consumes nothing."""
        self._refill()
        if self._tokens >= 1.0:
            return 0.0
        return (1.0 - self._tokens) / self._rate


class PerClientRateLimiter:
    """One independent `RateLimiter` token bucket per key (typically a client IP), so a
    public hosted endpoint throttles each caller separately instead of sharing one global
    budget a single noisy client could exhaust for everyone else.

    `max_keys` bounds memory on a long-running hosted process: buckets live in an LRU
    `OrderedDict`, and once it holds `max_keys` buckets a new key evicts only the
    least-recently-used one. Every `allow` call (allowed or refused) marks its key as
    recently used, and the key being served is never the one evicted. That is not a hard
    guarantee: a bucket is dropped once `max_keys` other keys have arrived since its last
    request, and the client then starts again with a full burst, so a flood of distinct keys can
    reset an idle throttled client."""

    def __init__(self, rate: float, burst: float | None = None, *, max_keys: int = 10_000) -> None:
        if max_keys <= 0:
            raise ValueError("max_keys must be positive")
        self._rate = rate
        self._burst = burst
        self._max_keys = max_keys
        # Ordered least- to most-recently used.
        self._buckets: OrderedDict[str, RateLimiter] = OrderedDict()

    def __len__(self) -> int:
        return len(self._buckets)

    def __contains__(self, key: object) -> bool:
        return key in self._buckets

    def _bucket(self, key: str) -> RateLimiter:
        """`key`'s bucket, marked most recently used (created, evicting the LRU one, if new)."""
        bucket = self._buckets.get(key)
        if bucket is not None:
            self._buckets.move_to_end(key)
        else:
            while len(self._buckets) >= self._max_keys:
                self._buckets.popitem(last=False)
            bucket = RateLimiter(self._rate, self._burst)
            self._buckets[key] = bucket
        return bucket

    def allow(self, key: str) -> bool:
        return self._bucket(key).try_acquire()

    def seconds_until_available(self, key: str) -> float:
        """Seconds until `key` may take a token (0.0 = now), without consuming one, so a caller
        that must pass two limiters can check both before taking from either."""
        return self._bucket(key).seconds_until_available()

    def retry_after(self, key: str) -> int:
        """Whole seconds (>= 1) until `key` may send another request, for an HTTP `Retry-After`
        header on the 429 `allow` just answered. Rounded up so a client that waits exactly this
        long is not refused again; an unknown key (bucket evicted meanwhile) gets the minimum 1."""
        bucket = self._buckets.get(key)
        wait = bucket.seconds_until_available() if bucket is not None else 0.0
        return max(1, math.ceil(wait))
