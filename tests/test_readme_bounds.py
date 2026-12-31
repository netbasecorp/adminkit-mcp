"""The numbers the README states for the byte caps, the hosted resolver pool and the rate-limit
bucket map are the ones in the code (mcp-bounds-r2)."""

from __future__ import annotations

import inspect
from pathlib import Path

from adminkit_mcp.bounds import MAX_RESPONSE_BYTES
from adminkit_mcp.probe import targets
from adminkit_mcp.probe.mcp_probe import ProbeLimits
from adminkit_mcp.ratelimit import PerClientRateLimiter

README = " ".join((Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8").split())


def test_readme_matches_bounds() -> None:
    assert MAX_RESPONSE_BYTES == 8 * 1024 * 1024
    assert "Response bodies are capped at 8 MiB as received" in README
    assert "`Accept-Encoding: identity`" in README

    limits = ProbeLimits()
    assert (limits.max_body_bytes, limits.max_sse_event_bytes, limits.max_sse_stream_bytes) == (
        1024 * 1024,
        512 * 1024,
        2 * 1024 * 1024,
    )
    assert "(1 MiB body, 512 KiB SSE event, 2 MiB SSE stream)" in README

    assert targets.RESOLVER_POOL_SIZE == 8 and targets.RESOLVER_PER_CLIENT_LIMIT == 2
    assert targets.RESOLVE_TIMEOUT_SECONDS == 3.0
    assert "share 8 resolver threads" in README
    assert "at most 2 lookups in flight" in README

    max_keys = inspect.signature(PerClientRateLimiter).parameters["max_keys"].default
    assert max_keys == 10_000
    assert "at most 10,000 client buckets" in README
    assert "can reset an idle throttled client" in README
    assert "nor flooding the bucket map resets" not in README


def test_flooding_the_bucket_map_does_reset_an_idle_client() -> None:
    """What the README now says, demonstrated: `max_keys` other keys evict an idle throttled
    client's bucket, and it comes back with a full burst."""
    limiter = PerClientRateLimiter(rate=1 / 3600, burst=1.0, max_keys=3)
    assert limiter.allow("victim") and not limiter.allow("victim")
    for key in ("a", "b"):
        limiter.allow(key)
    assert "victim" in limiter  # 2 other keys: still tracked, still throttled
    assert not limiter.allow("victim")
    for key in ("c", "d", "e"):
        limiter.allow(key)
    assert "victim" not in limiter
    assert limiter.allow("victim")  # fresh bucket
