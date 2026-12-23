"""Rate-limit settings that could never admit a request: a client limiter whose bucket holds
less than one token (rate < 1/s) hung every call forever, and invalid hosted settings answered
every request with a 429/500. `Settings.from_env` now refuses them at startup, naming the env
var, and the client limiter's burst is at least one token."""

from __future__ import annotations

import asyncio

import pytest

from adminkit_mcp.cli import main
from adminkit_mcp.client import AdminKitClient
from adminkit_mcp.config import Settings
from adminkit_mcp.ratelimit import RateLimiter


async def test_client_limiter_below_one_per_second_still_acquires() -> None:
    client = AdminKitClient.from_settings(Settings(rate_limit_per_second=0.5))
    try:
        limiter: RateLimiter = client._rate_limiter  # noqa: SLF001 -- the bucket under test
        await asyncio.wait_for(limiter.acquire(), timeout=1.0)
        # The next token arrives after 1 / 0.5 = 2 s, not never.
        assert 1.9 <= limiter.seconds_until_available() <= 2.1
    finally:
        await client.aclose()


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("ADMINKIT_MCP_RATE_LIMIT_PER_SECOND", "0"),
        ("ADMINKIT_MCP_RATE_LIMIT_PER_SECOND", "-1"),
        ("ADMINKIT_MCP_RATE_LIMIT_PER_SECOND", "nan"),
        ("ADMINKIT_MCP_RATE_LIMIT_PER_SECOND", "inf"),
        ("ADMINKIT_MCP_RATE_LIMIT_PER_SECOND", "fast"),
        ("ADMINKIT_MCP_HOSTED_RATE_LIMIT_PER_MINUTE", "0"),
        ("ADMINKIT_MCP_HOSTED_RATE_LIMIT_PER_MINUTE", "-5"),
        ("ADMINKIT_MCP_HOSTED_RATE_LIMIT_BURST", "0.5"),
        ("ADMINKIT_MCP_HOSTED_RATE_LIMIT_BURST", "0"),
        ("ADMINKIT_MCP_HOSTED_RATE_LIMIT_BURST", "nan"),
    ],
)
def test_invalid_rate_limit_env_is_a_startup_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=name):
        Settings.from_env()
    assert main([]) == 2
    assert name in capsys.readouterr().err


@pytest.mark.parametrize(
    ("name", "value", "attr", "expected"),
    [
        ("ADMINKIT_MCP_RATE_LIMIT_PER_SECOND", "0.5", "rate_limit_per_second", 0.5),
        ("ADMINKIT_MCP_HOSTED_RATE_LIMIT_PER_MINUTE", "1", "hosted_rate_limit_per_minute", 1.0),
        ("ADMINKIT_MCP_HOSTED_RATE_LIMIT_BURST", "1", "hosted_rate_limit_burst", 1.0),
    ],
)
def test_valid_rate_limit_env_edge_values_accepted(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str, attr: str, expected: float
) -> None:
    monkeypatch.setenv(name, value)
    assert getattr(Settings.from_env(), attr) == expected
