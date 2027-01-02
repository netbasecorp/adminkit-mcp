"""Fair share of the Check API for the public hosted endpoint (plan row A14).

`mcp.adminkit.net` calls `api.adminkit.net` from one egress IP, so every hosted user shares one
upstream allowance: the platform's anonymous limit (20/min) or, with the opt-in service key
`ADMINKIT_MCP_HOSTED_API_KEY`, that key's plan limit. Without a local budget, one client within
its own inbound limit (30/min) could use all of it and everyone else would get raw upstream 429s.

`UpstreamBudget` meters every Check API call made in hosted mode with two token buckets:

- a global bucket (`ADMINKIT_MCP_HOSTED_UPSTREAM_PER_MINUTE`, default 18/min without a service
  key, just under the platform's anonymous 20/min; unlimited by default with a key), and
- a per-client share of half the global budget, keyed by the same client key as the inbound rate
  limit (`UPSTREAM_CLIENT`, set by `hosted.ClientRateLimitMiddleware`), so one client can never
  take more than half of it.

A call is admitted only when both buckets have a token (checked before either is taken).
Otherwise `HostedBusy` is raised before any request is sent; an upstream 429 in hosted mode is
turned into the same `HostedBusy` (`AdminKitClient.call_api`), and `server.py` renders it with
`hosted_busy_response`: a clear "hosted endpoint busy, retry in N s" tool error that points to
the local server or the caller's own API key, never a raw 429.
"""

from __future__ import annotations

import contextvars
import math
from typing import Literal

from adminkit_mcp.envelope import ToolResponse
from adminkit_mcp.ratelimit import PerClientRateLimiter, RateLimiter

# Default global budget without a service key: below the platform's anonymous 20/min per IP,
# leaving a little room for the operator's own health checks from the same egress IP.
DEFAULT_HOSTED_UPSTREAM_PER_MINUTE = 18.0

# The hosted client key (`hosted.client_rate_limit_key`) of the request being served; None
# outside a hosted HTTP request (then only the global bucket applies).
UPSTREAM_CLIENT: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "adminkit_mcp_upstream_client", default=None
)

BusyReason = Literal["global", "client", "upstream"]

LOCAL_SERVER_HINT = (
    "For your own capacity, run the local server (pip install adminkit-mcp) with your own "
    "AdminKit API key in ADMINKIT_API_KEY."
)


class HostedBusy(Exception):
    """The hosted endpoint will not (or could not) call the Check API for this tool call right
    now. `retry_after_seconds` is the wait (>= 1), or None when an upstream 429 named none.
    Deliberately not an `ApiUnavailable`/`httpx.HTTPStatusError`, so no tool mistakes it for a
    missing route (and falls back) or an API answer; `server.py` turns it into the busy
    envelope. Carries no request data, so it can never echo a key."""

    def __init__(self, reason: BusyReason, retry_after_seconds: int | None) -> None:
        self.reason: BusyReason = reason
        self.retry_after_seconds = retry_after_seconds
        super().__init__(self.message)

    @property
    def message(self) -> str:
        wait = "retry later" if self.retry_after_seconds is None else f"retry in {self.retry_after_seconds} s"
        if self.reason == "client":
            why = "this client has used its share of the endpoint's shared Check API budget"
        elif self.reason == "global":
            why = "its shared Check API budget is used up"
        else:
            why = "the AdminKit API is rate limiting it"
        return f"The public hosted AdminKit MCP endpoint is busy ({why}); {wait}."


def hosted_busy_response(tool: str, exc: HostedBusy, *, report_url: str | None = None) -> ToolResponse:
    seconds = exc.retry_after_seconds
    retry = "Wait a moment and retry" if seconds is None else f"Wait {seconds} s, then retry"
    return ToolResponse(
        tool=tool,
        status="error",
        result={
            "message": exc.message,
            "busy": True,
            "rate_limited": True,
            "retryable": True,
            "retry_after_seconds": seconds,
        },
        fix_hint=f"{retry}. {LOCAL_SERVER_HINT}",
        report_url=report_url,
    )


class UpstreamBudget:
    """Global + per-client token buckets for hosted-mode Check API calls (see module doc).
    `per_minute=None` means unlimited: nothing is metered, but the owning client still maps
    upstream 429s to `HostedBusy`. Each bucket holds one minute's worth of tokens (at least
    one), so the global bucket never admits more than `per_minute` calls in any minute plus
    its refill, staying inside an upstream bucket of the same or larger size."""

    def __init__(self, per_minute: float | None, *, max_clients: int = 10_000) -> None:
        if per_minute is not None and not (math.isfinite(per_minute) and per_minute > 0):
            raise ValueError("per_minute must be a positive finite number or None")
        self.per_minute = per_minute
        self._global: RateLimiter | None = None
        self._clients: PerClientRateLimiter | None = None
        if per_minute is not None:
            self._global = RateLimiter(rate=per_minute / 60.0, burst=max(1.0, per_minute))
            share = self.client_share_per_minute or per_minute
            self._clients = PerClientRateLimiter(
                rate=share / 60.0, burst=max(1.0, share), max_keys=max_clients
            )

    @property
    def client_share_per_minute(self) -> float | None:
        """Most one client may use: half the global budget (None when unlimited)."""
        return None if self.per_minute is None else self.per_minute / 2.0

    def take(self, client: str | None = None) -> None:
        """Takes one call from the global bucket and `client`'s share (defaults to the
        `UPSTREAM_CLIENT` of the current request), or raises `HostedBusy` taking nothing."""
        if self._global is None or self._clients is None:
            return
        key = client if client is not None else UPSTREAM_CLIENT.get()
        if key is not None:
            client_wait = self._clients.seconds_until_available(key)
            if client_wait > 0:
                raise HostedBusy("client", max(1, math.ceil(client_wait)))
        global_wait = self._global.seconds_until_available()
        if global_wait > 0:
            raise HostedBusy("global", max(1, math.ceil(global_wait)))
        self._global.try_acquire()
        if key is not None:
            self._clients.allow(key)


__all__ = [
    "DEFAULT_HOSTED_UPSTREAM_PER_MINUTE",
    "UPSTREAM_CLIENT",
    "HostedBusy",
    "UpstreamBudget",
    "hosted_busy_response",
]
