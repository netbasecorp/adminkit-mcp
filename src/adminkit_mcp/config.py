"""Environment configuration. No secrets are ever logged (AGENTS.md)."""

from __future__ import annotations

import ipaddress
import math
import os
from dataclasses import dataclass, replace
from urllib.parse import urlsplit

from adminkit_mcp.client_ip import IPNetwork, parse_trusted_proxies

DEFAULT_API_BASE = "https://api.adminkit.net"
DEFAULT_SITE_BASE = "https://adminkit.net"
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_RATE_LIMIT_PER_SECOND = 5.0
# Plan row A14: the public hosted endpoint throttles each client IP to this many requests
# per minute (with a short burst), separately from `rate_limit_per_second` above (which
# limits this server's own outbound calls to the Check API, not inbound callers).
DEFAULT_HOSTED_RATE_LIMIT_PER_MINUTE = 30.0
DEFAULT_HOSTED_RATE_LIMIT_BURST = 5.0
# Hosted tool calls are small JSON-RPC requests (a domain, an IP, a URL) -- far below the MCP
# SDK's own 4 MiB default -- so a public anonymous endpoint caps the request body much lower.
DEFAULT_HOSTED_MAX_BODY_BYTES = 64 * 1024
# Host headers the hosted endpoint answers (DNS-rebinding allow-list, see
# `hosted.hosted_transport_security`): the public name, plus loopback for health checks on the
# box itself. `host:*` matches that host with any explicit port. Override with a
# comma-separated ADMINKIT_MCP_ALLOWED_HOSTS; the single value `*` turns the check off.
DEFAULT_HOSTED_ALLOWED_HOSTS: tuple[str, ...] = (
    "mcp.adminkit.net",
    "mcp.adminkit.net:*",
    "127.0.0.1:*",
    "localhost:*",
    "[::1]:*",
)


@dataclass(frozen=True)
class Settings:
    api_base: str = DEFAULT_API_BASE
    site_base: str = DEFAULT_SITE_BASE
    api_key: str | None = None
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    rate_limit_per_second: float = DEFAULT_RATE_LIMIT_PER_SECOND
    allow_private_targets: bool = False
    # True only when serving `--http` (plan row A14): a public, anonymous endpoint, so tools
    # that take a target refuse private/loopback ones unconditionally and never forward an
    # API key, regardless of what the host environment or a caller's tool argument asks for.
    hosted_http: bool = False
    hosted_rate_limit_per_minute: float = DEFAULT_HOSTED_RATE_LIMIT_PER_MINUTE
    hosted_rate_limit_burst: float = DEFAULT_HOSTED_RATE_LIMIT_BURST
    hosted_max_body_bytes: int = DEFAULT_HOSTED_MAX_BODY_BYTES
    hosted_allowed_hosts: tuple[str, ...] = DEFAULT_HOSTED_ALLOWED_HOSTS
    # TCP peers whose CF-Connecting-IP / X-Forwarded-For are believed when keying the hosted
    # rate limit (`client_ip.ClientIpPolicy`); from the comma-separated CIDR list
    # ADMINKIT_MCP_TRUSTED_PROXIES. Empty (the default) = trust no proxy, key on the peer.
    hosted_trusted_proxies: tuple[IPNetwork, ...] = ()

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            api_base=_env_base_url("ADMINKIT_API_BASE", DEFAULT_API_BASE),
            site_base=_env_base_url("ADMINKIT_SITE_BASE", DEFAULT_SITE_BASE),
            api_key=os.environ.get("ADMINKIT_API_KEY") or None,
            timeout_seconds=_env_float("ADMINKIT_MCP_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS, minimum=0.0),
            rate_limit_per_second=_env_float(
                "ADMINKIT_MCP_RATE_LIMIT_PER_SECOND", DEFAULT_RATE_LIMIT_PER_SECOND, minimum=0.0
            ),
            allow_private_targets=os.environ.get("ADMINKIT_MCP_ALLOW_PRIVATE", "").lower()
            in ("1", "true", "yes"),
            hosted_rate_limit_per_minute=_env_float(
                "ADMINKIT_MCP_HOSTED_RATE_LIMIT_PER_MINUTE", DEFAULT_HOSTED_RATE_LIMIT_PER_MINUTE, minimum=0.0
            ),
            hosted_rate_limit_burst=_env_float(
                "ADMINKIT_MCP_HOSTED_RATE_LIMIT_BURST",
                DEFAULT_HOSTED_RATE_LIMIT_BURST,
                minimum=1.0,
                inclusive=True,
            ),
            hosted_max_body_bytes=_env_int(
                "ADMINKIT_MCP_HOSTED_MAX_BODY_BYTES", DEFAULT_HOSTED_MAX_BODY_BYTES, minimum=1
            ),
            hosted_allowed_hosts=_parse_host_list(os.environ.get("ADMINKIT_MCP_ALLOWED_HOSTS", "")),
            hosted_trusted_proxies=parse_trusted_proxies(os.environ.get("ADMINKIT_MCP_TRUSTED_PROXIES", "")),
        )


def _env_float(name: str, default: float, *, minimum: float, inclusive: bool = False) -> float:
    """A finite float from env var `name` (or `default` when unset/blank) that is above `minimum`
    (or at least `minimum` when `inclusive`). Anything else raises `ValueError` naming the
    variable, so a rate limit that could never admit a request (a 0/negative rate, a burst
    under one token) stops the server at startup instead of hanging or refusing every call."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    bound = f">= {minimum:g}" if inclusive else f"> {minimum:g}"
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{name} must be a number {bound}, got {raw!r}") from None
    if not math.isfinite(value) or value < minimum or (value == minimum and not inclusive):
        raise ValueError(f"{name} must be a finite number {bound}, got {raw!r}")
    return value


def _is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _env_base_url(name: str, default: str) -> str:
    """A base URL from env var `name` (or `default` when unset/blank), trailing `/` stripped.

    It must be `https://host[:port][/path]`, or `http://` only for a loopback host (localhost,
    127.0.0.0/8, ::1: a local stack in development), with no userinfo, query or fragment, so the
    `X-API-Key` header can never travel in clear text to a remote host. Anything else raises
    `ValueError` naming the variable; the value itself is not repeated (it may carry
    credentials in its userinfo)."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    rule = (
        "must be an https:// URL (http:// only for localhost/127.0.0.1/[::1]) "
        "without userinfo, query or fragment"
    )
    try:
        parts = urlsplit(raw)
        port_ok = parts.port is None or parts.port > 0
    except ValueError:
        raise ValueError(f"{name} {rule}; the value set does not parse as a URL") from None
    host = (parts.hostname or "").lower()
    if (
        not host
        or not port_ok
        or "@" in parts.netloc
        or parts.query
        or parts.fragment
        or "?" in raw
        or "#" in raw
        or parts.scheme not in ("https", "http")
        or (parts.scheme == "http" and not _is_loopback_host(host))
    ):
        raise ValueError(f"{name} {rule}.")
    return raw.rstrip("/")


def _env_int(name: str, default: int, *, minimum: int) -> int:
    """An integer from env var `name` (or `default` when unset/blank) that is at least `minimum`.
    Anything else raises `ValueError` naming the variable, so a 0/negative request-body cap
    stops the server at startup instead of rejecting every request."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name} must be an integer >= {minimum}, got {raw!r}") from None
    if value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}, got {raw!r}")
    return value


def _parse_host_list(raw: str) -> tuple[str, ...]:
    """Comma-separated Host header values; blank (or unset) means the default list."""
    hosts = tuple(part.strip() for part in raw.split(",") if part.strip())
    return hosts or DEFAULT_HOSTED_ALLOWED_HOSTS


def for_hosted_http(settings: Settings) -> Settings:
    """Settings adjusted for the public, anonymous hosted HTTP endpoint (plan row A14):
    never forwards whatever `ADMINKIT_API_KEY` the host environment happens to have set for
    other uses on the same box, and flips on the hosted-mode guards in `server.py`/`hosted.py`
    (private-target refusal, per-client rate limit, request-size cap)."""
    return replace(settings, api_key=None, hosted_http=True)
