"""Hosted-HTTP-mode protections (plan row A14): `mcp.adminkit.net` is a public, anonymous,
read-only endpoint, so it needs guards that stdio/local use (an operator's own Claude
Desktop, CI) does not:

- per-client-IP rate limiting with a 429 response, since FastMCP's own `RateLimiter`
  (`ratelimit.py`) only throttles this server's *outbound* calls, not inbound callers;
- a refusal for any tool argument that names a private/loopback/link-local target, reusing
  the probe's address tables (`adminkit_mcp.probe.targets.classify_hosted_target`) — even
  though most tools only forward the target to the live Check API rather than contacting it
  directly, a public anonymous endpoint must never be usable to point *any* check at an
  internal network. The argument is normalised first (whitespace, trailing dots, scheme, port,
  path, IPv6 brackets) and the check fails closed: an argument that does not parse to a host
  unambiguously (userinfo "@", a backslash, inner whitespace), a reverse-DNS name under a
  private prefix, or (for tools that connect to the target) a name that does not resolve, is
  refused too. Only the normalised host (or URL rebuilt from its parsed parts) is forwarded,
  never the raw argument, so the Check API cannot read a different host out of it;
- a client IP taken from `CF-Connecting-IP` / `X-Forwarded-For` only when the TCP peer is a
  configured trusted proxy (`ADMINKIT_MCP_TRUSTED_PROXIES`, see `client_ip.py`): behind
  cloudflared + Docker's port publish every caller's peer is the bridge gateway, which would
  otherwise put the whole internet in one bucket;
- rate-limit keys that group an IPv6 client by its /64, since one subscriber usually holds a
  whole /64 and could otherwise rotate source addresses to dodge the limit;
- a DNS-rebinding Host allow-list for the public name (`hosted_transport_security`): FastMCP
  auto-enables a loopback-only allow-list whenever its `host` is 127.0.0.1 (its default), which
  would answer 421 to `Host: mcp.adminkit.net`, so hosted mode replaces it explicitly;
- statelessness and the request-body size cap, both set on the FastMCP `Settings` object
  the SDK already understands (`stateless_http`, `max_request_body_size`) rather than
  reimplemented here.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from adminkit_mcp.bounds import MAX_NAME_LENGTH, MAX_URL_LENGTH, describe, target_length_problem
from adminkit_mcp.client_ip import ClientIpPolicy
from adminkit_mcp.config import Settings
from adminkit_mcp.envelope import ToolResponse
from adminkit_mcp.probe.targets import (
    RESOLVE_TIMEOUT_SECONDS,
    RESOLVER_CLIENT,
    RESOLVER_PER_CLIENT_LIMIT,
    classify_hosted_target,
    normalize_target_url,
)
from adminkit_mcp.ratelimit import PerClientRateLimiter
from adminkit_mcp.upstream import UPSTREAM_CLIENT


async def vet_hosted_target(
    tool: str,
    host_or_url: str,
    *,
    report_url: str | None,
    is_url: bool = False,
    require_resolvable: bool = True,
) -> tuple[ToolResponse | None, str]:
    """`refuse_private_target`, plus the value to forward when the call may proceed: the
    normalised host, or with `is_url` the URL rebuilt from its parsed parts around that host.
    Hosted tools forward this instead of the raw argument. The value is "" when refused."""
    refused, host = await _refusal(
        tool, host_or_url, report_url=report_url, require_resolvable=require_resolvable, is_url=is_url
    )
    if refused is not None or host is None:
        return refused, ""
    if is_url:
        url = normalize_target_url(host_or_url)
        if url is None:  # e.g. a bare IPv6 literal: a host, but no URL to rebuild
            return _skipped(tool, _invalid_message(host_or_url), report_url), ""
        return None, url
    return None, host


async def refuse_private_target(
    tool: str,
    host_or_url: str,
    *,
    report_url: str | None,
    is_url: bool = False,
    require_resolvable: bool = True,
) -> ToolResponse | None:
    """Returns a `ToolResponse` refusing the call if `host_or_url` names a private/loopback/
    link-local host (or does not parse to a host at all), otherwise `None` so the caller
    proceeds normally. Bare hosts, `host:port`, `[v6]:port`, trailing-dot names and URLs are
    all reduced to their host first (`is_url` is kept for callers that pass a URL; the same
    normalisation handles both). `require_resolvable=False` is for DNS-only tools
    (`dns_lookup`, `check_mail_auth`): the Check API only queries DNS for those and never
    connects to the name, and record-only owner names (`_dmarc.`, SRV, TXT) legitimately have
    no address, so an unresolvable name is let through there; tools that connect to the
    target refuse it."""
    # Normalisation strips the scheme/path whether or not the caller says URL; `is_url` only
    # picks the length limit (a URL may be longer than a host name).
    refused, _host = await _refusal(
        tool, host_or_url, report_url=report_url, require_resolvable=require_resolvable, is_url=is_url
    )
    return refused


def _invalid_message(host_or_url: str) -> str:
    return (
        f"The public hosted endpoint refuses target {describe(host_or_url.strip())}: it is not a "
        "valid hostname, IP address or URL."
    )


def _skipped(tool: str, message: str, report_url: str | None) -> ToolResponse:
    return ToolResponse(
        tool=tool,
        status="skipped",
        result={
            "message": f"{message} Run `adminkit-mcp` locally (pip install adminkit-mcp) to check "
            "your own network."
        },
        report_url=report_url,
    )


def _busy(tool: str, host: str | None, report_url: str | None) -> ToolResponse:
    return ToolResponse(
        tool=tool,
        status="error",
        result={
            "message": f"The public hosted endpoint did not check {describe(host)} yet: it is already "
            f"resolving {RESOLVER_PER_CLIENT_LIMIT} other names for this client.",
            "retryable": True,
        },
        fix_hint=f"Retry in a few seconds (each lookup takes at most {RESOLVE_TIMEOUT_SECONDS:g} s), "
        "or wait for your other calls to finish.",
        report_url=report_url,
    )


async def _refusal(
    tool: str, host_or_url: str, *, report_url: str | None, require_resolvable: bool, is_url: bool
) -> tuple[ToolResponse | None, str | None]:
    # Length first: an overlong argument is refused before any parsing or DNS lookup, and the
    # refusal never repeats it.
    limit = MAX_URL_LENGTH if is_url else MAX_NAME_LENGTH
    too_long = target_length_problem("target", host_or_url, max_length=limit)
    if too_long is not None:
        return ToolResponse(
            tool=tool, status="error", result={"message": too_long}, report_url=report_url
        ), None
    verdict, host = await classify_hosted_target(host_or_url)
    if verdict == "busy":
        # Refused whatever `require_resolvable` says: the name was never vetted, so letting it
        # through would skip the private-address check (fail closed, but say it is retryable).
        return _busy(tool, host, report_url), host
    if verdict == "public" or (verdict == "unresolvable" and not require_resolvable):
        return None, host
    if verdict == "private":
        message = f"The public hosted endpoint refuses to target private/loopback host {describe(host)}."
    elif verdict == "unresolvable":
        message = (
            f"The public hosted endpoint refuses to target {describe(host)}: it does not resolve to any "
            "address, so it cannot be verified as public."
        )
    else:
        message = _invalid_message(host_or_url)
    return _skipped(tool, message, report_url), host


def client_rate_limit_key(client_ip: str) -> str:
    """Rate-limit key for a client address: an IPv4 address (or IPv4-mapped IPv6 address)
    is keyed by its own /32 address; any other IPv6 address by its /64 network, since one
    subscriber normally gets a whole /64 and could otherwise rotate through 2**64 source
    addresses to get a fresh bucket each time. Non-IP values are used as-is."""
    try:
        ip = ipaddress.ip_address(client_ip.split("%", 1)[0])
    except ValueError:
        return client_ip
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ipaddress.IPv6Network((ip, 64), strict=False))
    return str(ip)


def scope_client_ip(scope: Scope, policy: ClientIpPolicy) -> str:
    """The request's client IP under `policy`: the TCP peer, or (only when that peer is a
    trusted proxy) the address it forwarded in `CF-Connecting-IP` / `X-Forwarded-For`."""
    client = scope.get("client")
    peer = client[0] if client else None
    cf_connecting_ip: str | None = None
    forwarded_for: list[str] = []
    for name, value in scope.get("headers", ()):
        if name == b"cf-connecting-ip" and cf_connecting_ip is None:
            cf_connecting_ip = value.decode("latin-1")
        elif name == b"x-forwarded-for":
            forwarded_for.append(value.decode("latin-1"))
    return policy.resolve(peer, cf_connecting_ip, forwarded_for)


class ClientRateLimitMiddleware:
    """Raw ASGI middleware: answers 429 once a client (IPv4 address / IPv6 /64, see
    `client_rate_limit_key`) exceeds `limiter`'s budget (with a
    `Retry-After` header in whole seconds, >= 1, from that client's token bucket), without
    touching the request body (so it never interferes with the size-cap middleware the MCP
    SDK already wires in via `max_request_body_size`). The client is identified by
    `scope_client_ip` under `policy` (default: the TCP peer, no forwarding header trusted).
    The same key is set in `RESOLVER_CLIENT` for the rest of the request, so the hosted target
    guard can cap how many DNS lookups one client holds in the shared resolver pool, and in
    `UPSTREAM_CLIENT`, so one client only gets its share of the shared Check API budget
    (`upstream.UpstreamBudget`)."""

    def __init__(
        self, app: ASGIApp, limiter: PerClientRateLimiter, policy: ClientIpPolicy | None = None
    ) -> None:
        self._app = app
        self._limiter = limiter
        self._policy = policy or ClientIpPolicy()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        client_key = client_rate_limit_key(scope_client_ip(scope, self._policy))
        if not self._limiter.allow(client_key):
            retry_after = self._limiter.retry_after(client_key)
            response = JSONResponse(
                {
                    "error": "rate_limited",
                    "detail": "Too many requests from this client; slow down.",
                    "retry_after_seconds": retry_after,
                },
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )
            await response(scope, receive, send)
            return
        token = RESOLVER_CLIENT.set(client_key)
        upstream_token = UPSTREAM_CLIENT.set(client_key)
        try:
            await self._app(scope, receive, send)
        finally:
            UPSTREAM_CLIENT.reset(upstream_token)
            RESOLVER_CLIENT.reset(token)


def hosted_transport_security(allowed_hosts: tuple[str, ...]) -> TransportSecuritySettings:
    """DNS-rebinding settings for the public endpoint: only `allowed_hosts` may appear in the
    Host header (421 otherwise), and a browser Origin must be http(s):// one of them (403
    otherwise). The single entry `*` disables the check, for deployments behind a proxy that
    rewrites Host. The endpoint is anonymous, stateless and read-only, so there is no session or
    credential a rebinding page could ride; the allow-list just keeps it answering only under
    names the operator chose."""
    if allowed_hosts == ("*",):
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)
    origins = [f"{scheme}://{host}" for host in allowed_hosts for scheme in ("http", "https")]
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(allowed_hosts),
        allowed_origins=origins,
    )


def build_hosted_http_app(mcp: FastMCP[Any], *, settings: Settings) -> ASGIApp:
    """Returns the ASGI app to serve for `--http` (plan row A14): the FastMCP streamable-HTTP
    app, forced stateless and body-size-capped, answering only the allowed Host names, wrapped
    in per-client-IP rate limiting."""
    mcp.settings.stateless_http = True
    mcp.settings.max_request_body_size = settings.hosted_max_body_bytes
    # `Settings.transport_security` exists (and is read by `streamable_http_app()`) in every
    # SDK release this package allows (`mcp>=1.29,<2`), so assigning it here replaces the
    # loopback-only list FastMCP's constructor installed for its default host 127.0.0.1.
    mcp.settings.transport_security = hosted_transport_security(settings.hosted_allowed_hosts)

    app: Starlette = mcp.streamable_http_app()
    limiter = PerClientRateLimiter(
        rate=settings.hosted_rate_limit_per_minute / 60.0,
        burst=settings.hosted_rate_limit_burst,
    )
    return ClientRateLimitMiddleware(app, limiter, ClientIpPolicy(settings.hosted_trusted_proxies))


__all__ = [
    "build_hosted_http_app",
    "client_rate_limit_key",
    "hosted_transport_security",
    "refuse_private_target",
    "scope_client_ip",
    "vet_hosted_target",
]
