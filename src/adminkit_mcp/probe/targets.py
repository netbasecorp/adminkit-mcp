"""Refuses to probe private/loopback targets unless explicitly allowed (CI use only).

Active probing is only safe against targets the caller actually controls (spec section 8
rule 1). A public MCP tool has no ownership-verification step, so the floor is: never
touch a private network from a server a stranger can invoke, unless the operator opted
in (`--allow-private` / `ADMINKIT_MCP_ALLOW_PRIVATE=1`), which is meant for CI runners
scanning their own localhost test fixture.

A name is refused when ANY address it resolves to is not globally routable. The probe's own
HTTP client additionally uses `PinnedNetworkBackend`, which re-runs the same check for every TCP
connection and connects to the address it just vetted, so a second (rebound) DNS answer cannot
steer the socket to a private address between the check and the connect.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import ipaddress
import re
import socket
import weakref
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Literal
from urllib.parse import SplitResult, urlsplit, urlunsplit

import httpcore
import httpx

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class PrivateTargetError(Exception):
    """Raised when a target resolves to a private/loopback/link-local address."""


# Range tables and `_is_public_address` mirror the logic of `is_public_address` in the
# proprietary control plane (platform/adminkit/check/netguard.py, Netbase JSC). Copied, not
# imported: this package is MIT-licensed and ships independently of `platform/`.
_BLOCKED_V4 = tuple(
    ipaddress.IPv4Network(n)
    for n in (
        "0.0.0.0/8",  # "this network"
        "10.0.0.0/8",  # RFC 1918
        "100.64.0.0/10",  # RFC 6598 shared address space (CGNAT), incl. 100.100.100.200 metadata
        "127.0.0.0/8",  # loopback
        "169.254.0.0/16",  # link-local, incl. cloud metadata 169.254.169.254
        "172.16.0.0/12",  # RFC 1918
        "192.0.0.0/24",  # IETF protocol assignments
        "192.0.2.0/24",  # TEST-NET-1
        "192.88.99.0/24",  # deprecated 6to4 relay anycast
        "192.168.0.0/16",  # RFC 1918
        "198.18.0.0/15",  # benchmarking
        "198.51.100.0/24",  # TEST-NET-2
        "203.0.113.0/24",  # TEST-NET-3
        "224.0.0.0/4",  # multicast
        "240.0.0.0/4",  # reserved, incl. limited broadcast
    )
)
_BLOCKED_V6 = tuple(
    ipaddress.IPv6Network(n)
    for n in (
        "::/96",  # unspecified, loopback, deprecated IPv4-compatible
        "64:ff9b:1::/48",  # local-use NAT64
        "100::/64",  # discard-only
        "2001::/23",  # IETF protocol assignments, incl. Teredo
        "2001:db8::/32",  # documentation
        "2002::/16",  # 6to4 (embeds an arbitrary IPv4 address)
        "3fff::/20",  # documentation
        "fc00::/7",  # unique local
        "fe80::/10",  # link-local
        "fec0::/10",  # deprecated site-local
        "ff00::/8",  # multicast
    )
)
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_LOCAL_NAMES = ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback")


def _is_public_address(ip: IPAddress) -> bool:
    """True only for a globally routable unicast address; IPv4-mapped and NAT64 forms are
    judged by the IPv4 address they embed."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_public_address(ip.ipv4_mapped)
        if ip in _NAT64_WELL_KNOWN:
            return _is_public_address(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        if ip.is_site_local or any(ip in net for net in _BLOCKED_V6):
            return False
    elif any(ip in net for net in _BLOCKED_V4):
        return False
    return ip.is_global and not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _is_private_ip(ip: IPAddress) -> bool:
    return not _is_public_address(ip)


def _parse_ip(host: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
    except ValueError:
        return None


# Upper bound on one hosted-target lookup, waiting for a resolver slot included. Past this the name
# is treated as unresolvable (OSError), which hosted callers refuse. The timeout frees the caller
# only: a blocking getaddrinfo cannot be interrupted, so its thread stays busy until the system
# resolver gives up (its full retry schedule against a stalling authoritative server).
RESOLVE_TIMEOUT_SECONDS = 3.0

# Lookups therefore run on a small dedicated pool, never on the loop's shared default executor:
# names under a zone whose nameserver never answers can tie up at most these threads, and nothing
# else using the default executor stalls behind them. A slot is held until the blocking call
# really returns (not until the caller times out), and a lookup that cannot get a slot within the
# timeout is refused instead of queueing behind stalled ones.
RESOLVER_POOL_SIZE = 8
_RESOLVER_POOL = ThreadPoolExecutor(max_workers=RESOLVER_POOL_SIZE, thread_name_prefix="adminkit-resolve")
_resolver_slots: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    weakref.WeakKeyDictionary()
)

# The pool is shared by every hosted caller, so one client sending names under a zone that never
# answers could otherwise hold all of it and make every other caller's names "unresolvable".
# Each client (the hosted rate-limit key, set per request in `RESOLVER_CLIENT` by the hosted
# middleware) may therefore have at most this many lookups in flight, counted like the global
# slots: from the moment it asks until the blocking call really returns. One more is refused at
# once with `ResolverBusyError`, never queued. Outside hosted mode the key is None: no
# per-client cap, only the global one.
RESOLVER_PER_CLIENT_LIMIT = 2
RESOLVER_CLIENT: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "adminkit_resolver_client", default=None
)
_client_lookups: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, int]] = (
    weakref.WeakKeyDictionary()
)


class ResolverBusyError(OSError):
    """This client already has `RESOLVER_PER_CLIENT_LIMIT` lookups in flight; retry later.
    An `OSError` like every other lookup failure, so callers that only know "unresolvable" still
    fail closed; hosted classification reports it as its own, retryable verdict."""


def _system_getaddrinfo(host: str, port: None) -> list[Any]:
    """The blocking lookup run on `_RESOLVER_POOL` (looked up at call time, so tests can fake it)."""
    return socket.getaddrinfo(host, port)


def _slots(loop: asyncio.AbstractEventLoop) -> asyncio.Semaphore:
    # asyncio primitives bind to one loop; the pool is process-wide, the semaphore per loop.
    slots = _resolver_slots.get(loop)
    if slots is None:
        slots = _resolver_slots[loop] = asyncio.Semaphore(RESOLVER_POOL_SIZE)
    return slots


def _take_client_slot(loop: asyncio.AbstractEventLoop, host: str) -> Callable[[], None]:
    """Counts one lookup for the current `RESOLVER_CLIENT` (refusing it over the per-client cap)
    and returns the matching release; a no-op pair when there is no client key."""
    key = RESOLVER_CLIENT.get()
    if key is None:
        return lambda: None
    counts = _client_lookups.get(loop)
    if counts is None:
        counts = _client_lookups[loop] = {}
    if counts.get(key, 0) >= RESOLVER_PER_CLIENT_LIMIT:
        raise ResolverBusyError(
            f"not resolving {host!r}: this client already has {RESOLVER_PER_CLIENT_LIMIT} lookups in flight"
        )
    counts[key] = counts.get(key, 0) + 1

    def release() -> None:
        left = counts.get(key, 0) - 1
        if left > 0:
            counts[key] = left
        else:
            counts.pop(key, None)

    return release


def _release_when_done(
    loop: asyncio.AbstractEventLoop, slots: asyncio.Semaphore, release_client: Callable[[], None]
) -> Callable[[Any], None]:
    def release_both() -> None:
        slots.release()
        release_client()

    def release(_future: Any) -> None:
        with contextlib.suppress(RuntimeError):  # the loop closed while the lookup still blocked
            loop.call_soon_threadsafe(release_both)

    return release


async def _resolve(host: str) -> list[str]:
    loop = asyncio.get_running_loop()
    slots = _slots(loop)
    release_client = _take_client_slot(loop, host)
    submitted = False
    try:
        async with asyncio.timeout(RESOLVE_TIMEOUT_SECONDS):
            await slots.acquire()
            try:
                job = _RESOLVER_POOL.submit(_system_getaddrinfo, host, None)
            except BaseException:
                slots.release()
                raise
            submitted = True
            job.add_done_callback(_release_when_done(loop, slots, release_client))
            infos = await asyncio.wrap_future(job)
    except UnicodeError as exc:
        # The IDNA codec getaddrinfo encodes `host` with rejects empty or over-long labels
        # ("a..b") before any lookup; that is an unresolvable name, like any other OSError.
        raise OSError(f"invalid hostname {host!r}: {exc}") from exc
    except TimeoutError as exc:
        raise OSError(f"resolving {host!r} timed out after {RESOLVE_TIMEOUT_SECONDS:g} s") from exc
    finally:
        if not submitted:  # never reached the pool: nothing else will release the client's slot
            release_client()
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


async def resolve_host_is_private(host: str) -> bool:
    """True if `host` is a private/loopback literal, or ANY address it resolves to is non-public."""
    if host.lower().rstrip(".") in _LOCAL_NAMES:
        return True
    ip = _parse_ip(host)
    if ip is not None:
        return _is_private_ip(ip)
    try:
        addresses = await _resolve(host)
    except OSError:
        # Unresolvable hosts are rejected later by the HTTP call itself; do not block here.
        return False
    return any(_is_private_ip(ipaddress.ip_address(addr.split("%", 1)[0])) for addr in addresses)


# One DNS label: letters, digits, hyphen, and underscore (SRV/TLSA/_dmarc owner names).
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
# A last label that is all digits or hex-prefixed is an inet_aton shorthand ("127.1",
# "0x7f.1", "2130706433"), never a real TLD, and resolvers would turn it into an address.
_NUMERIC_LABEL_RE = re.compile(r"^(?:\d+|0x[0-9a-f]*)$")

HostedTargetVerdict = Literal["public", "private", "invalid", "unresolvable", "busy"]


# Characters allowed in the authority (host[:port]) of a hosted target: DNS label characters,
# IPv6 brackets and colons. Anything else ("@" userinfo, "\\", "%", whitespace) is where URL
# parsers disagree: urlsplit reads "//127.0.0.1\\@example.com" as host example.com, a WHATWG
# parser (which treats "\\" as "/") as host 127.0.0.1.
_AUTHORITY_RE = re.compile(r"^[A-Za-z0-9._\-\[\]:]+$")
# Never valid anywhere in a hosted target argument, path and query included.
_FORBIDDEN_TARGET_CHARS = frozenset("\\@")


def _split_target(value: str) -> tuple[SplitResult, str] | None:
    """Parses a host / host:port / URL argument, returning the split parts and the normalised
    host, or `None` when the argument is malformed or ambiguous: whitespace or control
    characters inside it, a backslash or "@" anywhere, or an authority with characters outside
    host[:port]."""
    text = value.strip()
    if not text:
        return None
    # urlsplit silently deletes tab/CR/LF anywhere in the input ("a\n.example.com" would
    # come back as "a.example.com"); a host argument containing them is malformed, not a host.
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        return None
    if any(ch in _FORBIDDEN_TARGET_CHARS for ch in text):
        return None
    try:
        parts = urlsplit(text if "://" in text else "//" + text)
        host = parts.hostname
        parts.port  # noqa: B018 -- raises ValueError on a malformed port
    except ValueError:
        return None
    if not host or not _AUTHORITY_RE.fullmatch(parts.netloc):
        return None
    host = host.rstrip(".")
    ip = _parse_ip(host)
    if ip is not None:
        return parts, str(ip)
    labels = host.split(".")
    if len(host) > 253 or not all(_LABEL_RE.fullmatch(label) for label in labels):
        return None
    if _NUMERIC_LABEL_RE.fullmatch(labels[-1]):
        return None
    return parts, host


def normalize_target_host(value: str) -> str | None:
    """Reduces a user-supplied host/URL argument to the bare host it names, or `None` if it
    does not name one unambiguously: strips surrounding whitespace, any `scheme://`, port,
    path, query, IPv6 brackets, trailing dots, and lowercases. Userinfo ("@"), backslashes and
    inner whitespace make the argument invalid rather than being stripped, since other URL
    parsers read a different host out of them. IP literals come back in canonical form
    (`ipaddress` string), hostnames only if every label is syntactically valid."""
    ip = _parse_ip(value.strip().rstrip("."))
    if ip is not None and "%" not in value:
        return str(ip)
    split = _split_target(value)
    return split[1] if split else None


def normalize_target_url(value: str) -> str | None:
    """`value` rebuilt from its parsed parts with the normalised host (what hosted mode
    forwards for URL arguments instead of the raw string), or `None` if `normalize_target_host`
    would reject it. A bare host / host:port argument comes back without a scheme."""
    split = _split_target(value)
    if split is None:
        return None
    parts, host = split
    netloc = f"[{host}]" if ":" in host else host
    if parts.port is not None:
        netloc = f"{netloc}:{parts.port}"
    if not parts.scheme:
        return urlunsplit(("", netloc, parts.path, parts.query, parts.fragment)).removeprefix("//")
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


_IN_ADDR_ARPA = "in-addr.arpa"
_IP6_ARPA = "ip6.arpa"
_OCTET_RE = re.compile(r"^(?:0|[1-9][0-9]{0,2})$")
_NIBBLE_RE = re.compile(r"^[0-9a-f]$")
# Prefixes a partial ip6.arpa name may not cover, beyond `_BLOCKED_V6`: the IPv4-mapped and
# NAT64 ranges embed an IPv4 address, which a prefix alone cannot vet.
_EMBEDDING_V6 = (ipaddress.IPv6Network("::ffff:0:0/96"), _NAT64_WELL_KNOWN)


def reverse_name_network(host: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """The address prefix a reverse-DNS name encodes ("1.0.168.192.in-addr.arpa" ->
    192.168.0.1/32, "168.192.in-addr.arpa" -> 192.168.0.0/16, nibble ip6.arpa names likewise),
    or `None` if `host` is not under in-addr.arpa / ip6.arpa. Labels are read right to left;
    the first label that is not a canonical octet / hex nibble ends the prefix, so anything
    below it (RFC 2317 "0-25.1.168.192.in-addr.arpa", junk labels) is judged by the prefix it
    sits under, and the bare zone apex encodes the whole address family."""
    host = host.lower().rstrip(".")
    for zone, width, bits, base, label_re in (
        (_IN_ADDR_ARPA, 32, 8, 10, _OCTET_RE),
        (_IP6_ARPA, 128, 4, 16, _NIBBLE_RE),
    ):
        if host != zone and not host.endswith("." + zone):
            continue
        labels = host.removesuffix(zone).rstrip(".").split(".") if host != zone else []
        value = 0
        prefix_len = 0
        for label in reversed(labels):
            if prefix_len == width or not label_re.fullmatch(label) or int(label, base) >= 1 << bits:
                break
            value = (value << bits) | int(label, base)
            prefix_len += bits
        address = value << (width - prefix_len)
        if width == 32:
            return ipaddress.IPv4Network((address, prefix_len))
        return ipaddress.IPv6Network((address, prefix_len))
    return None


def _is_public_network(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """A single address is judged like any literal; a wider prefix is public only if it does
    not overlap any blocked range (so "10.in-addr.arpa" and "in-addr.arpa" are refused)."""
    if net.num_addresses == 1:
        return _is_public_address(net.network_address)
    if isinstance(net, ipaddress.IPv4Network):
        return not any(net.overlaps(blocked) for blocked in _BLOCKED_V4)
    return not any(net.overlaps(blocked) for blocked in (*_BLOCKED_V6, *_EMBEDDING_V6))


async def classify_hosted_target(value: str) -> tuple[HostedTargetVerdict, str | None]:
    """Strict classification for the public hosted endpoint (plan row A14), which must fail
    closed: returns the verdict and the normalised host. `invalid` = the argument does not
    parse to a host at all; `unresolvable` = a well-formed hostname with no address (DNS
    failure or empty answer); `private` = a local name, a private literal, or ANY resolved
    address non-public; `busy` = not looked up because this client already has
    `RESOLVER_PER_CLIENT_LIMIT` lookups in flight (retryable); otherwise `public`. Unlike
    `resolve_host_is_private` (used by self-hosted probing, whose pinned HTTP backend re-checks
    every connection anyway), an unresolvable name is never reported as public here."""
    host = normalize_target_host(value)
    if host is None:
        return "invalid", None
    if host in _LOCAL_NAMES or host.endswith(".localhost"):
        return "private", host
    ip = _parse_ip(host)
    if ip is not None:
        return ("private" if _is_private_ip(ip) else "public"), host
    reverse = reverse_name_network(host)
    if reverse is not None and not _is_public_network(reverse):
        return "private", host
    try:
        addresses = await _resolve(host)
    except ResolverBusyError:
        return "busy", host
    except (OSError, UnicodeError):
        return "unresolvable", host
    if not addresses:
        return "unresolvable", host
    for addr in addresses:
        addr_ip = _parse_ip(addr)
        if addr_ip is None or _is_private_ip(addr_ip):
            return "private", host
    return "public", host


def probe_url_problem(url: str) -> str | None:
    """Why `url` cannot be probed over HTTP, or `None` if it can: the scheme must be http or
    https and the URL must parse to a host with a valid port. `urlsplit` raises `ValueError`
    for a malformed IPv6 literal ("http://[::1") and `.port` for an out-of-range or
    non-numeric port, so callers check this before anything else touches the URL."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
        parts.port  # noqa: B018 -- raises ValueError on a malformed port
    except ValueError as exc:
        return str(exc)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return f"scheme must be http or https, got {scheme or 'none'!r}"
    if not host:
        return "no host"
    try:
        httpx.URL(url)  # rejects what httpx would refuse to request, e.g. control characters
    except httpx.InvalidURL as exc:
        return str(exc)
    if _parse_ip(host) is None:
        try:
            host.encode("idna")
        except UnicodeError as exc:
            return f"invalid hostname {host!r}: {exc}"
    return None


async def check_target_allowed(url: str, *, allow_private: bool) -> None:
    """Raises `PrivateTargetError` if `url`'s host is private/loopback and not allowed."""
    if allow_private:
        return
    host = urlsplit(url).hostname
    if not host:
        return
    if await resolve_host_is_private(host):
        raise PrivateTargetError(
            f"refusing to probe private/loopback host {host!r} (pass allow_private=True for CI use)"
        )


async def pin_public_address(host: str) -> str:
    """Resolve `host` once, refuse it if any answer is non-public, and return the vetted
    address to connect to. Raises `PrivateTargetError` or `OSError` (unresolvable)."""
    if host.lower().rstrip(".") in _LOCAL_NAMES:
        raise PrivateTargetError(f"refusing to connect to private/loopback host {host!r}")
    literal = _parse_ip(host)
    addresses = [str(literal)] if literal is not None else await _resolve(host)
    if not addresses:
        raise OSError(f"{host!r} has no address")
    for addr in addresses:
        if _is_private_ip(ipaddress.ip_address(addr.split("%", 1)[0])):
            raise PrivateTargetError(f"refusing to connect to private/loopback host {host!r}")
    return addresses[0]


class PinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    """`httpcore` backend that vets every TCP connection with `pin_public_address` and connects
    to the vetted IP. TLS runs afterwards with the request's own hostname as SNI / certificate
    name, and the Host header is untouched, so only the socket destination is pinned."""

    def __init__(self, inner: httpcore.AsyncNetworkBackend | None = None) -> None:
        self._inner = inner or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        try:
            ip = await pin_public_address(host)
        except (PrivateTargetError, OSError) as exc:
            raise httpcore.ConnectError(str(exc)) from exc
        return await self._inner.connect_tcp(
            ip, port, timeout=timeout, local_address=local_address, socket_options=socket_options
        )

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options: Iterable[Any] | None = None
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("unix socket connections are refused")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def pinned_async_client(inner: httpcore.AsyncNetworkBackend | None = None) -> httpx.AsyncClient:
    """An `httpx.AsyncClient` whose every connection goes through `PinnedNetworkBackend`.

    httpx 0.28 has no public hook for an httpcore network backend, so the transport's pool is
    rebuilt with the same TLS context and the pinned backend (trust_env is off so an env proxy
    cannot bypass the pin)."""
    transport = httpx.AsyncHTTPTransport()
    old_pool = transport._pool
    transport._pool = httpcore.AsyncConnectionPool(
        ssl_context=old_pool._ssl_context,
        network_backend=PinnedNetworkBackend(inner),
    )
    return httpx.AsyncClient(transport=transport, trust_env=False)
