"""Which client IP the hosted endpoint's per-client rate limit is keyed on.

Same model as the platform API's `platform/adminkit/common/client_ip.py` (copied here, not
imported: this package ships on its own and must not depend on `platform/`). In production
(`platform/deploy/compose.prod.yml`, `docs/ops/deploy-nb-dkr-05.md` §9) a request reaches the
container via Cloudflare edge -> `cloudflared` -> `127.0.0.1:8765` -> Docker's published port ->
the `mcp` container, so the TCP peer is the Docker bridge gateway for *every* caller; the real
client is in `CF-Connecting-IP` (and appended to `X-Forwarded-For`).

Forwarding headers are client-controlled unless a proxy we run overwrote them, so they are only
read when the TCP peer is in the trusted-proxy set (`ADMINKIT_MCP_TRUSTED_PROXIES`, CIDRs, default
empty). Otherwise the peer address is the client IP and every forwarding header is ignored.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

UNKNOWN_CLIENT = "unknown"


def parse_trusted_proxies(value: str) -> tuple[IPNetwork, ...]:
    """Parse a comma-separated CIDR/IP list; an invalid entry raises `ValueError`."""
    networks: list[IPNetwork] = []
    for entry in value.split(","):
        entry = entry.strip()
        if entry:
            networks.append(ipaddress.ip_network(entry, strict=False))
    return tuple(networks)


def _parse_ip(value: str | None) -> IPAddress | None:
    if not value:
        return None
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


@dataclass(frozen=True)
class ClientIpPolicy:
    trusted_proxies: tuple[IPNetwork, ...] = ()

    def is_trusted(self, ip: IPAddress) -> bool:
        return any(ip.version == net.version and ip in net for net in self.trusted_proxies)

    def resolve(self, peer: str | None, cf_connecting_ip: str | None, forwarded_for: Iterable[str]) -> str:
        """Client IP for a request from TCP `peer` carrying the given forwarding headers."""
        peer_ip = _parse_ip(peer)
        if peer_ip is None:
            return peer or UNKNOWN_CLIENT
        if not self.is_trusted(peer_ip):
            return str(peer_ip)
        cf_ip = _parse_ip(cf_connecting_ip)
        if cf_ip is not None:
            return str(cf_ip)
        hops = [hop for value in forwarded_for for hop in value.split(",")]
        candidate = peer_ip
        # Walk right to left: each hop was appended by the proxy to its right. Stop at the first
        # address no trusted proxy vouches for; a malformed hop breaks the chain, so stop there too.
        for hop in reversed(hops):
            hop_ip = _parse_ip(hop)
            if hop_ip is None:
                break
            candidate = hop_ip
            if not self.is_trusted(hop_ip):
                break
        return str(candidate)


__all__ = ["UNKNOWN_CLIENT", "ClientIpPolicy", "parse_trusted_proxies"]
