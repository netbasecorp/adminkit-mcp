"""`adminkit-mcp` CLI: runs the MCP server (stdio by default, or streamable HTTP), or runs
a one-shot `check_mcp_endpoint` probe for scripts/CI (used by the GitHub Action)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from dataclasses import replace

import uvicorn

from adminkit_mcp.client import AdminKitClient
from adminkit_mcp.config import Settings, for_hosted_http
from adminkit_mcp.hosted import build_hosted_http_app
from adminkit_mcp.probe.mcp_probe import probe_mcp_endpoint
from adminkit_mcp.server import build_server


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="adminkit-mcp", description="AdminKit public MCP server")
    parser.add_argument(
        "--http",
        metavar="[HOST]:PORT",
        type=_parse_http_target,
        help="serve streamable HTTP on this host:port instead of stdio, e.g. --http :8080, "
        "--http 0.0.0.0:8080 or --http [::1]:8080 (IPv6 hosts in brackets)",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="allow check_mcp_endpoint to probe loopback/private targets (CI use only)",
    )
    subparsers = parser.add_subparsers(dest="command")

    probe_parser = subparsers.add_parser(
        "probe", help="run the MCP endpoint probe once and print JSON (no server, used by CI)"
    )
    probe_parser.add_argument("url", help="MCP endpoint URL to probe")
    probe_parser.add_argument("--allow-private", action="store_true", dest="probe_allow_private")
    probe_parser.add_argument("--timeout", type=float, default=8.0, help="per-request timeout (s)")
    probe_parser.add_argument("--deadline", type=float, default=20.0, help="overall probe deadline (s)")

    return parser


def _parse_http_target(value: str) -> tuple[str, int]:
    """Parses `--http [HOST]:PORT` into (host, port); an empty host means 127.0.0.1. IPv6 hosts
    must be bracketed (`[::1]:8080`) and are returned without brackets, since uvicorn binds
    to the bare address. Raises `ArgumentTypeError` so argparse prints a usage error."""
    host, sep, port_s = value.strip().rpartition(":")
    if not sep:
        raise argparse.ArgumentTypeError(f"expected [HOST]:PORT, got {value!r} (missing ':PORT')")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
        if ":" not in host:
            raise argparse.ArgumentTypeError(f"brackets are only for IPv6 hosts, got {value!r}")
    elif ":" in host or "[" in host or "]" in host:
        raise argparse.ArgumentTypeError(f"IPv6 hosts must be in brackets, e.g. [::1]:8080; got {value!r}")
    if not (port_s.isascii() and port_s.isdigit()) or not 1 <= int(port_s) <= 65535:
        raise argparse.ArgumentTypeError(f"port must be a number from 1 to 65535, got {port_s!r}")
    return (host or "127.0.0.1", int(port_s))


async def _run_probe(url: str, *, allow_private: bool, timeout: float, deadline: float) -> int:
    result = await probe_mcp_endpoint(url, allow_private=allow_private, timeout=timeout, deadline=deadline)
    print(json.dumps(result.to_dict(), indent=2))  # noqa: T201 -- this is the command's output
    return 0 if result.status != "error" else 1


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)

    if args.command == "probe":
        return asyncio.run(
            _run_probe(
                args.url, allow_private=args.probe_allow_private, timeout=args.timeout, deadline=args.deadline
            )
        )

    try:
        settings = Settings.from_env()
    except ValueError as exc:
        print(f"adminkit-mcp: invalid configuration: {exc}", file=sys.stderr)  # noqa: T201
        return 2
    if args.allow_private:
        settings = replace(settings, allow_private_targets=True)
    if args.http:
        # Plan row A14: `--http` is the public hosted endpoint, so it is always anonymous
        # (never forwards the host env's ADMINKIT_API_KEY) even if --allow-private was also
        # passed for some other reason.
        settings = for_hosted_http(settings)

    async def _serve() -> None:
        async with AdminKitClient.from_settings(settings) as client:
            mcp = build_server(client, settings=settings)
            if args.http:
                host, port = args.http
                mcp.settings.host = host
                mcp.settings.port = port
                app = build_hosted_http_app(mcp, settings=settings)
                config = uvicorn.Config(app, host=host, port=port, log_level=mcp.settings.log_level.lower())
                await uvicorn.Server(config).serve()
            else:
                await mcp.run_stdio_async()

    asyncio.run(_serve())
    return 0


if __name__ == "__main__":
    sys.exit(main())
