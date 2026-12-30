"""AdminKit's own MCP endpoint exposure probe (spec section 18.8, section 8 rules 1-2).

Speaks just enough MCP to call `initialize` and `tools/list` anonymously, and to read
whatever OAuth metadata a server chooses to publish. Tool *names* only are ever read.
`tools/call` is never sent — this is a pure read-only reconnaissance probe, not a scanner
that exercises tools. Supports both the modern streamable-HTTP transport and the legacy
HTTP+SSE transport, trying streamable HTTP first.

Protocol eras: revisions up to 2025-11-25 open with an `initialize` handshake; 2026-07-28
removed it (every request carries its version in `_meta` and the `MCP-Protocol-Version`
header, and `server/discover` is mandatory). The probe sends `initialize` first; when the
reply is what a modern-only server gives a handshake-era client (400/404/405/406, or a modern
JSON-RPC error code), it retries statelessly with `server/discover` + `tools/list` at
2026-07-28 and only falls back to the legacy HTTP+SSE transport if that reply is not
recognisably modern either. The revision spoken is recorded as `evidence.protocol_version`.

Every probe runs under one overall deadline (all hops: target vetting, initialize,
tools/list, the legacy SSE stream, OAuth metadata) and every response body / SSE event is
read as a stream and capped. A hop cut short by either is skipped and listed in the
additive `evidence.limits` (`[{hop, limit, detail}]`) instead of hanging or buffering.

This module is an independent implementation written for the open-source `mcp/` directory; it
does not import the proprietary `checks/` library (see `LICENSES.md`). The dangerous-tool-name
token tables and tokenizer were deliberately ported from `checks/` by Netbase JSC (the owner of
both) so the two probes give the same verdicts; they are released here under `mcp/`'s licence.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from functools import partial
from typing import Any, Literal
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

import httpx

from adminkit_mcp import __version__
from adminkit_mcp.probe.sse import StreamLimitError, iter_capped_lines, iter_sse_events
from adminkit_mcp.probe.targets import (
    PrivateTargetError,
    check_target_allowed,
    pinned_async_client,
    probe_url_problem,
)

ProbeStatus = Literal["ok", "warn", "fail", "error", "skipped"]
Severity = Literal["info", "low", "medium", "high", "critical"]

# Latest handshake-era ("legacy") revision: what `initialize` asks for; the server answers with
# the version it picks.
_PROTOCOL_VERSION = "2025-11-25"
# Stateless ("modern") revisions the probe speaks, preferred first.
_MODERN_PROTOCOL_VERSIONS: tuple[str, ...] = ("2026-07-28",)
_CLIENT_INFO = {"name": "adminkit-mcp-probe", "version": __version__}
_INITIALIZE_PARAMS: dict[str, Any] = {
    "protocolVersion": _PROTOCOL_VERSION,
    "capabilities": {},
    "clientInfo": _CLIENT_INFO,
}
# MCP 2026-07-28 error codes that only a modern server sends (HeaderMismatch,
# MissingRequiredClientCapability, UnsupportedProtocolVersion).
_UNSUPPORTED_PROTOCOL_VERSION = -32022
_MODERN_ERROR_CODES = frozenset({-32020, -32021, _UNSUPPORTED_PROTOCOL_VERSION})
# Replies to `initialize` that a modern-only server gives a handshake-era client.
_MODERN_HINT_STATUSES = frozenset({400, 404, 405, 406})
_META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion"
_META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"
_MAX_SUPPORTED_VERSIONS = 20
_DEFAULT_TIMEOUT = 8.0
_DEFAULT_DEADLINE = 20.0
# Backstop only: every hop is already bounded by the deadline itself.
_DEADLINE_GRACE = 0.5
# A probed server picks its own tools/list: keep at most this many names, each cut to this length,
# so a hostile list cannot blow up the evidence, findings text or a CI job summary.
MAX_TOOL_NAMES = 500
MAX_TOOL_NAME_CHARS = 200

# A JSON-RPC error message that clearly says the request lacked or had bad credentials.
_AUTH_ERROR_RE = re.compile(
    r"(unauthori[sz]ed|unauthenticated|not authenticated|authentication|authori[sz]ation|"
    r"forbidden|credential|access token|api[ _-]?key|bearer|login required)",
    re.IGNORECASE,
)
# Tool names are matched on whole tokens (split on ``_``, ``-``, ``.``, other separators and
# camelCase), never on substrings: ``form_submit`` is not ``rm``, ``retrieval_search`` is not
# ``eval``, ``filesystem_info`` is not ``system``; ``run_cmd`` and ``runCmd`` are ``cmd``.
# Same token tables and verdicts as the `checks/` MCP probe (kept in parity, not imported).
_DANGEROUS_TOOL_TOKENS = frozenset(
    {
        "shell", "bash", "powershell", "exec", "execute", "eval", "subprocess", "cmd", "command",
        "system", "delete", "rm", "curl", "wget",
    }
)  # fmt: skip
_DANGEROUS_TOOL_TOKEN_PAIRS = frozenset(
    {("run", "code"), ("file", "write"), ("write", "file"), ("http", "fetch"), ("fetch", "url")}
)
_CAMEL_LOWER_UPPER_RE = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_ACRONYM_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_TOKEN_SEPARATOR_RE = re.compile(r"[^A-Za-z0-9]+")

_SEVERITY_PENALTY: dict[Severity, int] = {
    "critical": 40,
    "high": 25,
    "medium": 15,
    "low": 5,
    "info": 0,
}


@dataclass
class McpFinding:
    id: str
    severity: Severity
    title: str
    detail: str
    fix_hint: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "fix_hint": self.fix_hint,
        }


@dataclass
class McpProbeResult:
    url: str
    status: ProbeStatus
    summary: str
    score: int | None
    findings: list[McpFinding] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "status": self.status,
            "summary": self.summary,
            "score": self.score,
            "findings": [f.to_dict() for f in self.findings],
            "evidence": self.evidence,
        }


# A URL inside free text (summary, finding text, evidence strings). Matches up to whitespace,
# quotes, brackets, backticks and `|`; same pattern as the GitHub Action's own scrub.
_URL_IN_TEXT = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s'\"<>`|]+")
# Query parameter names (lower-cased substrings) that look like they carry a credential.
_SECRET_QUERY_HINTS = ("token", "key", "secret", "passw", "auth", "sig")


def url_without_secrets(url: str) -> str:
    """`scheme://host[:port]/path` of a URL: userinfo, query and fragment dropped. A URL that does
    not parse (or has no host) becomes `<url>`, never echoed. Every URL the probe reports (result
    `url`, summary, finding text, evidence) goes through this; the probe still connects to the URL
    as given."""
    try:
        parts = urlsplit(url.strip())
        host, port = parts.hostname, parts.port
    except ValueError:
        return "<url>"
    if not host:
        return "<url>"
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def _url_credentials(url: str) -> list[str]:
    """Where the scanned URL carries credential-looking parts ("user info", "query string"); the
    values and parameter names themselves are never returned."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return []
    found = []
    if "@" in parts.netloc:
        found.append("user info")
    keys = [key.lower() for key, _ in parse_qsl(parts.query, keep_blank_values=True)]
    if any(hint in key for key in keys for hint in _SECRET_QUERY_HINTS):
        found.append("query string")
    return found


def _credentials_finding(url: str) -> McpFinding | None:
    found = _url_credentials(url)
    if not found:
        return None
    return McpFinding(
        id="mcp.credentials_in_url",
        severity="low",
        title="The scanned URL carries credentials",
        detail=f"The URL has credentials in its {' and '.join(found)} (values not shown): "
        "credentials in the URL travel in logs and history; use a header.",
        fix_hint="Send the credential in an Authorization header (e.g. an OAuth bearer token) "
        "instead of the URL, and rotate any credential that was put in a URL.",
    )


class _UrlScrubber:
    """Replaces every URL in a text by `url_without_secrets`. The scanned URL itself (and its
    `scheme://netloc` origin) is replaced verbatim first, so a URL the text pattern would cut
    short (a space or quote in its user info) cannot leave a fragment behind."""

    def __init__(self, url: str) -> None:
        self._literals: list[tuple[str, str]] = []
        clean = url_without_secrets(url)
        if url and url != clean:
            self._literals.append((url, clean))
        try:
            parts = urlsplit(url.strip())
        except ValueError:
            return
        origin = f"{parts.scheme}://{parts.netloc}"
        clean_origin = url_without_secrets(origin)
        if parts.netloc and origin != clean_origin and clean_origin != "<url>":
            self._literals.append((origin, clean_origin.rstrip("/")))

    def text(self, value: str) -> str:
        for literal, clean in self._literals:
            value = value.replace(literal, clean)
        return _URL_IN_TEXT.sub(lambda m: url_without_secrets(m.group(0)), value)

    def value(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {k: self.value(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.value(v) for v in value]
        return value


def _scrubbed(url: str, result: McpProbeResult) -> McpProbeResult:
    """`result` with the scanned URL reduced by `url_without_secrets` and every URL in its summary,
    finding text and evidence strings reduced the same way."""
    scrub = _UrlScrubber(url)
    return replace(
        result,
        url=url_without_secrets(url),
        summary=scrub.text(result.summary),
        findings=[
            replace(
                f,
                id=scrub.text(f.id),
                title=scrub.text(f.title),
                detail=scrub.text(f.detail),
                fix_hint=scrub.text(f.fix_hint),
            )
            for f in result.findings
        ],
        evidence=scrub.value(result.evidence),
    )


# What `json.loads` raises for a body that is not usable JSON. RecursionError: CPython's decoder
# recurses per nesting level, so a server-sent b"[" * 100_000 exceeds the recursion limit; that
# is just invalid JSON from the probe's point of view, never a crash. ValueError (the base of
# JSONDecodeError and UnicodeDecodeError) also covers an integer literal longer than the
# int max-str-digits limit (4300), which json.loads rejects with a plain ValueError.
_INVALID_JSON: tuple[type[Exception], ...] = (ValueError, RecursionError)


# Server-controlled documents (`serverInfo`, `protocolVersion`, OAuth metadata) are kept only as
# known, flat, length-capped fields: a verbatim copy lets a hostile server nest JSON hundreds of
# levels deep (`json.dumps` of the result then raises RecursionError) or bloat the tool output
# with megabytes of strings.
_MAX_SERVER_INFO_CHARS = 256
_MAX_METADATA_CHARS = 512
_MAX_AUTHORIZATION_SERVERS = 20
_MAX_SCOPES = 50
_MAX_ENDPOINT_FIELDS = 32
_MAX_FIELD_NAME_CHARS = 64


def _bounded_server_info(value: Any) -> dict[str, str] | None:
    """`serverInfo.name` / `serverInfo.version` as strings of at most 256 characters."""
    if not isinstance(value, dict):
        return None
    out: dict[str, str] = {}
    for key in ("name", "version"):
        item = value.get(key)
        if isinstance(item, str):
            out[key] = item[:_MAX_SERVER_INFO_CHARS]
    return out


def _bounded_protocol_version(value: Any) -> str | None:
    """A negotiated `protocolVersion` string of at most 256 characters, else None."""
    if isinstance(value, str) and len(value) <= _MAX_SERVER_INFO_CHARS:
        return value
    return None


def _bounded_versions(value: Any) -> list[str] | None:
    """A server's `supported` / `supportedVersions` list: at most 20 strings of <= 256 chars."""
    if not isinstance(value, list):
        return None
    versions = [v for v in value if isinstance(v, str) and len(v) <= _MAX_SERVER_INFO_CHARS]
    return versions[:_MAX_SUPPORTED_VERSIONS]


def _string_list(value: Any, max_items: int) -> list[str] | None:
    if not isinstance(value, list):
        return None
    strings = [item[:_MAX_METADATA_CHARS] for item in value if isinstance(item, str)]
    return strings[:max_items]


def _bounded_oauth_metadata(data: dict[str, Any]) -> dict[str, Any]:
    """The flat subset of RFC 9728 / RFC 8414 metadata kept as evidence: `resource`, `issuer`
    and `*_endpoint` strings (<= 512 chars), `authorization_servers` (<= 20 strings) and
    `scopes_supported` (<= 50 strings). Every other field, and any nested value, is dropped."""
    out: dict[str, Any] = {}
    for key in ("resource", "issuer"):
        value = data.get(key)
        if isinstance(value, str):
            out[key] = value[:_MAX_METADATA_CHARS]
    servers = _string_list(data.get("authorization_servers"), _MAX_AUTHORIZATION_SERVERS)
    if servers is not None:
        out["authorization_servers"] = servers
    scopes = _string_list(data.get("scopes_supported"), _MAX_SCOPES)
    if scopes is not None:
        out["scopes_supported"] = scopes
    endpoints = 0
    for key, value in data.items():
        if endpoints >= _MAX_ENDPOINT_FIELDS:
            break
        if (
            isinstance(key, str)
            and key.endswith("_endpoint")
            and len(key) <= _MAX_FIELD_NAME_CHARS
            and isinstance(value, str)
        ):
            out[key] = value[:_MAX_METADATA_CHARS]
            endpoints += 1
    return out


@dataclass(frozen=True)
class ProbeLimits:
    """Byte caps for everything read from the probed server."""

    max_body_bytes: int = 1024 * 1024
    max_sse_event_bytes: int = 512 * 1024
    max_sse_stream_bytes: int = 2 * 1024 * 1024


@dataclass
class _ProbeContext:
    client: httpx.AsyncClient
    timeout: float
    deadline: float
    deadline_at: float  # event-loop time
    allow_private: bool = False
    limits: ProbeLimits = field(default_factory=ProbeLimits)
    refused_hops: list[dict[str, str]] = field(default_factory=list)
    limit_notes: list[dict[str, Any]] = field(default_factory=list)

    def remaining(self) -> float:
        return self.deadline_at - asyncio.get_running_loop().time()

    def note_limit(self, hop: str, limit: str, detail: str) -> None:
        self.limit_notes.append({"hop": hop, "limit": limit, "detail": detail})

    def note_deadline(self, hop: str) -> None:
        """First call records the hop the deadline cut; later hops are listed as skipped."""
        for note in self.limit_notes:
            if note["limit"] == "deadline":
                note.setdefault("skipped_hops", []).append(hop)
                return
        self.note_limit(hop, "deadline", _deadline_detail(self.deadline))

    @property
    def deadline_hit(self) -> bool:
        return any(note["limit"] == "deadline" for note in self.limit_notes)

    def add_to(self, evidence: dict[str, Any]) -> None:
        if self.refused_hops:
            evidence["refused_hops"] = self.refused_hops
        if self.limit_notes:
            evidence["limits"] = self.limit_notes


def _deadline_detail(deadline: float) -> str:
    return f"overall probe deadline of {deadline:g} s reached"


async def _bounded[T](ctx: _ProbeContext, hop: str, fn: Callable[[], Awaitable[T]]) -> T | None:
    """Run one hop within what is left of the overall deadline; None if it is cut or skipped."""
    if ctx.remaining() <= 0:
        ctx.note_deadline(hop)
        return None
    try:
        async with asyncio.timeout_at(ctx.deadline_at):
            return await fn()
    except TimeoutError:
        ctx.note_deadline(hop)
        return None


def _skipped(url: str, message: str) -> McpProbeResult:
    return McpProbeResult(url=url, status="skipped", summary=message, score=None)


def _error(url: str, message: str, evidence: dict[str, Any] | None = None) -> McpProbeResult:
    return McpProbeResult(url=url, status="error", summary=message, score=None, evidence=evidence or {})


def _jsonrpc_request(id_: int, method: str, params: dict[str, Any]) -> bytes:
    return json.dumps({"jsonrpc": "2.0", "id": id_, "method": method, "params": params}).encode()


def _modern_params(version: str) -> dict[str, Any]:
    """Per-request `_meta` of a stateless (2026-07-28+) request; no capabilities are declared."""
    return {
        "_meta": {
            _META_PROTOCOL_VERSION: version,
            "io.modelcontextprotocol/clientInfo": _CLIENT_INFO,
            "io.modelcontextprotocol/clientCapabilities": {},
        }
    }


def _modern_headers(base: dict[str, str], version: str, method: str) -> dict[str, str]:
    return {**base, "MCP-Protocol-Version": version, "Mcp-Method": method}


def _is_response_to(data: Any, id_: int) -> bool:
    """A JSON-RPC response (not a notification/request) to request `id_`."""
    return (
        isinstance(data, dict)
        and "method" not in data
        and ("result" in data or "error" in data)
        and type(data.get("id")) is int
        and data["id"] == id_
    )


def _jsonrpc_error(data: Any) -> dict[str, Any] | None:
    """`{"code", "message"}` of a JSON-RPC error response, or None (message cut to 200 chars)."""
    if not isinstance(data, dict) or not isinstance(data.get("error"), dict):
        return None
    err = data["error"]
    code = err.get("code")
    message = err.get("message")
    return {
        "code": code if type(code) is int else None,
        "message": message[:200] if isinstance(message, str) else None,
    }


def _extract_jsonrpc_result(data: Any) -> dict[str, Any] | None:
    if not isinstance(data, dict):
        return None
    result = data.get("result")
    return result if isinstance(result, dict) else None


async def probe_mcp_endpoint(
    url: str,
    *,
    client: httpx.AsyncClient | None = None,
    allow_private: bool = False,
    timeout: float = _DEFAULT_TIMEOUT,
    deadline: float = _DEFAULT_DEADLINE,
    limits: ProbeLimits | None = None,
) -> McpProbeResult:
    """Probe a single MCP endpoint URL and return findings + a 0-100 score.

    `client` lets tests and the GitHub Action inject an `httpx.AsyncClient` (e.g. one
    bound to a `MockTransport` or a real loopback fixture server); when omitted a
    short-lived client is created and closed internally. Without `allow_private` that
    internal client pins every connection to a vetted public address (DNS rebinding guard).
    Server-controlled follow-up URLs (SSE message endpoint, OAuth authorization server)
    are vetted the same way before they are requested.

    `timeout` bounds each request; `deadline` (seconds) bounds the whole probe, and
    `limits` caps the bytes read from any response body or SSE event.

    A URL that is not http(s) or does not parse (bad IPv6 literal, port out of range, no
    host) is reported as an `error` result ("invalid URL: ...") without any network access.

    The result never echoes credentials from `url`: its `url`, summary, finding text and
    evidence carry every URL as `scheme://host[:port]/path` (see `url_without_secrets`), and a
    URL with user info or a credential-like query parameter adds `mcp.credentials_in_url`.
    """
    result = await _probe_mcp_endpoint(
        url, client=client, allow_private=allow_private, timeout=timeout, deadline=deadline, limits=limits
    )
    return _scrubbed(url, result)


async def _probe_mcp_endpoint(
    url: str,
    *,
    client: httpx.AsyncClient | None,
    allow_private: bool,
    timeout: float,
    deadline: float,
    limits: ProbeLimits | None,
) -> McpProbeResult:
    problem = probe_url_problem(url)
    if problem is not None:
        return _error(url, f"invalid URL: {problem}")
    loop = asyncio.get_running_loop()
    deadline_at = loop.time() + deadline
    try:
        async with asyncio.timeout_at(deadline_at):
            await check_target_allowed(url, allow_private=allow_private)
    except PrivateTargetError as exc:
        return _skipped(url, str(exc))
    except TimeoutError:
        note = {"hop": "target", "limit": "deadline", "detail": _deadline_detail(deadline)}
        return _error(url, _deadline_detail(deadline) + " while vetting the target", {"limits": [note]})

    owns_client = client is None
    if client is not None:
        http_client = client
    elif allow_private:
        http_client = httpx.AsyncClient()
    else:
        http_client = pinned_async_client()
    ctx = _ProbeContext(
        client=http_client,
        timeout=timeout,
        deadline=deadline,
        deadline_at=deadline_at,
        allow_private=allow_private,
        limits=limits or ProbeLimits(),
    )
    try:
        async with asyncio.timeout_at(deadline_at + _DEADLINE_GRACE):
            return await _probe(url, ctx)
    except TimeoutError:
        ctx.note_deadline("probe")
        evidence: dict[str, Any] = {}
        ctx.add_to(evidence)
        return _error(url, _deadline_detail(deadline), evidence)
    finally:
        if owns_client:
            await http_client.aclose()


async def _probe(url: str, ctx: _ProbeContext) -> McpProbeResult:
    is_tls = urlsplit(url).scheme == "https"
    evidence: dict[str, Any] = {"tls": is_tls, "transport": None}
    findings: list[McpFinding] = []

    transport = "streamable-http"
    tr = await _probe_streamable_http(url, ctx)
    if tr is None or (tr.incomplete is not None and tr.jsonrpc_error is None and tr.protocol_era != "modern"):
        # Not streamable HTTP here, or an unexpected HTTP status to its `initialize`: a
        # legacy-SSE-only server may still answer on /sse. A server that answered with a
        # modern (2026-07-28) JSON-RPC error is a streamable-HTTP server: no SSE fallback.
        legacy = await _probe_legacy_sse(url, ctx)
        if legacy is not None:
            tr, transport = legacy, "legacy-sse"
    if tr is None:
        ctx.add_to(evidence)
        if ctx.deadline_hit:
            summary = _deadline_detail(ctx.deadline) + " before the MCP endpoint answered"
        else:
            summary = "could not reach MCP endpoint via streamable HTTP or legacy SSE"
        return _error(url, summary, evidence)
    evidence["transport"] = transport
    if tr.incomplete is not None:
        return _incomplete(url, tr, evidence, ctx)
    _apply_transport_result(tr, evidence, findings)

    if not is_tls:
        findings.append(
            McpFinding(
                id="mcp.no_tls",
                severity="medium",
                title="MCP endpoint is not served over TLS",
                detail=f"{url} uses plain HTTP.",
                fix_hint="Serve the MCP endpoint over HTTPS so credentials and tool data are not sent "
                "in clear text.",
            )
        )

    credentials = _credentials_finding(url)
    if credentials is not None:
        findings.append(credentials)

    oauth_meta = await _discover_oauth_metadata(url, ctx)
    if oauth_meta:
        evidence["oauth_metadata"] = oauth_meta
    ctx.add_to(evidence)

    score = _score(findings)
    status = _status_for(findings)
    summary = f"{len(findings)} finding(s)" if findings else "no anonymous access found"
    return McpProbeResult(
        url=url, status=status, summary=summary, score=score, findings=findings, evidence=evidence
    )


def _incomplete(
    url: str, tr: _TransportResult, evidence: dict[str, Any], ctx: _ProbeContext
) -> McpProbeResult:
    """An `error` result for a server that answered without showing whether auth is enforced."""
    evidence["initialize_status"] = tr.init_status
    if tr.jsonrpc_error is not None:
        evidence["initialize_jsonrpc_error"] = tr.jsonrpc_error
    _add_era_evidence(tr, evidence)
    ctx.add_to(evidence)
    return _error(url, f"could not complete the MCP probe: {tr.incomplete}", evidence)


def _add_era_evidence(tr: _TransportResult, evidence: dict[str, Any]) -> None:
    if tr.protocol_era is not None:
        evidence["protocol_era"] = tr.protocol_era
    if tr.protocol_version is not None:
        evidence["protocol_version"] = tr.protocol_version
    if tr.discover is not None:
        evidence["discover"] = tr.discover


@dataclass
class _TransportResult:
    # None: the server neither refused nor answered `initialize` (legacy SSE stream only).
    auth_required: bool | None
    init_status: int | None
    www_authenticate: str | None = None
    server_info: dict[str, str] | None = None
    negotiated_protocol_version: str | None = None
    tool_names: list[str] | None = None
    tools_list_status: int | None = None
    # Set when the server answered but the probe could not tell whether it enforces auth
    # (5xx/unexpected status, or a non-auth JSON-RPC error to `initialize`): an error result.
    incomplete: str | None = None
    jsonrpc_error: dict[str, Any] | None = None
    # "legacy" (`initialize` handshake) or "modern" (stateless, 2026-07-28+); None if unknown.
    protocol_era: str | None = None
    # The revision the rest of the probe spoke (modern), or the one the server negotiated (legacy).
    protocol_version: str | None = None
    # The stateless `server/discover` attempt: {status, jsonrpc_error?, supported_versions?}.
    discover: dict[str, Any] | None = None
    # The request whose anonymous acceptance is the `no_auth_required` evidence.
    handshake: str = "initialize"
    handshake_status: int | None = None
    # Legacy SSE: the stream opened without credentials but no `initialize` result arrived. The
    # stream is the only evidence (`mcp.legacy_sse_no_auth`); this says what is missing.
    legacy_stream_only: str | None = None
    sse_url: str | None = None
    # Legacy SSE: HTTP status of the anonymous GET of the stream.
    sse_status: int | None = None


def _apply_transport_result(
    tr: _TransportResult, evidence: dict[str, Any], findings: list[McpFinding]
) -> None:
    if tr.init_status is not None:
        evidence["initialize_status"] = tr.init_status
    if tr.sse_status is not None:
        evidence["sse_status"] = tr.sse_status
    evidence["auth_required"] = tr.auth_required
    if tr.jsonrpc_error is not None:
        evidence["initialize_jsonrpc_error"] = tr.jsonrpc_error
    if tr.www_authenticate:
        evidence["www_authenticate"] = tr.www_authenticate
    if tr.server_info is not None:
        evidence["server_info"] = tr.server_info
    if tr.negotiated_protocol_version is not None:
        evidence["negotiated_protocol_version"] = tr.negotiated_protocol_version
    _add_era_evidence(tr, evidence)

    if tr.legacy_stream_only is not None:
        evidence["incomplete"] = tr.legacy_stream_only
        findings.append(
            McpFinding(
                id="mcp.legacy_sse_no_auth",
                severity="high",
                title="Legacy MCP SSE transport opens a stream without authentication",
                detail=f"GET {tr.sse_url} returned 200 text/event-stream with no credentials.",
                fix_hint="Require the same authentication on the legacy /sse endpoint as on the "
                "streamable HTTP endpoint, or disable the deprecated SSE transport.",
            )
        )
    if tr.auth_required is False:
        status = tr.handshake_status if tr.handshake_status is not None else tr.init_status
        findings.append(
            McpFinding(
                id="mcp.no_auth_required",
                severity="high",
                title=f"MCP server accepted `{tr.handshake}` without authentication",
                detail=f"`{tr.handshake}` returned HTTP {status} with no credentials presented.",
                fix_hint="Require OAuth 2.1 (or another credential) before serving MCP requests; "
                "see the MCP authorization specification.",
            )
        )
        if tr.tool_names is not None:
            evidence["tools_list_status"] = tr.tools_list_status
            evidence["tool_names"] = tr.tool_names
            findings.append(
                McpFinding(
                    id="mcp.tools_exposed_anonymously",
                    severity="medium",
                    title="MCP tool list readable without authentication",
                    detail=f"{len(tr.tool_names)} tool(s) listed: {', '.join(tr.tool_names) or '(none)'}",
                    fix_hint="Gate `tools/list` behind authentication; anonymous clients should not "
                    "enumerate tools.",
                )
            )
            dangerous = [name for name in tr.tool_names if is_dangerous_tool_name(name)]
            if dangerous:
                findings.append(
                    McpFinding(
                        id="mcp.dangerous_tool_exposed",
                        severity="critical",
                        title="A high-risk tool name is exposed anonymously",
                        detail=f"Tool name(s) suggest shell/file/network access: {', '.join(dangerous)}",
                        fix_hint="Treat these as highly privileged: require auth, an allow-list, and "
                        "human approval before any call.",
                    )
                )


def tool_name_tokens(name: str) -> list[str]:
    """Lower-cased tokens of a tool name: ``runShellCMD.v2`` -> ``["run", "shell", "cmd", "v2"]``."""
    spaced = _CAMEL_ACRONYM_RE.sub(r"\1_\2", _CAMEL_LOWER_UPPER_RE.sub(r"\1_\2", name))
    return [token.lower() for token in _TOKEN_SEPARATOR_RE.split(spaced) if token]


def is_dangerous_tool_name(name: str) -> bool:
    """True if a token (or adjacent token pair) of ``name`` suggests shell/file/network access."""
    tokens = tool_name_tokens(name)
    if any(token in _DANGEROUS_TOOL_TOKENS for token in tokens):
        return True
    return any(pair in _DANGEROUS_TOOL_TOKEN_PAIRS for pair in zip(tokens, tokens[1:], strict=False))


@dataclass
class _Reply:
    status_code: int
    headers: httpx.Headers
    data: Any = None  # parsed JSON body (or the matching SSE response), None if absent/unparseable/capped


async def _request(
    ctx: _ProbeContext,
    hop: str,
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    content: bytes | None = None,
    read_body: bool = True,
    expect_id: int | None = None,
    read_error_statuses: frozenset[int] = frozenset(),
) -> _Reply:
    """One request with a capped, streamed body read (only for 200 replies, or the listed error
    statuses whose JSON-RPC error body matters). Raises httpx errors."""
    async with ctx.client.stream(method, url, headers=headers, content=content, timeout=ctx.timeout) as resp:
        data = (
            await _read_json_body(ctx, hop, resp, expect_id=expect_id)
            if read_body and (resp.status_code == 200 or resp.status_code in read_error_statuses)
            else None
        )
        return _Reply(resp.status_code, resp.headers, data)


async def _fetch(
    ctx: _ProbeContext,
    hop: str,
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    content: bytes | None = None,
    expect_id: int | None = None,
    read_error_statuses: frozenset[int] = frozenset(),
) -> _Reply | None:
    """`_request` bounded by the deadline; None on a transport error or when cut/skipped."""

    async def run() -> _Reply | None:
        try:
            return await _request(
                ctx,
                hop,
                method,
                url,
                headers=headers,
                content=content,
                expect_id=expect_id,
                read_error_statuses=read_error_statuses,
            )
        except httpx.HTTPError:
            return None
        except httpx.InvalidURL as exc:  # not an HTTPError; a server-controlled URL can trigger it
            ctx.refused_hops.append({"hop": hop, "reason": f"invalid URL: {exc}"})
            return None

    return await _bounded(ctx, hop, run)


def _is_event_stream(resp: httpx.Response) -> bool:
    """Whether the response media type is `text/event-stream`. Media types are case-insensitive
    (RFC 9110 §8.3.1), and parameters such as `; charset=utf-8` are ignored."""
    content_type = str(resp.headers.get("content-type", ""))
    return content_type.split(";", 1)[0].strip().lower() == "text/event-stream"


async def _read_json_body(
    ctx: _ProbeContext, hop: str, resp: httpx.Response, *, expect_id: int | None = None
) -> Any:
    """JSON from a body, or from an SSE body; stops reading at the caps.

    For SSE with `expect_id`, events are read until the JSON-RPC response (`result` or
    `error`) whose `id` equals `expect_id`: a priming event (`id:` with empty `data:`, MCP
    2025-11-25), server notifications/requests and responses to other ids are skipped.
    Without `expect_id` the first event with parseable JSON is returned."""
    limits = ctx.limits
    try:
        if _is_event_stream(resp):
            lines = iter_capped_lines(
                resp.aiter_bytes(),
                max_line_bytes=limits.max_sse_event_bytes,
                max_total_bytes=limits.max_sse_stream_bytes,
            )
            events = iter_sse_events(lines, max_event_bytes=limits.max_sse_event_bytes)
            try:
                async for ev in events:
                    if not ev.data.strip():
                        continue
                    try:
                        data = json.loads(ev.data)
                    except _INVALID_JSON:
                        continue
                    if expect_id is None or _is_response_to(data, expect_id):
                        return data
            finally:
                await events.aclose()
            return None
        body = bytearray()
        async for chunk in resp.aiter_bytes():
            body += chunk
            if len(body) > limits.max_body_bytes:
                raise StreamLimitError("body_bytes", limits.max_body_bytes)
        return json.loads(bytes(body))
    except StreamLimitError as exc:
        ctx.note_limit(hop, exc.limit, str(exc))
        return None
    except _INVALID_JSON:
        return None


async def _probe_streamable_http(url: str, ctx: _ProbeContext) -> _TransportResult | None:
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    resp = await _fetch(
        ctx,
        "initialize",
        "POST",
        url,
        headers=headers,
        content=_jsonrpc_request(1, "initialize", _INITIALIZE_PARAMS),
        expect_id=1,
    )
    if resp is None:
        return None

    if resp.status_code in (401, 403):
        return _TransportResult(
            auth_required=True,
            init_status=resp.status_code,
            www_authenticate=resp.headers.get("www-authenticate"),
        )
    error = _jsonrpc_error(resp.data)
    if resp.status_code in _MODERN_HINT_STATUSES or (
        error is not None and error["code"] in _MODERN_ERROR_CODES
    ):
        # Possibly a stateless (2026-07-28+) server that has no `initialize`: ask it statelessly.
        modern = await _probe_modern(url, ctx, headers, init_status=resp.status_code)
        if modern is not None:
            return modern
    if resp.status_code in (404, 405, 406):
        return None  # this origin does not speak streamable HTTP at this path
    if resp.status_code != 200:
        return _TransportResult(
            auth_required=False,
            init_status=resp.status_code,
            incomplete=f"`initialize` returned HTTP {resp.status_code}",
        )
    if error is not None:
        # A JSON-RPC error is not anonymous access: either the server enforces auth inside
        # JSON-RPC, or it failed and the probe cannot tell.
        if _is_auth_error(error):
            return _TransportResult(
                auth_required=True,
                init_status=resp.status_code,
                www_authenticate=resp.headers.get("www-authenticate"),
                jsonrpc_error=error,
            )
        detail = f"`initialize` returned JSON-RPC error {error['code']}"
        if error["message"]:
            detail += f": {error['message']}"
        return _TransportResult(
            auth_required=False, init_status=resp.status_code, incomplete=detail, jsonrpc_error=error
        )

    result = _extract_jsonrpc_result(resp.data)
    if result is None:
        # Not JSON (an HTML SPA), JSON without a JSON-RPC result (`{"ok": true}`), or hostile:
        # nothing shows an MCP server accepted the call, so this is not anonymous access.
        return _TransportResult(
            auth_required=False,
            init_status=resp.status_code,
            incomplete="`initialize` returned 200 without a valid JSON-RPC result",
        )
    session_id = resp.headers.get("mcp-session-id")
    tool_names: list[str] | None = None
    tools_headers = dict(headers)
    if session_id:
        tools_headers["Mcp-Session-Id"] = session_id
    tools_resp = await _fetch(
        ctx,
        "tools_list",
        "POST",
        url,
        headers=tools_headers,
        content=_jsonrpc_request(2, "tools/list", {}),
        expect_id=2,
    )
    tools_status = tools_resp.status_code if tools_resp is not None else None
    if tools_resp is not None and tools_resp.status_code == 200:
        tool_names = _tool_names(_extract_jsonrpc_result(tools_resp.data))

    negotiated = _bounded_protocol_version((result or {}).get("protocolVersion"))
    return _TransportResult(
        auth_required=False,
        init_status=resp.status_code,
        server_info=_bounded_server_info((result or {}).get("serverInfo")),
        negotiated_protocol_version=negotiated,
        tool_names=tool_names,
        tools_list_status=tools_status,
        protocol_era="legacy",
        protocol_version=negotiated,
    )


async def _probe_modern(
    url: str, ctx: _ProbeContext, base_headers: dict[str, str], *, init_status: int
) -> _TransportResult | None:
    """Stateless MCP (2026-07-28+): `server/discover`, then `tools/list`, each carrying the
    protocol version in `_meta` and `MCP-Protocol-Version`.

    None unless the reply identifies a modern server (a `DiscoverResult`, a modern JSON-RPC
    error code) or refuses credentials (401/403, JSON-RPC auth error); the caller then keeps
    its legacy handling. An `UnsupportedProtocolVersionError` is retried with a version from
    its `supported` list that the probe speaks; with none in common the result is an error
    naming the server's versions."""
    tried: list[str] = []
    version = _MODERN_PROTOCOL_VERSIONS[0]
    while True:
        tried.append(version)
        resp = await _fetch(
            ctx,
            "discover",
            "POST",
            url,
            headers=_modern_headers(base_headers, version, "server/discover"),
            content=_jsonrpc_request(1, "server/discover", _modern_params(version)),
            expect_id=1,
            read_error_statuses=frozenset({400, 404}),
        )
        if resp is None:
            return None
        discover: dict[str, Any] = {"status": resp.status_code}
        if resp.status_code in (401, 403):
            return _TransportResult(
                auth_required=True,
                init_status=init_status,
                www_authenticate=resp.headers.get("www-authenticate"),
                discover=discover,
            )
        error = _jsonrpc_error(resp.data)
        if error is not None:
            discover["jsonrpc_error"] = error
            if resp.status_code == 200 and _is_auth_error(error):
                return _TransportResult(
                    auth_required=True,
                    init_status=init_status,
                    www_authenticate=resp.headers.get("www-authenticate"),
                    discover=discover,
                )
            if error["code"] not in _MODERN_ERROR_CODES:
                return None
            if error["code"] != _UNSUPPORTED_PROTOCOL_VERSION:
                return _TransportResult(
                    auth_required=False,
                    init_status=init_status,
                    incomplete=f"`server/discover` returned JSON-RPC error {error['code']}"
                    + (f": {error['message']}" if error["message"] else ""),
                    protocol_era="modern",
                    discover=discover,
                )
            err_data = resp.data["error"].get("data")
            supported = _bounded_versions(err_data.get("supported") if isinstance(err_data, dict) else None)
            discover["supported_versions"] = supported or []
            common = [v for v in _MODERN_PROTOCOL_VERSIONS if v in (supported or []) and v not in tried]
            if common:
                version = common[0]
                continue
            return _TransportResult(
                auth_required=False,
                init_status=init_status,
                incomplete="no MCP protocol version in common: the server supports "
                + (", ".join(supported) if supported else "(none listed)")
                + "; the probe speaks "
                + ", ".join(_MODERN_PROTOCOL_VERSIONS)
                + f" and {_PROTOCOL_VERSION} or earlier",
                protocol_era="modern",
                discover=discover,
            )
        result = _extract_jsonrpc_result(resp.data) if resp.status_code == 200 else None
        supported = _bounded_versions((result or {}).get("supportedVersions"))
        if result is None or supported is None:
            return None  # not a DiscoverResult: not (recognisably) a modern server
        discover["supported_versions"] = supported
        break

    meta = result.get("_meta")
    tools_resp = await _fetch(
        ctx,
        "tools_list",
        "POST",
        url,
        headers=_modern_headers(base_headers, version, "tools/list"),
        content=_jsonrpc_request(2, "tools/list", _modern_params(version)),
        expect_id=2,
    )
    tools_status = tools_resp.status_code if tools_resp is not None else None
    tool_names: list[str] | None = None
    if tools_resp is not None and tools_resp.status_code == 200:
        tool_names = _tool_names(_extract_jsonrpc_result(tools_resp.data))
    return _TransportResult(
        auth_required=False,
        init_status=init_status,
        server_info=_bounded_server_info(meta.get(_META_SERVER_INFO) if isinstance(meta, dict) else None),
        tool_names=tool_names,
        tools_list_status=tools_status,
        protocol_era="modern",
        protocol_version=version,
        discover=discover,
        handshake="server/discover",
        handshake_status=resp.status_code,
    )


def _is_auth_error(error: dict[str, Any]) -> bool:
    """Whether a JSON-RPC error to `initialize` clearly says credentials are missing/refused."""
    return bool(_AUTH_ERROR_RE.search(error.get("message") or ""))


def _tool_names(tools_result: dict[str, Any] | None) -> list[str] | None:
    if tools_result is None:
        return None
    tools = tools_result.get("tools", [])
    if not isinstance(tools, list):
        return []
    names: list[str] = []
    for tool in tools:
        if len(names) >= MAX_TOOL_NAMES:
            break
        # Non-string names (123, null, lists) are dropped: they would raise later in join/regex.
        name = tool.get("name") if isinstance(tool, dict) else None
        if isinstance(name, str):
            names.append(name[:MAX_TOOL_NAME_CHARS])
    return names


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    port = parts.port or {"http": 80, "https": 443}.get(scheme)
    return scheme, (parts.hostname or "").lower(), port


async def _hop_refusal(url: str, allow_private: bool) -> str | None:
    """Why a server-supplied follow-up URL must not be requested, or None if it may be."""
    problem = probe_url_problem(url)
    if problem is not None:
        return f"invalid URL: {problem}"
    try:
        await check_target_allowed(url, allow_private=allow_private)
    except PrivateTargetError as exc:
        return str(exc)
    return None


@dataclass
class _LegacyProgress:
    """How far the legacy session got, so a cut-short session still reports what it saw."""

    hop: str = "sse_stream"
    result: _TransportResult | None = None


async def _probe_legacy_sse(url: str, ctx: _ProbeContext) -> _TransportResult | None:
    """Legacy MCP HTTP+SSE transport: GET an SSE stream, read an `endpoint` event naming
    the POST URL for JSON-RPC requests, then read replies back over the same stream.

    The whole session shares one deadline-bounded stream; if the deadline or a byte cap
    cuts it, whatever was already learned (e.g. `initialize` accepted anonymously) is kept."""
    progress = _LegacyProgress()
    if ctx.remaining() <= 0:
        ctx.note_deadline(progress.hop)
        return None
    try:
        async with asyncio.timeout_at(ctx.deadline_at):
            return await _legacy_session(url, ctx, progress)
    except TimeoutError:
        ctx.note_deadline(progress.hop)
    except StreamLimitError as exc:
        ctx.note_limit(progress.hop, exc.limit, str(exc))
    except httpx.HTTPError:
        pass
    except httpx.InvalidURL as exc:
        ctx.refused_hops.append({"hop": progress.hop, "reason": f"invalid URL: {exc}"})
    return progress.result


async def _legacy_session(url: str, ctx: _ProbeContext, progress: _LegacyProgress) -> _TransportResult | None:
    origin = f"{urlsplit(url).scheme}://{urlsplit(url).netloc}"
    sse_url = url if url.rstrip("/").endswith("/sse") else origin + "/sse"
    limits = ctx.limits
    async with ctx.client.stream(
        "GET", sse_url, headers={"Accept": "text/event-stream"}, timeout=ctx.timeout
    ) as resp:
        if resp.status_code in (401, 403):
            return _TransportResult(
                auth_required=True,
                init_status=None,
                sse_status=resp.status_code,
                www_authenticate=resp.headers.get("www-authenticate"),
            )
        if resp.status_code != 200 or not _is_event_stream(resp):
            return None
        # From here on the anonymous stream itself is the evidence; it is replaced by what the
        # session shows next, and kept if the deadline or a cap cuts the session.
        result = progress.result = _TransportResult(
            auth_required=None,
            init_status=None,
            legacy_stream_only="legacy SSE stream sent no `endpoint` event",
            sse_url=sse_url,
            sse_status=resp.status_code,
        )
        lines = iter_capped_lines(
            resp.aiter_bytes(),
            max_line_bytes=limits.max_sse_event_bytes,
            max_total_bytes=limits.max_sse_stream_bytes,
        )
        events = iter_sse_events(lines, max_event_bytes=limits.max_sse_event_bytes)

        endpoint: str | None = None
        async for ev in events:
            if ev.event == "endpoint":
                endpoint = ev.data
                break
        if endpoint is None:
            return result

        # The endpoint comes from the probed server: never let it move the probe to
        # another origin, and vet it like the user URL. A malformed one ("http://[::1",
        # port out of range) makes urljoin/urlsplit raise ValueError; refuse it instead.
        reason: str | None = None
        message_url = ""
        try:
            message_url = urljoin(sse_url, endpoint)
            if _origin(message_url) != _origin(sse_url):
                reason = "SSE message endpoint is not on the same origin as the SSE stream"
        except ValueError as exc:
            reason = f"SSE message endpoint is not a valid URL: {exc}"
        if reason is None:
            reason = await _hop_refusal(message_url, ctx.allow_private)
        if reason is not None:
            ctx.refused_hops.append({"hop": "sse_message_endpoint", "reason": reason})
            return None

        json_headers = {"Content-Type": "application/json"}
        progress.hop = "legacy_initialize"
        result.legacy_stream_only = "legacy SSE `initialize` got no HTTP reply"
        init_resp = await _request(
            ctx,
            progress.hop,
            "POST",
            message_url,
            headers=json_headers,
            content=_jsonrpc_request(1, "initialize", _INITIALIZE_PARAMS),
            read_body=False,
        )
        if init_resp.status_code in (401, 403):
            return _TransportResult(
                auth_required=True,
                init_status=init_resp.status_code,
                sse_status=resp.status_code,
                www_authenticate=init_resp.headers.get("www-authenticate"),
            )
        if init_resp.status_code >= 400:
            return _TransportResult(
                auth_required=False,
                init_status=init_resp.status_code,
                sse_status=resp.status_code,
                incomplete=f"legacy SSE `initialize` returned HTTP {init_resp.status_code}",
            )
        result.init_status = init_resp.status_code
        result.protocol_era = "legacy"
        result.legacy_stream_only = (
            f"legacy SSE `initialize` got HTTP {init_resp.status_code} but no JSON-RPC result on the stream"
        )
        # A 2xx to the POST only means the message was queued: anonymous access is shown by the
        # `initialize` result on the stream, not by the POST status.
        init_reply = await _read_matching_message(events, expect_id=1)
        init_result = _extract_jsonrpc_result(init_reply)
        if init_result is None:
            result.jsonrpc_error = _jsonrpc_error(init_reply)
            return result
        result.auth_required = False
        result.legacy_stream_only = None
        result.server_info = _bounded_server_info(init_result.get("serverInfo"))
        result.negotiated_protocol_version = _bounded_protocol_version(init_result.get("protocolVersion"))
        result.protocol_version = result.negotiated_protocol_version

        progress.hop = "legacy_tools_list"
        tools_resp = await _request(
            ctx,
            progress.hop,
            "POST",
            message_url,
            headers=json_headers,
            content=_jsonrpc_request(2, "tools/list", {}),
            read_body=False,
        )
        result.tools_list_status = tools_resp.status_code
        if tools_resp.status_code < 400:
            tools_reply = await _read_matching_message(events, expect_id=2)
            result.tool_names = _tool_names(_extract_jsonrpc_result(tools_reply))
        return result


async def _read_matching_message(events: Any, *, expect_id: int, max_events: int = 10) -> Any:
    """The JSON-RPC response (result or error) to `expect_id` from the next `max_events` SSE
    events, or None."""
    seen = 0
    async for ev in events:
        seen += 1
        if ev.event == "message":
            try:
                data = json.loads(ev.data)
            except _INVALID_JSON:
                continue
            if _is_response_to(data, expect_id):
                return data
        if seen >= max_events:
            break
    return None


def _well_known_url(identifier: str, suffix: str) -> str:
    """`/.well-known/<suffix>` inserted between the host and the path (RFC 8414 §3.1, RFC 9728
    §3.1), after any terminating `/` is removed: `https://as.test/tenant1` ->
    `https://as.test/.well-known/<suffix>/tenant1`. No path gives the plain origin form."""
    parts = urlsplit(identifier)
    path = parts.path.rstrip("/")
    return urlunsplit((parts.scheme, parts.netloc, f"/.well-known/{suffix}{path}", parts.query, ""))


def _as_metadata_url(issuer: str) -> str | None:
    """The RFC 8414 metadata URL of `issuer`, or None for an unusable issuer
    (not http(s), no host, userinfo, query or fragment)."""
    try:
        parts = urlsplit(issuer.strip())
        _ = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    if parts.query or parts.fragment or "?" in issuer or "#" in issuer or "@" in parts.netloc:
        return None
    return _well_known_url(urlunsplit(parts), "oauth-authorization-server")


def _protected_resource_metadata_urls(url: str) -> list[str]:
    """Where to look for the RFC 9728 metadata of the MCP endpoint `url`: the path-inserted form
    first, then the origin form as a fallback."""
    parts = urlsplit(url)
    urls = [_well_known_url(url, "oauth-protected-resource")]
    origin_url = f"{parts.scheme}://{parts.netloc}/.well-known/oauth-protected-resource"
    if origin_url not in urls:
        urls.append(origin_url)
    return urls


async def _discover_oauth_metadata(url: str, ctx: _ProbeContext) -> dict[str, Any] | None:
    accept_json = {"Accept": "application/json"}
    data: Any = None
    for metadata_url in _protected_resource_metadata_urls(url):
        hop = "oauth_protected_resource"
        vetting = await _bounded(ctx, hop, partial(_hop_vetting, metadata_url, ctx.allow_private))
        if vetting is None:
            return None  # deadline reached while vetting; already noted
        if vetting[0] is not None:
            ctx.refused_hops.append({"hop": hop, "reason": vetting[0]})
            continue
        resp = await _fetch(ctx, hop, "GET", metadata_url, headers=accept_json)
        if resp is None and ctx.deadline_hit:
            return None
        if resp is not None and resp.status_code == 200:
            data = resp.data
            break
    if not isinstance(data, dict):
        return None

    # Evidence gets the bounded copy; the second hop still reads the raw first entry.
    out: dict[str, Any] = {"protected_resource": _bounded_oauth_metadata(data)}
    auth_servers = data.get("authorization_servers")
    if isinstance(auth_servers, list) and auth_servers and isinstance(auth_servers[0], str):
        hop = "oauth_authorization_server"
        as_meta_url = _as_metadata_url(auth_servers[0])
        reason: str | None
        if as_meta_url is None:
            reason = "authorization server issuer is not a plain http(s) URL"
        else:
            checked = as_meta_url
            vetting = await _bounded(ctx, hop, lambda: _hop_vetting(checked, ctx.allow_private))
            if vetting is None:
                return out  # deadline reached while vetting; already noted
            reason = vetting[0]
        if reason is not None or as_meta_url is None:
            ctx.refused_hops.append({"hop": hop, "reason": reason or ""})
            return out
        as_resp = await _fetch(ctx, hop, "GET", as_meta_url, headers=accept_json)
        if as_resp is not None and as_resp.status_code == 200 and isinstance(as_resp.data, dict):
            out["authorization_server"] = _bounded_oauth_metadata(as_resp.data)
    return out


async def _hop_vetting(url: str, allow_private: bool) -> tuple[str | None]:
    """`_hop_refusal` wrapped so that "allowed" (None) is distinguishable from "cut" in `_bounded`."""
    return (await _hop_refusal(url, allow_private),)


def _score(findings: list[McpFinding]) -> int:
    score = 100
    for finding in findings:
        score -= _SEVERITY_PENALTY.get(finding.severity, 0)
    return max(0, min(100, score))


def _status_for(findings: list[McpFinding]) -> ProbeStatus:
    if any(f.severity in ("critical", "high") for f in findings):
        return "fail"
    if findings:
        return "warn"
    return "ok"
