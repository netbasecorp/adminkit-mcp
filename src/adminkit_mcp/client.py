"""Thin HTTP client over the live AdminKit Check API, with a resilience fallback to the
live site Pages Functions for when a route is unreachable (spec section 6.1, job brief).
The API key, when set, is attached as a header and never logged or echoed back in any
tool output.
"""

from __future__ import annotations

import asyncio
import math
import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from types import TracebackType
from typing import Any, NoReturn, Self

import httpx

from adminkit_mcp import __version__
from adminkit_mcp.bounds import MAX_MESSAGE_LENGTH, MAX_RESPONSE_BYTES
from adminkit_mcp.config import Settings, hosted_upstream_budget_per_minute
from adminkit_mcp.jsonbody import response_json
from adminkit_mcp.ratelimit import RateLimiter
from adminkit_mcp.upstream import HostedBusy, UpstreamBudget

API_KEY_HEADER = "X-API-Key"
USER_AGENT = f"adminkit-mcp/{__version__}"


class ApiUnavailable(Exception):
    """Raised when the Check API returns 404/501 for a route: not shipped yet (e.g. `dnsbl`),
    or a live route that is temporarily unreachable."""

    def __init__(self, status_code: int, detail: str = "") -> None:
        super().__init__(f"AdminKit API returned {status_code}: {detail}")
        self.status_code = status_code
        self.detail = detail


class ApiOutage(ApiUnavailable):
    """Raised when the Check API cannot be reached at all (`httpx.TransportError`: connect
    refused, DNS failure, timeout) or answers with a 5xx. Subclasses `ApiUnavailable`, so every
    tool that already falls back to the site function on 404/501 also falls back on an outage.

    `status_code` is the 5xx code, or 0 when no response arrived; `response` is the 5xx
    response (None for a transport error), for callers that give some 5xx codes a documented
    meaning (e.g. `/v1/ai/explain`'s 502/503)."""

    def __init__(self, status_code: int, detail: str = "", *, response: httpx.Response | None = None) -> None:
        super().__init__(status_code, detail)
        self.response = response


class ApiRateLimited(httpx.HTTPStatusError):
    """Raised on HTTP 429 from the Check API or the fallback site. Subclasses
    `httpx.HTTPStatusError`, so existing `except httpx.HTTPStatusError` handlers keep working.

    `retry_after_seconds` is the wait the server announced (see `retry_after_seconds()` for the
    precedence), or None when it did not say. The client never sleeps or retries on its own;
    the caller decides whether to wait.
    """

    def __init__(self, response: httpx.Response) -> None:
        self.retry_after_seconds = retry_after_seconds(response)
        self.detail = problem_detail(response)
        super().__init__(
            rate_limited_message(self.retry_after_seconds), request=response.request, response=response
        )

    @property
    def message(self) -> str:
        return rate_limited_message(self.retry_after_seconds)


def rate_limited_message(seconds: int | None) -> str:
    """The text every tool uses for a 429: says it was rate limited and, when known, the wait."""
    if seconds is None:
        return "Rate limited by the AdminKit API (HTTP 429); no retry time was given, retry later."
    return f"Rate limited by the AdminKit API (HTTP 429); retry in {seconds} s."


def retry_after_seconds(response: httpx.Response, *, now: datetime | None = None) -> int | None:
    """The wait a 429 response announces, in whole seconds, or None when it says nothing usable.

    Precedence: `Retry-After` header (delta-seconds or an HTTP-date) -> problem body
    `retry_after_seconds` -> `RateLimit-Reset` header (delta-seconds) -> None. Never invents a
    wait: an unparsable value falls through to the next source.
    """
    header = _retry_after_header(response.headers.get("Retry-After"), now=now)
    if header is not None:
        return header
    body = _body_retry_after(response)
    if body is not None:
        return body
    return _delta_seconds(response.headers.get("RateLimit-Reset"))


# Longest accepted delta-seconds value (same cap as the Python SDK's `_parsing._MAX_DIGITS`):
# fits an int64, rejects absurd waits, and keeps `int()` far below Python's 4300-digit
# conversion limit, which raises ValueError.
_MAX_DIGITS = 18
_DELTA_SECONDS = re.compile(rf"[0-9]{{1,{_MAX_DIGITS}}}")


def _delta_seconds(raw: str | None) -> int | None:
    """`raw` (surrounding whitespace ignored) as 1-18 ASCII digits, else None."""
    if raw is None:
        return None
    value = raw.strip()
    return int(value) if _DELTA_SECONDS.fullmatch(value) else None


def _retry_after_header(raw: str | None, *, now: datetime | None) -> int | None:
    if raw is None:
        return None
    delta = _delta_seconds(raw)
    if delta is not None:
        return delta
    try:
        when = parsedate_to_datetime(raw.strip())
    except (TypeError, ValueError, IndexError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    remaining = (when - (now or datetime.now(UTC))).total_seconds()
    return max(0, math.ceil(remaining))


def _body_retry_after(response: httpx.Response) -> int | None:
    try:
        payload = response_json(response)
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    value = payload.get("retry_after_seconds")
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return math.ceil(value)


_MAX_ERROR_DETAIL = MAX_MESSAGE_LENGTH

# Fixed `ApiOutage.detail` texts for the client-side bounds (never derived from the response).
RESPONSE_TOO_LARGE = f"response body exceeds {MAX_RESPONSE_BYTES // (1024 * 1024)} MiB"
RESPONSE_ENCODED = "response body uses a Content-Encoding other than identity"
DEADLINE_EXCEEDED = "request exceeded its overall timeout"


def _declared_too_large(response: httpx.Response) -> bool:
    declared = response.headers.get("Content-Length", "").strip()
    # More than 18 digits is over the cap anyway (and stays far below int()'s digit limit).
    return (
        declared.isascii()
        and declared.isdigit()
        and (len(declared) > 18 or int(declared) > MAX_RESPONSE_BYTES)
    )


def _is_encoded(response: httpx.Response) -> bool:
    return response.headers.get("Content-Encoding", "").strip().lower() not in ("", "identity")


def _over_cap(response: httpx.Response, detail: str = RESPONSE_TOO_LARGE) -> None:
    """A body over `MAX_RESPONSE_BYTES` (or one that cannot be bounded, `RESPONSE_ENCODED`):
    `ApiOutage` on a 2xx (there is nothing usable to parse); on any other status the body is
    dropped (left empty) so the status handling of `call_api` / `call_site` still applies (a 429
    stays rate-limited, a 404 unavailable)."""
    if 200 <= response.status_code < 300:
        raise ApiOutage(0, detail)
    response._content = b""


async def _read_capped(response: httpx.Response) -> None:
    """`response.aread()` that refuses a declared `Content-Length` over the cap before reading and
    stops as soon as the body passes it, so at most one chunk over the cap is held.

    The bytes counted are the bytes on the wire: `_send` asks for `Accept-Encoding: identity`,
    and a body with any other `Content-Encoding` is refused unread like an oversize one (so httpx
    never picks a decompressor), because httpx inflates each compressed read with no limit and a
    gzip bomb would blow far past the cap inside one decoded chunk."""
    if _is_encoded(response):
        _over_cap(response, RESPONSE_ENCODED)
        return
    if _declared_too_large(response):
        _over_cap(response)
        return
    chunks: list[bytes] = []
    total = 0
    async for chunk in response.aiter_bytes():
        total += len(chunk)
        if total > MAX_RESPONSE_BYTES:
            _over_cap(response)
            return
        chunks.append(chunk)
    response._content = b"".join(chunks)


def _overall_seconds(http: httpx.AsyncClient) -> float | None:
    """The whole-request budget of `http`: its largest configured timeout phase (all equal to
    `Settings.timeout_seconds` for `from_settings`), None when it has no timeout at all."""
    timeout = http.timeout
    values = [v for v in (timeout.connect, timeout.read, timeout.write, timeout.pool) if v is not None]
    return max(values) if values else None


def problem_detail(response: httpx.Response) -> str | None:
    """Agent-safe RFC 9457 problem `detail` (else `title`) of an error response: only a
    non-blank string, stripped and truncated to `_MAX_ERROR_DETAIL` chars. None when the body is
    not a JSON object or carries neither as a string -- a FastAPI 422 `detail` list or any other
    non-string is never repr()'d into a tool result."""
    try:
        payload = response_json(response)
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    for key in ("detail", "title"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()[:_MAX_ERROR_DETAIL]
    return None


def error_detail(response: httpx.Response) -> str:
    """Agent-safe text for an error response: `problem_detail`, or a fixed "AdminKit API
    returned HTTP <code>" message. The raw body is never used, so a CDN/proxy HTML error page is
    not echoed into a tool result."""
    return problem_detail(response) or f"AdminKit API returned HTTP {response.status_code}"


class AdminKitClient:
    """Owns the two httpx clients (API, fallback site) and a shared rate limiter.

    `upstream_budget` is set only for the public hosted endpoint (plan row A14): every Check
    API call must then fit that shared budget (`HostedBusy` otherwise, no request sent), and a
    429 from the API or the site becomes `HostedBusy` too, so hosted users see "endpoint busy,
    retry in N s" rather than a raw upstream rate limit.

    Tests inject their own `httpx.AsyncClient` instances (built with a `MockTransport`)
    instead of calling `from_settings`, so no real network call is ever reachable.
    """

    def __init__(
        self,
        api_client: httpx.AsyncClient,
        site_client: httpx.AsyncClient,
        *,
        rate_limiter: RateLimiter | None = None,
        upstream_budget: UpstreamBudget | None = None,
    ) -> None:
        self._api_client = api_client
        self._site_client = site_client
        self._rate_limiter = rate_limiter or RateLimiter(rate=5.0, burst=5.0)
        self._upstream_budget = upstream_budget

    @classmethod
    def from_settings(cls, settings: Settings) -> Self:
        # `_send` forces identity on every request anyway; set here too so the clients' own
        # defaults never offer a compressed reply (httpx's default is gzip, deflate, br, zstd).
        headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
        if settings.api_key:
            headers[API_KEY_HEADER] = settings.api_key
        api_client = httpx.AsyncClient(
            base_url=settings.api_base, headers=headers, timeout=settings.timeout_seconds
        )
        site_client = httpx.AsyncClient(
            base_url=settings.site_base,
            headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"},
            timeout=settings.timeout_seconds,
        )
        # At least one token of burst: a bucket smaller than one token (rate < 1/s) never
        # admits a request, so every call would wait forever.
        rate = settings.rate_limit_per_second
        rate_limiter = RateLimiter(rate=rate, burst=max(1.0, rate))
        budget = UpstreamBudget(hosted_upstream_budget_per_minute(settings)) if settings.hosted_http else None
        return cls(api_client, site_client, rate_limiter=rate_limiter, upstream_budget=budget)

    @property
    def has_api_key(self) -> bool:
        """Whether an `X-API-Key` is attached to API calls (never exposes the key itself), so
        keyed tools can refuse up front instead of sending an anonymous request."""
        return bool(self._api_client.headers.get(API_KEY_HEADER))

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._api_client.aclose()
        await self._site_client.aclose()

    async def call_api(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        """Call `/v1/...` on the Check API. Raises `ApiUnavailable` on 404/501, `ApiOutage` (a
        subclass of `ApiUnavailable`) on a transport error or any other 5xx, and
        `ApiRateLimited` on 429 (never retried automatically). The request is bounded by `_send`
        (overall deadline, 8 MiB body cap), both reported as `ApiOutage`. In hosted mode raises
        `HostedBusy` instead of sending when the upstream budget is empty, and instead of
        `ApiRateLimited` on a 429."""
        if self._upstream_budget is not None:
            self._upstream_budget.take()
        await self._rate_limiter.acquire()
        try:
            response = await _send(self._api_client, method, path, **kwargs)
        except httpx.TransportError as exc:
            raise ApiOutage(0, type(exc).__name__) from exc
        if response.status_code in (404, 501):
            raise ApiUnavailable(response.status_code, error_detail(response))
        if response.status_code == 429:
            self._raise_rate_limited(response)
        if response.status_code >= 500:
            raise ApiOutage(response.status_code, error_detail(response), response=response)
        response.raise_for_status()
        return response

    async def call_site(self, path: str, params: dict[str, Any] | None = None) -> httpx.Response:
        """Call the fallback live site function (`https://adminkit.net/api/...`). Raises
        `ApiOutage` on a transport error or a 5xx (as `call_api` does), so a tool whose API call
        already failed can report "could not be reached" instead of a raw httpx error, and
        `ApiRateLimited` on 429."""
        await self._rate_limiter.acquire()
        try:
            response = await _send(self._site_client, "GET", path, params=params)
        except httpx.TransportError as exc:
            raise ApiOutage(0, type(exc).__name__) from exc
        if response.status_code == 429:
            self._raise_rate_limited(response)
        if response.status_code >= 500:
            raise ApiOutage(response.status_code, error_detail(response), response=response)
        response.raise_for_status()
        return response

    def _raise_rate_limited(self, response: httpx.Response) -> NoReturn:
        limited = ApiRateLimited(response)
        if self._upstream_budget is not None:
            # Hosted: the 429 is about this server's shared egress (or service key), not the
            # caller, so it is reported as the endpoint being busy, with the upstream's wait.
            wait = limited.retry_after_seconds
            raise HostedBusy("upstream", None if wait is None else max(1, wait)) from None
        raise limited


async def _send(http: httpx.AsyncClient, method: str, path: str, **kwargs: Any) -> httpx.Response:
    """One request on `http`, bounded in time and size: the client's timeout (per socket
    operation in httpx) also becomes an overall deadline covering connect, headers and the full
    body, so a server that trickles bytes cannot hold a tool call open; the body is read through
    `_read_capped`. Past the deadline, or for a 2xx body over the cap (or compressed despite the
    `Accept-Encoding: identity` sent here), raises `ApiOutage` with a fixed message."""
    headers = httpx.Headers(kwargs.pop("headers", None))
    headers["Accept-Encoding"] = "identity"
    request = http.build_request(method, path, headers=headers, **kwargs)
    try:
        async with asyncio.timeout(_overall_seconds(http)):
            response = await http.send(request, stream=True)
            try:
                await _read_capped(response)
            finally:
                await response.aclose()
    except TimeoutError:
        raise ApiOutage(0, DEADLINE_EXCEEDED) from None
    return response
