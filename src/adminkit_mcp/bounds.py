"""Size bounds shared by the HTTP client and the tools: the response body cap, target length limits
and the short echo of rejected values. Same rules as the SDKs' `_bounds` (copied, not imported:
the projects ship separately).
"""

from __future__ import annotations

from typing import Any

#: Largest response body read from the Check API or the site (8 MiB, far above any real answer;
#: same cap as the SDKs' `MAX_RESPONSE_BYTES`).
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
#: Longest DNS name (RFC 1035, presentation form without the root dot) a tool accepts.
MAX_NAME_LENGTH = 253
#: Longest URL a tool accepts.
MAX_URL_LENGTH = 2048
#: Longest server-provided message (site `message`, finding `message`) put into a tool result;
#: the same limit `client.problem_detail` applies to API problem details.
MAX_MESSAGE_LENGTH = 200

# Most characters of a rejected value an error message repeats.
_MAX_ECHO = 64


def describe(value: object) -> str:
    """`value` for an error message in at most about 64 characters: a longer string is described by
    its length only; anything else is its ``repr``, cut and marked ``...`` when longer."""
    if isinstance(value, str | bytes) and len(value) > _MAX_ECHO:
        return f"a {type(value).__name__} of {len(value)} characters"
    text = repr(value)
    return text if len(text) <= _MAX_ECHO else text[:_MAX_ECHO] + "..."


def target_length_problem(name: str, value: object, *, max_length: int) -> str | None:
    """Why a target argument is too long (or not a string) to send, or None. Surrounding
    whitespace and one trailing root dot are not counted. The message never repeats the value."""
    if not isinstance(value, str):
        return f"{name} must be a string."
    core = value.strip()
    if core.endswith("."):
        core = core[:-1]
    if len(core) > max_length:
        return f"{name} must be at most {max_length} characters (got {len(core)}); no request was sent."
    return None


def bounded_message(value: Any) -> str | None:
    """A server-provided message fit for a tool result: a non-blank string, stripped and cut to
    `MAX_MESSAGE_LENGTH` characters; None for anything else (number, list, object, blank)."""
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip()[:MAX_MESSAGE_LENGTH]
