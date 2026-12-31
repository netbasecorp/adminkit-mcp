"""One way to parse JSON a server sent, for the API client, the tools and the probe.

`json.loads` raises more than `ValueError` on hostile input: CPython's decoder recurses once per
nesting level, so a body like ``b"[" * 100_000`` raises `RecursionError`. Callers here only want
"usable JSON or not", so both helpers turn that into a `ValueError` (the base of
`JSONDecodeError` and `UnicodeDecodeError`, and what `json.loads` raises for an integer literal
over the int max-str-digits limit). Callers keep their existing ``except ValueError`` path.
"""

from __future__ import annotations

import json
from typing import Any

import httpx


def loads(data: str | bytes | bytearray) -> Any:
    """`json.loads(data)`; raises `ValueError` for anything that is not usable JSON, nesting too
    deep for the decoder included."""
    try:
        return json.loads(data)
    except RecursionError:
        raise ValueError("JSON nested too deeply to parse") from None


def response_json(response: httpx.Response) -> Any:
    """`response.json()` with the same guarantee as `loads`: only `ValueError` escapes."""
    try:
        return response.json()
    except RecursionError:
        raise ValueError("JSON nested too deeply to parse") from None
