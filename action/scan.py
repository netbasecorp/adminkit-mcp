#!/usr/bin/env python3
"""GitHub Action entrypoint for the AdminKit MCP scan action.

This file holds no scanning logic of its own: it calls
`adminkit_mcp.probe.mcp_probe.probe_mcp_endpoint` (the same anonymous-only,
read-only probe shipped in `mcp/`, pinned to this action's own git ref), then
formats the result as a GitHub Actions job summary + outputs and exits
non-zero according to `--fail-on`.

Everything the scanned server says (tool names end up in finding titles/details) is untrusted.
The summary is printed to stdout, where the runner executes any line starting with `::` as a
workflow command (`::add-mask::`, `::stop-commands::`, `::error::`...), and any line containing the
legacy `##[command]` form anywhere in it. So every text field is stripped of control characters
(C0, DEL, C1 incl. NEL, U+2028/U+2029) before it is printed or written anywhere, a line that would
still start with `::` is escaped, every `##[` is escaped, and each `GITHUB_OUTPUT` value is checked
to be a single line.

The scanned URL itself may carry credentials (`https://user:token@host/...`, `?api_key=...`):
every URL in printed or output text (the URL line, the probe's summary and finding details) is
reduced to `scheme://host[:port]/path` before it leaves this script.

The whole probe runs under an overall `--timeout-seconds` bound (default 60, 5..600): a
slow or hostile endpoint must not be able to hold a CI job until GitHub's 6 h job limit.
The probe's own overall deadline is set just under that bound, so the probe normally stops
itself and reports which hop was cut; `asyncio.wait_for` is only the backstop. A timed-out
scan, or a partial scan whose evidence shows the probe's deadline cut a hop, is reported as
status `error` and, like any other scan that could not complete, fails the step regardless of
`--fail-on`.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
import unicodedata
from dataclasses import replace
from urllib.parse import urlsplit, urlunsplit

from adminkit_mcp.probe.mcp_probe import McpProbeResult, probe_mcp_endpoint

_FAIL_ON_CHOICES = ("none", "warning", "critical")
TIMEOUT_DEFAULT_SECONDS = 60
TIMEOUT_MIN_SECONDS = 5
TIMEOUT_MAX_SECONDS = 600
# The probe deadline is this much shorter than timeout-seconds, so the probe (deadline plus its
# own 0.5 s grace) finishes and reports the cut hop before the outer wait_for fires.
PROBE_DEADLINE_MARGIN_SECONDS = 1.0


def _timeout_seconds(value: str) -> int:
    try:
        seconds = int(value.strip())
    except ValueError:
        raise argparse.ArgumentTypeError(f"timeout-seconds must be an integer, got {value!r}") from None
    if not TIMEOUT_MIN_SECONDS <= seconds <= TIMEOUT_MAX_SECONDS:
        raise argparse.ArgumentTypeError(
            f"timeout-seconds must be between {TIMEOUT_MIN_SECONDS} and {TIMEOUT_MAX_SECONDS}, got {seconds}"
        )
    return seconds


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Scan an MCP endpoint for anonymous-access exposure.")
    parser.add_argument("--url", required=True, help="MCP endpoint URL to scan")
    parser.add_argument("--fail-on", choices=_FAIL_ON_CHOICES, default="critical")
    parser.add_argument("--allow-private", action="store_true")
    parser.add_argument(
        "--timeout-seconds",
        type=_timeout_seconds,
        default=TIMEOUT_DEFAULT_SECONDS,
        help=(
            f"overall scan time bound in seconds ({TIMEOUT_MIN_SECONDS}..{TIMEOUT_MAX_SECONDS}, "
            f"default {TIMEOUT_DEFAULT_SECONDS})"
        ),
    )
    return parser.parse_args(argv)


def _should_fail(result: McpProbeResult, fail_on: str) -> bool:
    """Maps `fail-on` onto the probe's own ok/warn/fail status (spec §18.8); a scan
    that could not reach the target at all always fails the step, independent of
    `fail-on`, since that is a different signal than "findings below threshold"."""
    if result.status == "error":
        return True
    if fail_on == "none":
        return False
    if fail_on == "warning":
        return result.status in ("warn", "fail")
    return result.status == "fail"  # "critical": any high/critical finding


def _clean(text: object) -> str:
    """Replaces every control / line-breaking character with a space, so target text can never
    start a new log line (and with it a `::` workflow command) or smuggle terminal escapes."""
    # Cc is exactly C0 (incl. \r, \n, ESC), DEL and C1 (incl. NEL); Zl/Zp are U+2028/U+2029.
    return "".join(" " if unicodedata.category(ch) in ("Cc", "Zl", "Zp") else ch for ch in str(text))


# Same idea as edge/mcp-gateway's `_url_without_secrets` (copied, not imported: this action only
# installs mcp/). Matches up to whitespace/quotes/brackets, so `_clean` must run first.
_URL_IN_TEXT = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s'\"<>`|]+")


def _url_without_secrets(url: str) -> str:
    """`scheme://host[:port]/path` of a URL: userinfo, query and fragment dropped. A URL that does
    not parse (or has no host) becomes `<url>`, never echoed."""
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return "<url>"
    if not host:
        return "<url>"
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def _scrub(text: object) -> str:
    """`_clean`, then every URL in the text reduced by `_url_without_secrets`."""
    return _URL_IN_TEXT.sub(lambda m: _url_without_secrets(m.group(0)), _clean(text))


def _sanitize_result(result: McpProbeResult) -> McpProbeResult:
    """Copy of `result` with every printed/output text field cleaned (see `_clean`) and every URL
    in it stripped of userinfo, query and fragment (see `_scrub`)."""
    return replace(
        result,
        url=_url_without_secrets(_clean(result.url).strip()),
        summary=_scrub(result.summary),
        findings=[
            replace(
                f,
                id=_scrub(f.id),
                title=_scrub(f.title),
                detail=_scrub(f.detail),
                fix_hint=_scrub(f.fix_hint),
            )
            for f in result.findings
        ],
    )


def _neutralize_commands(text: str) -> str:
    """Escapes any line that would start (after whitespace) with `::`, the runner's command prefix,
    and every `##[`: the runner still parses the legacy `##[command]data` form, found anywhere in a
    line (`ActionCommand.TryParse`, `message.IndexOf("##[")`), so a tool named `x ##[add-mask]y`
    would run mid-line. `#\\#[` no longer matches and still renders as `##[` in Markdown."""
    return "\n".join(
        line.replace("::", "\\::", 1) if line.lstrip().startswith("::") else line
        for line in text.replace("##[", "#\\#[").split("\n")
    )


def _md_escape(text: str) -> str:
    return _clean(text).replace("|", "\\|")


def _summary_markdown(result: McpProbeResult, *, api_key_configured: bool) -> str:
    lines = [
        "## AdminKit MCP scan",
        "",
        f"- URL: `{_clean(result.url).replace('`', '%60')}`",
        f"- Status: **{_clean(result.status)}**",
        f"- Score: {result.score if result.score is not None else 'n/a'}",
        f"- AdminKit API key configured: {api_key_configured} "
        "(reserved for future dashboard submission; not used by this scan)",
        f"- {_clean(result.summary)}",
        "",
    ]
    if result.findings:
        lines.append("| Finding | Severity | Evidence | Fix |")
        lines.append("| --- | --- | --- | --- |")
        for finding in result.findings:
            lines.append(
                f"| {_md_escape(finding.title)} | {_md_escape(finding.severity)} "
                f"| {_md_escape(finding.detail)} | {_md_escape(finding.fix_hint)} |"
            )
    else:
        lines.append("No findings.")
    return _neutralize_commands("\n".join(lines)) + "\n"


def _write_github_output(path: str, result: McpProbeResult, findings_json: str) -> None:
    score = "" if result.score is None else str(result.score)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(_output_line("score", score))
        fh.write(_output_line("findings-json", findings_json))


def _output_line(key: str, value: str) -> str:
    """One `key=value` line for GITHUB_OUTPUT. A value with a line break could add or override
    outputs (or open a `key<<DELIMITER` block), so any that slips through is replaced."""
    return f"{key}={_clean(value)}\n"


def _timed_out_message(timeout_seconds: float) -> str:
    return (
        f"Scan timed out after {timeout_seconds:g} s (timeout-seconds) before the endpoint "
        "finished answering; the step fails regardless of fail-on."
    )


def _deadline_cut(result: McpProbeResult) -> bool:
    """Whether the probe's own deadline cut (or skipped) any hop, per its evidence limits."""
    limits = result.evidence.get("limits")
    if not isinstance(limits, list):
        return False
    return any(isinstance(note, dict) and note.get("limit") == "deadline" for note in limits)


async def _run(url: str, *, allow_private: bool, timeout_seconds: float) -> tuple[McpProbeResult, bool]:
    """Returns (result, timed_out). On timeout the probe task is cancelled and an `error`
    result is synthesised, so the summary/outputs are still written. A result the probe's own
    deadline cut short is incomplete, so it becomes `error` too (findings it did gather are
    kept for the summary; the score is dropped since it would rate a partial scan)."""
    probe_deadline = max(timeout_seconds - PROBE_DEADLINE_MARGIN_SECONDS, 1.0)
    try:
        result = await asyncio.wait_for(
            probe_mcp_endpoint(url, allow_private=allow_private, deadline=probe_deadline), timeout_seconds
        )
    except TimeoutError:
        return McpProbeResult(
            url=url, status="error", summary=_timed_out_message(timeout_seconds), score=None
        ), True
    if _deadline_cut(result):
        return replace(
            result,
            status="error",
            summary=f"{_timed_out_message(timeout_seconds)} ({result.summary})",
            score=None,
        ), False
    return result, False


def _run_bounded(url: str, *, allow_private: bool, timeout_seconds: float) -> tuple[McpProbeResult, bool]:
    # Not asyncio.run(): it joins the default executor on exit, so a resolver thread stuck in
    # getaddrinfo would keep the step alive past the timeout. loop.close() does not wait for it.
    loop = asyncio.new_event_loop()
    try:
        outcome = loop.run_until_complete(
            _run(url, allow_private=allow_private, timeout_seconds=timeout_seconds)
        )
        loop.run_until_complete(loop.shutdown_asyncgens())
        return outcome
    finally:
        loop.close()


def run(argv: list[str] | None = None) -> tuple[int, bool]:
    """Runs the scan; returns (exit code, timed_out)."""
    args = _parse_args(argv)
    result, timed_out = _run_bounded(
        args.url, allow_private=args.allow_private, timeout_seconds=args.timeout_seconds
    )

    result = _sanitize_result(result)
    # ensure_ascii: the JSON stays plain ASCII on one line, whatever the target sent.
    findings_json = json.dumps([f.to_dict() for f in result.findings], ensure_ascii=True)
    summary = _summary_markdown(result, api_key_configured=bool(os.environ.get("ADMINKIT_API_KEY")))
    print(summary)  # noqa: T201 -- also visible as plain step output, not just the job summary

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(summary)

    output_path = os.environ.get("GITHUB_OUTPUT")
    if output_path:
        _write_github_output(output_path, result, findings_json)

    return (1 if _should_fail(result, args.fail_on) else 0), timed_out


def main(argv: list[str] | None = None) -> int:
    return run(argv)[0]


if __name__ == "__main__":
    code, timed_out = run()
    if timed_out:
        # A cancelled probe may leave a non-daemon resolver thread blocked in getaddrinfo, which
        # the interpreter would join at exit. Summary and outputs are already written and closed.
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(code)
    sys.exit(code)
