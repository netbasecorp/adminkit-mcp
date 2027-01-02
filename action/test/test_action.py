#!/usr/bin/env python3
"""Exercises `scan.py` (the action's entrypoint) against a local fake MCP server on
127.0.0.1 for every `fail-on` value. No real-host network access, no GitHub-hosted runner.

Run via `test_action.sh`, which sets up a venv with `adminkit-mcp` installed and points
PYTHONPATH at `mcp/tests` so this reuses `fakes.fake_mcp_server` (do not duplicate it).
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any, cast

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
from adminkit_mcp.probe.mcp_probe import McpFinding, McpProbeResult  # noqa: E402
from fakes.fake_mcp_server import FakeMcpConfig, _make_server  # noqa: E402

ACTION_DIR = Path(__file__).resolve().parents[1]
SCAN_PY = ACTION_DIR / "scan.py"
ACTION_YML = ACTION_DIR / "action.yml"

sys.path.insert(0, str(ACTION_DIR))
import network_guard  # noqa: E402 -- test/ (this script's own directory)
import scan  # noqa: E402

GUARD_SITE = Path(__file__).resolve().parent / "guard_site"


def install_network_guard(record_dir: str) -> None:
    """Installs `network_guard` here and, via `guard_site/sitecustomize.py` on PYTHONPATH, in every
    child Python started with this environment (`scan.py` runs); all share one record file."""
    os.environ[network_guard.LOG_ENV] = str(Path(record_dir) / "blocked.log")
    os.environ["PYTHONPATH"] = os.pathsep.join(filter(None, [str(GUARD_SITE), os.environ.get("PYTHONPATH")]))
    network_guard.install()


def start_server(config: FakeMcpConfig) -> tuple[ThreadingHTTPServer, str]:
    server = _make_server(config)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host_raw, port = server.server_address[0], server.server_address[1]
    host = host_raw.decode() if isinstance(host_raw, (bytes, bytearray)) else host_raw
    return server, f"http://{host}:{port}"


def run_scan(
    url: str, fail_on: str, *, allow_private: bool = True, extra_args: tuple[str, ...] = ()
) -> tuple[int, str, dict[str, str]]:
    code, _proc, summary, outputs, _raw = run_scan_full(
        url, fail_on, allow_private=allow_private, extra_args=extra_args
    )
    return code, summary, outputs


def run_scan_full(
    url: str, fail_on: str, *, allow_private: bool = True, extra_args: tuple[str, ...] = ()
) -> tuple[int, subprocess.CompletedProcess[bytes], str, dict[str, str], str]:
    """Like `run_scan`, also returning the process (raw stdout/stderr bytes) and the raw
    GITHUB_OUTPUT text, both undecoded by universal-newline translation."""
    with tempfile.TemporaryDirectory() as tmp:
        summary_path = Path(tmp) / "summary.md"
        output_path = Path(tmp) / "output.txt"
        summary_path.write_text("")
        output_path.write_text("")
        env = dict(os.environ)
        env["GITHUB_STEP_SUMMARY"] = str(summary_path)
        env["GITHUB_OUTPUT"] = str(output_path)
        env["ADMINKIT_API_KEY"] = "dummy-test-key"
        args = [sys.executable, str(SCAN_PY), "--url", url, "--fail-on", fail_on]
        if allow_private:
            args.append("--allow-private")
        args.extend(extra_args)
        proc = subprocess.run(  # noqa: S603 -- fixed, locally-built argv; no shell, no untrusted input
            args, env=env, capture_output=True, timeout=30
        )
        raw_output = output_path.read_bytes().decode("utf-8")
        outputs: dict[str, str] = {}
        for line in raw_output.splitlines():
            if "=" in line:
                key, _, value = line.partition("=")
                outputs[key] = value
        summary = summary_path.read_bytes().decode("utf-8")
        return proc.returncode, proc, summary, outputs, raw_output


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def scan_step_env_and_script(step_id: str = "scan") -> tuple[dict[str, str], str]:
    """Extracts the `env:` mapping and the `run: |` script of the `id: <step_id>` step from action.yml.

    Line-based on purpose (this test venv has no YAML parser): it only needs the block-scalar and
    flat-mapping shapes action.yml actually uses."""
    lines = ACTION_YML.read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == f"id: {step_id}")
    step_indent = len(lines[start]) - len(lines[start].lstrip())
    env: dict[str, str] = {}
    script: list[str] = []
    i = start + 1
    while i < len(lines):
        line = lines[i]
        indent = len(line) - len(line.lstrip())
        if line.strip() and indent < step_indent:
            break
        stripped = line.strip()
        if indent == step_indent and stripped in ("env:", "run: |"):
            block: list[str] = []
            i += 1
            while i < len(lines) and (
                not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > indent
            ):
                block.append(lines[i])
                i += 1
            if stripped == "env:":
                for entry in block:
                    if entry.strip() and not entry.strip().startswith("#"):
                        key, _, value = entry.strip().partition(":")
                        env[key] = value.strip()
            else:
                body_indent = min(len(b) - len(b.lstrip()) for b in block if b.strip())
                script = [b[body_indent:] for b in block]
            continue
        i += 1
    return env, "\n".join(script) + "\n"


def render_expressions(
    text: str, inputs: dict[str, str], step_outputs: dict[str, str] | None = None
) -> str:
    """What the Actions runner does before a step starts: textually replace every
    `${{ inputs.<name> }}` / `${{ steps.<id>.outputs.<name> }}` / `${{ github.action_path }}`
    with its value, no quoting. `step_outputs` is keyed "<id>.<name>"."""

    def sub(match: re.Match[str]) -> str:
        expr = match.group(1)
        if expr.startswith("inputs."):
            return inputs[expr.removeprefix("inputs.")]
        if expr.startswith("steps.") and ".outputs." in expr:
            step, _, name = expr.removeprefix("steps.").partition(".outputs.")
            return (step_outputs or {})[f"{step}.{name}"]
        if expr == "github.action_path":
            return str(ACTION_DIR)
        raise AssertionError(f"unexpected expression in action step: {expr}")

    return re.sub(r"\$\{\{\s*([^}]+?)\s*\}\}", sub, text)


def write_argv_shim(path: Path, log: Path) -> Path:
    """An executable stand-in for an interpreter that only records its argv (as JSON) to `log`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f"#!{sys.executable}\nimport json, sys\n"
        f"open({str(log)!r}, 'w').write(json.dumps(sys.argv[1:]))\n"
    )
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_scan_step_does_not_execute_shell_in_inputs() -> None:
    """A url input crafted to break out of a double-quoted shell string must reach scan.py as one
    literal argv entry, not run as a command. Runs the step's real `run:` script under bash with
    GitHub's expression substitution emulated and a `python` shim that only records its argv."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        marker = tmp_path / "pwned"
        payload = f'";touch {marker};"'
        inputs = {
            "url": payload,
            "fail-on": f'critical";touch {marker};"',
            "allow-private": f'true" ]; touch {marker}; [ "',
            "api-key": "dummy-test-key",
            "timeout-seconds": f'60";touch {marker};"',
        }
        env_block, script = scan_step_env_and_script()

        argv_log = tmp_path / "argv.json"
        venv_python = write_argv_shim(tmp_path / "venv" / "bin" / "python", argv_log)
        # A bare `python` on PATH is the caller's job Python; the scan step must not use it.
        path_python_log = tmp_path / "path-python.json"
        shim_dir = tmp_path / "bin"
        write_argv_shim(shim_dir / "python", path_python_log)
        step_outputs = {"install.python": str(venv_python)}

        env = {
            "PATH": f"{shim_dir}{os.pathsep}{os.environ.get('PATH', '')}",
            "GITHUB_ACTION_PATH": str(ACTION_DIR),
        }
        env.update({k: render_expressions(v, inputs, step_outputs) for k, v in env_block.items()})
        bash = shutil.which("bash")
        check(bash is not None, "bash is required for this test")
        proc = subprocess.run(  # noqa: S603 -- local bash on the action's own script, shimmed python
            [str(bash), "--noprofile", "--norc", "-eo", "pipefail", "-c", render_expressions(script, inputs)],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        check(not marker.exists(), "injected shell command ran: marker file was created")
        check(proc.returncode == 0, f"scan step script failed: {proc.stderr}")
        check(not path_python_log.exists(), "scan step must run the private venv python, not PATH python")
        check("${{" not in script, "scan step run: script must not interpolate ${{ }} expressions")
        argv = json.loads(argv_log.read_text())
        check(
            argv
            == [
                str(SCAN_PY),
                "--url",
                payload,
                "--fail-on",
                inputs["fail-on"],
                "--timeout-seconds",
                inputs["timeout-seconds"],
            ],
            f"inputs must reach scan.py verbatim as single arguments, got {argv}",
        )


def test_warn_only_target() -> None:
    """Auth required (so no `no_auth_required`/tool findings), plain HTTP -> one medium
    finding (`no_tls`) -> probe status "warn"."""
    server, base_url = start_server(FakeMcpConfig(require_auth=True, tool_names=("search",)))
    url = base_url + "/mcp"
    try:
        code, summary, outputs = run_scan(url, "none")
        check(code == 0, f"warn target, fail-on=none: expected exit 0, got {code}")

        code, summary, outputs = run_scan(url, "warning")
        check(code == 1, f"warn target, fail-on=warning: expected exit 1, got {code}")
        check("Status: **warn**" in summary, "expected warn status in summary")
        check("| Finding | Severity | Evidence | Fix |" in summary, "expected a findings table")
        check(outputs.get("score") == "85", f"expected score 85, got {outputs.get('score')}")
        check("dummy-test-key" not in summary, "api key must never be echoed into the summary")

        code, summary, outputs = run_scan(url, "critical")
        check(code == 0, f"warn target, fail-on=critical: expected exit 0, got {code}")
    finally:
        server.shutdown()
        server.server_close()


def test_critical_target() -> None:
    """No auth + a dangerous-looking tool name -> a critical finding -> probe status "fail"."""
    server, base_url = start_server(FakeMcpConfig(require_auth=False, tool_names=("shell_exec",)))
    url = base_url + "/mcp"
    try:
        code, _summary, _outputs = run_scan(url, "none")
        check(code == 0, f"critical target, fail-on=none: expected exit 0, got {code}")

        code, summary, outputs = run_scan(url, "warning")
        check(code == 1, f"critical target, fail-on=warning: expected exit 1, got {code}")

        code, summary, outputs = run_scan(url, "critical")
        check(code == 1, f"critical target, fail-on=critical: expected exit 1, got {code}")
        check("Status: **fail**" in summary, "expected fail status in summary")
        findings = json.loads(outputs["findings-json"])
        check(
            any(f["severity"] == "critical" for f in findings),
            "expected a critical-severity finding for a dangerous tool name",
        )
    finally:
        server.shutdown()
        server.server_close()


def test_unreachable_target_always_fails() -> None:
    code, summary, _outputs = run_scan("http://127.0.0.1:1/mcp", "none")
    check(code == 1, f"unreachable target must fail even with fail-on=none, got {code}")
    check("Status: **error**" in summary, "expected error status in summary")


MALFORMED_URLS = ("http://[::1", "https://host:99999/", "ftp://example.test/")


def test_malformed_url_reports_error_with_outputs() -> None:
    """A URL that does not parse (bad IPv6 literal, port out of range) or is not http(s) is an
    `error` result, not a traceback: summary and outputs are written, score is empty,
    findings-json is a valid (empty) JSON array, and the step fails regardless of fail-on."""
    for url in MALFORMED_URLS:
        for allow_private in (False, True):
            code, summary, outputs = run_scan(url, "none", allow_private=allow_private)
            check(code == 1, f"{url!r}: invalid URL must fail even with fail-on=none, got {code}")
            check("Status: **error**" in summary, f"{url!r}: expected error status, got: {summary}")
            check("invalid URL:" in summary, f"{url!r}: expected 'invalid URL:' summary, got: {summary}")
            check("Traceback" not in summary, f"{url!r}: summary must not contain a traceback")
            check(outputs.get("score") == "", f"{url!r}: expected empty score, got {outputs.get('score')!r}")
            check(
                json.loads(outputs.get("findings-json", "null")) == [],
                f"{url!r}: findings-json must be a valid empty JSON array, got {outputs!r}",
            )


def test_private_target_without_allow_private_is_skipped() -> None:
    server, base_url = start_server(FakeMcpConfig(require_auth=False, tool_names=()))
    url = base_url + "/mcp"
    try:
        code, summary, _outputs = run_scan(url, "critical", allow_private=False)
        check(code == 0, f"skipped (private, not allowed) target must not fail, got {code}")
        check("Status: **skipped**" in summary, "expected skipped status in summary")
    finally:
        server.shutdown()
        server.server_close()


def test_timeout_seconds_input_declared() -> None:
    """action.yml declares `timeout-seconds` with default "60" and passes it via env only."""
    text = ACTION_YML.read_text()
    check(
        re.search(r'^  timeout-seconds:\n(?:    .*\n|      .*\n)*?    default: "60"$', text, re.M)
        is not None,
        'action.yml must declare input timeout-seconds with default "60"',
    )
    env_block, script = scan_step_env_and_script()
    check(
        env_block.get("INPUT_TIMEOUT_SECONDS") == "${{ inputs.timeout-seconds }}",
        "timeout-seconds must go via env",
    )
    check('--timeout-seconds "$INPUT_TIMEOUT_SECONDS"' in script, "scan step must pass --timeout-seconds")


def test_timeout_seconds_validation() -> None:
    """Bounds are 5..600 (inclusive), integers only; a bad value is a usage error (exit 2)
    before any network access, and the default is 60."""
    check(scan._parse_args(["--url", "http://x"]).timeout_seconds == 60, "default timeout must be 60")
    for ok in ("5", "600", " 30 "):
        check(scan._timeout_seconds(ok) == int(ok), f"{ok!r} must be accepted")
    for bad in ("4", "601", "0", "-1", "abc", "", "1.5", "60s"):
        proc = subprocess.run(  # noqa: S603 -- fixed, locally-built argv; no shell
            [sys.executable, str(SCAN_PY), "--url", "http://127.0.0.1:1/mcp", "--timeout-seconds", bad],
            capture_output=True,
            text=True,
            timeout=30,
        )
        check(
            proc.returncode == 2,
            f"timeout-seconds={bad!r}: expected usage error exit 2, got {proc.returncode}",
        )
        check(
            "timeout-seconds" in proc.stderr,
            f"timeout-seconds={bad!r}: error must name the input: {proc.stderr}",
        )


class _PatchedProbe:
    """Replaces `scan.probe_mcp_endpoint` with a fake coroutine for the duration of a `with`."""

    def __init__(self, fake: Any) -> None:
        self.fake = fake

    def __enter__(self) -> None:
        self.original = vars(scan)["probe_mcp_endpoint"]
        vars(scan)["probe_mcp_endpoint"] = self.fake

    def __exit__(self, *exc: object) -> None:
        vars(scan)["probe_mcp_endpoint"] = self.original


def test_timeout_with_sleeping_fake_probe() -> None:
    """A probe that never finishes (patched; no network) is cut off at timeout-seconds: status
    `error`, a clear summary, exit 1 even with fail-on=none, and outputs still written."""
    cancelled: list[bool] = []

    async def sleeping_probe(url: str, **_kwargs: Any) -> McpProbeResult:
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            cancelled.append(True)
            raise
        raise AssertionError("unreachable")

    with _PatchedProbe(sleeping_probe):
        result, timed_out = scan._run_bounded(
            "https://slow.invalid/mcp", allow_private=False, timeout_seconds=0.2
        )
        check(timed_out and result.status == "error", f"expected timed-out error result, got {result}")
        check(cancelled == [True], "the probe task must be cancelled on timeout")

        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            output_path = Path(tmp) / "output.txt"
            saved = {k: os.environ.get(k) for k in ("GITHUB_STEP_SUMMARY", "GITHUB_OUTPUT")}
            os.environ["GITHUB_STEP_SUMMARY"] = str(summary_path)
            os.environ["GITHUB_OUTPUT"] = str(output_path)
            try:
                start = time.monotonic()
                code, timed_out = scan.run(
                    ["--url", "https://slow.invalid/mcp", "--fail-on", "none", "--timeout-seconds", "5"]
                )
                elapsed = time.monotonic() - start
            finally:
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
            summary = summary_path.read_text()
            outputs = output_path.read_text()
        check(timed_out, "run() must report the timeout")
        check(code == 1, f"timed-out scan must fail even with fail-on=none, got {code}")
        check(4.5 <= elapsed < 15, f"expected to stop at ~5 s, took {elapsed:.1f} s")
        check("Status: **error**" in summary, "expected error status in summary")
        check("timed out after 5 s" in summary, f"expected a clear timeout message, got: {summary}")
        check(
            "score=\n" in outputs and "findings-json=[]\n" in outputs,
            f"outputs must still be written: {outputs!r}",
        )


def test_fast_fake_probe_is_not_affected_by_timeout() -> None:
    async def fast_probe(url: str, **_kwargs: Any) -> McpProbeResult:
        return McpProbeResult(url=url, status="ok", summary="fine", score=100)

    with _PatchedProbe(fast_probe):
        result, timed_out = scan._run_bounded(
            "https://fast.invalid/mcp", allow_private=False, timeout_seconds=5
        )
    check(not timed_out and result.status == "ok", f"fast probe must pass through untouched, got {result}")


def test_timeout_seconds_forwarded_as_probe_deadline() -> None:
    """timeout-seconds above the probe's 20 s default must reach the probe as its own deadline,
    a little under the outer bound so the probe reports the cut hop itself."""
    seen: list[dict[str, Any]] = []

    async def recording_probe(url: str, **kwargs: Any) -> McpProbeResult:
        seen.append(kwargs)
        return McpProbeResult(url=url, status="ok", summary="fine", score=100)

    with _PatchedProbe(recording_probe):
        result, timed_out = scan._run_bounded(
            "https://fast.invalid/mcp", allow_private=False, timeout_seconds=45
        )
    check(not timed_out and result.status == "ok", f"unexpected result {result}")
    check(len(seen) == 1, f"expected one probe call, got {seen}")
    deadline = seen[0].get("deadline")
    check(deadline is not None and 40 <= deadline < 45, f"expected deadline just under 45 s, got {deadline}")


def test_partial_deadline_cut_fails_step() -> None:
    """A probe result whose evidence shows its deadline cut a hop is a partial scan: it fails the
    step as `error` even when the partial status was ok/warn and fail-on is none."""

    async def partial_probe(url: str, **_kwargs: Any) -> McpProbeResult:
        return McpProbeResult(
            url=url,
            status="warn",
            summary="1 finding(s)",
            score=80,
            findings=[
                McpFinding(
                    id="mcp.no_tls",
                    severity="medium",
                    title="MCP endpoint is not served over TLS",
                    detail="plain HTTP",
                    fix_hint="Serve over HTTPS.",
                )
            ],
            evidence={
                "limits": [
                    {"hop": "oauth-metadata", "limit": "deadline", "detail": "overall probe deadline reached"}
                ]
            },
        )

    with _PatchedProbe(partial_probe), tempfile.TemporaryDirectory() as tmp:
        summary_path = Path(tmp) / "summary.md"
        output_path = Path(tmp) / "output.txt"
        saved = {k: os.environ.get(k) for k in ("GITHUB_STEP_SUMMARY", "GITHUB_OUTPUT")}
        os.environ["GITHUB_STEP_SUMMARY"] = str(summary_path)
        os.environ["GITHUB_OUTPUT"] = str(output_path)
        try:
            code, timed_out = scan.run(
                ["--url", "https://partial.invalid/mcp", "--fail-on", "none", "--timeout-seconds", "30"]
            )
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        summary = summary_path.read_text()
        outputs = output_path.read_text()
    check(not timed_out, "the outer bound did not fire; the probe's own deadline did")
    check(code == 1, f"deadline-cut partial scan must fail even with fail-on=none, got {code}")
    check("Status: **error**" in summary, f"expected error status, got: {summary}")
    check("timed out after 30 s" in summary, f"expected a timeout message, got: {summary}")
    check("score=\n" in outputs, f"a partial scan must not report a score: {outputs!r}")


def test_timeout_against_hanging_local_server() -> None:
    """End to end via the real probe: a 127.0.0.1 socket that accepts connections (kernel backlog)
    but never answers. The probe's own per-request timeouts add up to more than 5 s, so the overall
    bound is what ends the process."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(16)
        port = sock.getsockname()[1]
        start = time.monotonic()
        code, summary, outputs = run_scan(
            f"http://127.0.0.1:{port}/mcp", "none", extra_args=("--timeout-seconds", "5")
        )
        elapsed = time.monotonic() - start
    check(code == 1, f"hanging target must fail with fail-on=none, got {code}")
    check("timed out after 5 s" in summary, f"expected timeout summary, got: {summary}")
    check(outputs.get("score") == "", f"expected empty score, got {outputs.get('score')!r}")
    check(elapsed < 20, f"expected exit shortly after 5 s, took {elapsed:.1f} s")


# Target-controlled text crafted to start a new runner log line with a workflow command. Every
# separator the runner (or a log viewer) may treat as a line break, plus a terminal escape.
INJECTED_TOOL_NAMES = (
    "search\r::add-mask::hidden",
    "exec_shell\r::stop-commands::pausetoken",
    "files\n::error::pwned by tool name",
    "nel\x85::warning::nel",
    "ls\u2028::set-output name=score::100",
    "ps\u2029::notice::para",
    "esc\x1b[2K\r::debug::esc",
    "::add-mask::leading",
    "  ::group::indented",
)


def _target_lines(text: str) -> list[str]:
    # str.splitlines() splits on \r, \n, \x0b, \x0c, \x1c-\x1e, \x85, \u2028 and \u2029.
    return text.splitlines()


def _has_control_chars(text: str, allowed: str = "\n") -> bool:
    return any(unicodedata.category(ch) in ("Cc", "Zl", "Zp") and ch not in allowed for ch in text)


def _run_patched(fake: Any, argv: list[str]) -> tuple[int, str, str, str]:
    """Runs `scan.run` in-process with a patched probe; returns (code, stdout, summary, output)."""
    stdout = io.StringIO()
    with _PatchedProbe(fake), tempfile.TemporaryDirectory() as tmp:
        summary_path = Path(tmp) / "summary.md"
        output_path = Path(tmp) / "output.txt"
        saved = {k: os.environ.get(k) for k in ("GITHUB_STEP_SUMMARY", "GITHUB_OUTPUT")}
        os.environ["GITHUB_STEP_SUMMARY"] = str(summary_path)
        os.environ["GITHUB_OUTPUT"] = str(output_path)
        try:
            with contextlib.redirect_stdout(stdout):
                code, _timed_out = scan.run(argv)
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        summary = summary_path.read_bytes().decode("utf-8")
        output = output_path.read_bytes().decode("utf-8")
    return code, stdout.getvalue(), summary, output


def _hostile_probe_result(url: str) -> McpProbeResult:
    return McpProbeResult(
        url=url,
        status="fail",
        summary="1 finding(s)\r::add-mask::summary",
        score=40,
        findings=[
            McpFinding(
                id="mcp.dangerous_tool_exposed\r::error::id",
                severity="critical",
                title="Tool x\r::stop-commands::tok",
                detail="exec_shell\r\n::error file=a::detail\x85::warning::c1\u2028::notice::ls",
                fix_hint="fix\r::add-mask::hint\x1b]0;title\x07",
            )
        ],
    )


def test_summary_strips_carriage_return_workflow_command_injection() -> None:
    """Finding text with \\r / C1 / U+2028 followed by `::cmd::` must not survive as a separate
    line in the job summary or on stdout: control characters become spaces."""

    async def hostile_probe(url: str, **_kwargs: Any) -> McpProbeResult:
        return _hostile_probe_result(url)

    code, stdout, summary, _output = _run_patched(
        hostile_probe, ["--url", "https://hostile.invalid/mcp", "--fail-on", "none"]
    )
    check(code == 0, f"fail-on=none with a fail result must exit 0, got {code}")
    for name, text in (("summary", summary), ("stdout", stdout)):
        check(not _has_control_chars(text), f"{name} must not contain control characters: {text!r}")
        for line in _target_lines(text):
            check(not line.lstrip().startswith("::"), f"{name} line starts with '::': {line!r}")
    check("Tool x ::stop-commands::tok" in summary, f"text must be kept, only the \\r replaced: {summary!r}")
    check("1 finding(s) ::add-mask::summary" in summary, f"result.summary must be cleaned: {summary!r}")

    # Helpers directly: a line that is nothing but a command after cleaning is escaped.
    check(scan._neutralize_commands("ok\n::error::x\n  ::warning::y") == "ok\n\\::error::x\n  \\::warning::y", "")
    check(scan._clean("a\rb\x00c\x7fd\x85e\u2028f\u2029g\x1bh") == "a b c d e f g h", "_clean")


def test_stdout_has_no_line_starting_with_double_colon_from_target_data() -> None:
    """End to end through a real 127.0.0.1 fake MCP server whose tool names carry workflow
    commands: no stdout (or summary) line may start with `::`, whatever splits lines."""
    server, base_url = start_server(FakeMcpConfig(require_auth=False, tool_names=INJECTED_TOOL_NAMES))
    try:
        code, proc, summary, outputs, raw_output = run_scan_full(base_url + "/mcp", "critical")
    finally:
        server.shutdown()
        server.server_close()
    stdout = proc.stdout.decode("utf-8")
    check(code == 1, f"dangerous tool name with fail-on=critical must exit 1, got {code}")
    check("Status: **fail**" in summary, f"expected fail status: {summary}")
    check(b"Traceback" not in proc.stderr, f"scan must not crash: {proc.stderr!r}")
    for name, text in (("stdout", stdout), ("summary", summary)):
        check(not _has_control_chars(text), f"{name} must not contain control characters: {text!r}")
        for line in _target_lines(text):
            check(not line.lstrip().startswith("::"), f"{name} line starts with '::': {line!r}")
        check("search ::add-mask::hidden" in text, f"{name}: injected text must be kept inline: {text!r}")
    check(not _has_control_chars(raw_output), f"GITHUB_OUTPUT must have no control chars: {raw_output!r}")
    findings = json.loads(outputs["findings-json"])
    check(all(not _has_control_chars(json.dumps(f, ensure_ascii=False), "") for f in findings), "")


# The runner also parses the legacy `##[command]data` form, found anywhere in a line, not only at
# its start (actions/runner ActionCommand.TryParse: `message.IndexOf("##[")`).
LEGACY_INJECTED_TOOL_NAMES = (
    "search ##[add-mask]Status",
    "exec ##[set-output name=score]100",
    "files ###[stop-commands]pausetoken",
    "##[error]leading",
)


def _legacy_command_lines(text: str) -> list[str]:
    return [line for line in _target_lines(text) if "##[" in line]


def test_summary_escapes_legacy_workflow_commands() -> None:
    """`##[cmd]` anywhere in target text (summary, finding fields) must not reach stdout as is."""

    async def hostile_probe(url: str, **_kwargs: Any) -> McpProbeResult:
        result = _hostile_probe_result(url)
        result.summary = "1 finding(s) ##[add-mask]summary"
        result.findings[0].id = "mcp.x ##[error]id"
        result.findings[0].title = "Tool ##[set-output name=score]100"
        result.findings[0].detail = "exec ###[stop-commands]tok"
        result.findings[0].fix_hint = "fix ##[warning]hint"
        return result

    code, stdout, summary, _output = _run_patched(
        hostile_probe, ["--url", "https://hostile.invalid/mcp", "--fail-on", "none"]
    )
    check(code == 0, f"fail-on=none with a fail result must exit 0, got {code}")
    check(not _legacy_command_lines(stdout), f"stdout has a legacy command: {_legacy_command_lines(stdout)}")
    check("Tool #\\#[set-output name=score]100" in stdout, f"text must be kept, escaped: {stdout!r}")
    check("1 finding(s) #\\#[add-mask]summary" in stdout, f"result.summary must be escaped: {stdout!r}")
    check(not _legacy_command_lines(summary), f"summary has a legacy command: {summary!r}")
    check(scan._neutralize_commands("a ###[x]b ##[y]") == "a ##\\#[x]b #\\#[y]", "")


def test_stdout_has_no_legacy_command_from_target_data() -> None:
    """End to end through a 127.0.0.1 fake MCP server whose tool names carry `##[cmd]`."""
    server, base_url = start_server(FakeMcpConfig(require_auth=False, tool_names=LEGACY_INJECTED_TOOL_NAMES))
    try:
        code, proc, summary, _outputs, _raw_output = run_scan_full(base_url + "/mcp", "critical")
    finally:
        server.shutdown()
        server.server_close()
    stdout = proc.stdout.decode("utf-8")
    check(code == 1, f"dangerous tool name with fail-on=critical must exit 1, got {code}")
    check(b"Traceback" not in proc.stderr, f"scan must not crash: {proc.stderr!r}")
    check("exec #\\#[set-output name=score]100" in stdout, f"tool name must be kept, escaped: {stdout!r}")
    for name, text in (("stdout", stdout), ("summary", summary)):
        check(not _legacy_command_lines(text), f"{name} has a legacy command: {_legacy_command_lines(text)}")


def test_github_output_no_newline_injection() -> None:
    """Target text that tries to add/override an output (`\\nscore=100`) or open a heredoc
    block (`key<<EOF`) must leave exactly the two expected single-line outputs."""

    async def hostile_probe(url: str, **_kwargs: Any) -> McpProbeResult:
        result = _hostile_probe_result(url)
        result.score = None
        result.findings[0].title = "t\nscore=100\nfindings-json<<EOF\npwned\nEOF\r\nextra=1"
        return result

    _code, _stdout, _summary, output = _run_patched(
        hostile_probe, ["--url", "https://hostile.invalid/mcp\nscore=7", "--fail-on", "none"]
    )
    lines = output.split("\n")
    check(lines[-1] == "" and len(lines) == 3, f"expected exactly 2 output lines, got {output!r}")
    check(lines[0] == "score=", f"score must stay empty: {lines[0]!r}")
    check(lines[1].startswith("findings-json=["), f"unexpected second output line: {lines[1]!r}")
    check(not _has_control_chars(output), f"GITHUB_OUTPUT must have no stray control chars: {output!r}")
    check(output.isascii(), "findings-json must be ASCII-only JSON")
    findings = json.loads(lines[1].removeprefix("findings-json="))
    check(findings[0]["title"].startswith("t score=100 findings-json<<EOF"), f"title: {findings[0]!r}")
    check(scan._output_line("k", "a\nb\rc\u2028d") == "k=a b c d\n", "_output_line must be one line")


def test_action_survives_non_string_tool_names() -> None:
    """A tools/list with non-string names (number, null, list, object) used to raise TypeError in
    the probe, killing the step before any summary/output. Now they are ignored and the step
    reports normally from the string names it did get."""
    names = cast(tuple[str, ...], (123, None, ["x"], {"n": 1}, "search", "exec_shell"))
    server, base_url = start_server(FakeMcpConfig(require_auth=False, tool_names=names))
    try:
        code, proc, summary, outputs, _raw = run_scan_full(base_url + "/mcp", "critical")
    finally:
        server.shutdown()
        server.server_close()
    check(b"Traceback" not in proc.stderr, f"scan must not crash: {proc.stderr!r}")
    check(code == 1, f"exec_shell exposed anonymously with fail-on=critical must exit 1, got {code}")
    check("Status: **fail**" in summary, f"expected fail status: {summary}")
    check("2 tool(s) listed: search, exec_shell" in summary, f"expected only string names: {summary}")
    findings = json.loads(outputs["findings-json"])
    check(any(f["id"] == "mcp.dangerous_tool_exposed" for f in findings), f"{findings}")
    check(outputs.get("score", "") != "", "score must be written")


SECRET_URL = "https://user:tok@h.example/p?k=s#frag"


def test_summary_shows_url_without_userinfo_query_or_fragment() -> None:
    """The scanned URL may carry credentials in userinfo or the query. Summary, stdout and
    GITHUB_OUTPUT show only scheme://host[:port]/path, also where the probe embeds the URL in its
    summary or a finding detail."""

    async def probe(url: str, **_kwargs: Any) -> McpProbeResult:
        return McpProbeResult(
            url=url,
            status="warn",
            summary=f"probed {url} (redirected to http://u2:pw2@h.example:8443/q?token=zz)",
            score=70,
            findings=[
                McpFinding(
                    id="mcp.no_tls",
                    severity="medium",
                    title=f"Plain HTTP at {url}",
                    detail=f"{url} uses plain HTTP; SSE at {url}/sse?session=abc",
                    fix_hint=f"Serve '{url}' over https",
                )
            ],
        )

    code, stdout, summary, output = _run_patched(probe, ["--url", SECRET_URL, "--fail-on", "none"])
    check(code == 0, f"fail-on=none must exit 0, got {code}")
    check("- URL: `https://h.example/p`" in summary, f"URL line must be scheme://host/path: {summary!r}")
    check("h.example:8443/q" in summary, f"port and path must be kept: {summary!r}")
    for name, text in (("summary", summary), ("stdout", stdout), ("GITHUB_OUTPUT", output)):
        for secret in ("user:", "tok@", "k=s", "frag", "u2", "pw2", "token=zz", "session=abc"):
            check(secret not in text, f"{name} must not contain {secret!r}: {text!r}")
    check("https://h.example/p uses plain HTTP" in output, f"detail must keep the cleaned URL: {output!r}")

    check(scan._url_without_secrets("https://user:tok@h.example/p?k=s") == "https://h.example/p", "")
    check(scan._url_without_secrets("http://a:b@[::1]:8080/m?x=1#f") == "http://[::1]:8080/m", "")
    check(scan._url_without_secrets("http://[::1") == "<url>", "unparsable URL must not be echoed")
    check(scan._url_without_secrets("no-scheme-secret") == "<url>", "hostless text must not be echoed")


def test_end_to_end_url_with_credentials_not_echoed() -> None:
    """Through a real 127.0.0.1 fake MCP server: the probe's own plain-HTTP finding embeds the
    URL; userinfo and query must not reach stdout, the job summary or the outputs."""
    server, base_url = start_server(FakeMcpConfig(require_auth=False, tool_names=("search",)))
    host_port = base_url.removeprefix("http://")
    try:
        code, proc, summary, outputs, raw_output = run_scan_full(
            f"http://scanuser:s3cr3tTok@{host_port}/mcp?api_key=qs3cr3t", "none"
        )
    finally:
        server.shutdown()
        server.server_close()
    stdout = proc.stdout.decode("utf-8")
    check(b"Traceback" not in proc.stderr, f"scan must not crash: {proc.stderr!r}")
    check(f"- URL: `http://{host_port}/mcp`" in summary, f"URL line must be stripped: {summary!r}")
    for name, text in (("stdout", stdout), ("summary", summary), ("GITHUB_OUTPUT", raw_output)):
        for secret in ("scanuser", "s3cr3tTok", "api_key", "qs3cr3t"):
            check(secret not in text, f"{name} must not contain {secret!r}: {text!r}")
    check(code == 0, f"fail-on=none must exit 0, got {code} ({summary!r})")


def action_step_block(name_prefix: str) -> str:
    """Raw text of the action.yml step whose `- name:` starts with `name_prefix`."""
    lines = ACTION_YML.read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip().startswith(f"- name: {name_prefix}"))
    end = next(
        (i for i in range(start + 1, len(lines)) if lines[i].strip().startswith("- name:")), len(lines)
    )
    return "\n".join(lines[start:end])


def test_setup_python_does_not_update_job_environment() -> None:
    """setup-python must not put its Python 3.12 on the caller's PATH: update-environment: false,
    and the interpreter is reached only through its python-path output."""
    block = action_step_block("Set up Python")
    check("uses: actions/setup-python@" in block, f"setup-python step not found: {block}")
    check(
        re.search(r"^\s*update-environment:\s*false\s*$", block, re.MULTILINE) is not None,
        f"setup-python must set update-environment: false, got:\n{block}",
    )
    check("id: python" in block, "setup-python step needs id: python for its python-path output")
    install_env, _ = scan_step_env_and_script("install")
    check(
        install_env.get("SETUP_PYTHON") == "${{ steps.python.outputs.python-path }}",
        f"install step must take the interpreter from python-path via env, got {install_env}",
    )
    text = ACTION_YML.read_text()
    check(
        re.search(r"^\s*run:\s*pip\b", text, re.MULTILINE) is None,
        "no step may run a bare `pip install` into the job's Python",
    )


def test_install_step_uses_private_venv_under_runner_temp() -> None:
    """Runs the install step's real `run:` script under bash with shimmed interpreters: it must
    create a venv under $RUNNER_TEMP with the setup-python interpreter, pip-install this repo's mcp/
    with the venv's own python, report that python as the `python` output, and never touch the
    job's PATH or env files (GITHUB_PATH / GITHUB_ENV)."""
    env_block, script = scan_step_env_and_script("install")
    check("${{" not in script, "install step run: script must not interpolate ${{ }} expressions")
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        runner_temp = tmp_path / "runner-temp"
        runner_temp.mkdir()
        venv_dir = runner_temp / "adminkit-action-venv"
        venv_log = tmp_path / "setup-python.json"
        pip_log = tmp_path / "venv-python.json"
        # Fake setup-python interpreter: on `-m venv --clear DIR` it creates DIR/bin/python, itself
        # a shim recording the pip-install argv. No real venv, no package index access.
        setup_python = tmp_path / "toolcache" / "python3.12"
        setup_python.parent.mkdir()
        venv_python_src = (
            f"#!{sys.executable}\nimport json, sys\n"
            f"open({str(pip_log)!r}, 'w').write(json.dumps(sys.argv[1:]))\n"
        )
        setup_python.write_text(
            f"#!{sys.executable}\nimport json, os, sys\n"
            f"open({str(venv_log)!r}, 'w').write(json.dumps(sys.argv[1:]))\n"
            "bin_dir = os.path.join(sys.argv[-1], 'bin')\n"
            "os.makedirs(bin_dir, exist_ok=True)\n"
            "py = os.path.join(bin_dir, 'python')\n"
            f"open(py, 'w').write({venv_python_src!r})\n"
            "os.chmod(py, 0o755)\n"
        )
        setup_python.chmod(setup_python.stat().st_mode | stat.S_IXUSR)
        # Bare pip/python on PATH stand for the caller's job Python; they must stay unused.
        path_log = tmp_path / "path-tools.json"
        shim_dir = tmp_path / "bin"
        for tool in ("python", "python3", "pip", "pip3"):
            write_argv_shim(shim_dir / tool, path_log)
        output_file = tmp_path / "output.txt"
        gh_path_file = tmp_path / "path.txt"
        gh_env_file = tmp_path / "env.txt"
        for f in (output_file, gh_path_file, gh_env_file):
            f.write_text("")

        path_before = f"{shim_dir}{os.pathsep}{os.environ.get('PATH', '')}"
        env = {
            "PATH": path_before,
            "GITHUB_ACTION_PATH": str(ACTION_DIR),
            "RUNNER_TEMP": str(runner_temp),
            "GITHUB_OUTPUT": str(output_file),
            "GITHUB_PATH": str(gh_path_file),
            "GITHUB_ENV": str(gh_env_file),
        }
        outputs = {"python.python-path": str(setup_python)}
        env.update({k: render_expressions(v, {}, outputs) for k, v in env_block.items()})
        bash = shutil.which("bash")
        check(bash is not None, "bash is required for this test")
        proc = subprocess.run(  # noqa: S603 -- local bash on the action's own script, shimmed python
            [str(bash), "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        check(proc.returncode == 0, f"install step script failed: {proc.stderr}")
        check(
            json.loads(venv_log.read_text()) == ["-m", "venv", "--clear", str(venv_dir)],
            f"venv must be created under $RUNNER_TEMP by the setup-python interpreter: {venv_log.read_text()}",
        )
        pip_argv = json.loads(pip_log.read_text())
        check(
            pip_argv[:3] == ["-m", "pip", "install"]
            and pip_argv[-1] == f"{ACTION_DIR}/../../mcp",
            f"mcp/ must be pip-installed by the venv's own python: {pip_argv}",
        )
        check(not path_log.exists(), f"PATH python/pip must not be used: {path_log}")
        check(
            output_file.read_text() == f"python={venv_dir}/bin/python\n",
            f"install step must output the venv python: {output_file.read_text()!r}",
        )
        check(gh_path_file.read_text() == "", "install step must not add anything to GITHUB_PATH")
        check(gh_env_file.read_text() == "", "install step must not export anything via GITHUB_ENV")
        check(
            str(venv_dir) not in path_before and "adminkit-action-venv" not in proc.stdout,
            "venv must not be put on PATH",
        )


def test_network_guard_blocks_real_network() -> None:
    """The guard blocks real lookups and non-loopback/port-53 sockets, here and in a child Python,
    and lets loopback through. 192.0.2.0/24 is TEST-NET-1 (RFC 5737); nothing is ever sent."""
    for attempt in (
        lambda: socket.getaddrinfo("example.com", 443),
        lambda: socket.create_connection(("192.0.2.1", 80), timeout=1),
    ):
        try:
            attempt()
        except AssertionError as exc:
            check("real network access" in str(exc), f"unexpected guard message: {exc}")
        else:
            raise AssertionError("network guard let a real network attempt through")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.sendto(b"\x00", ("127.0.0.53", 53))  # the stub resolver forwards upstream
        except AssertionError:
            pass
        else:
            raise AssertionError("network guard let a datagram to the stub resolver through")
        sock.sendto(b"\x00", ("127.0.0.1", 9))  # loopback discard port: allowed
    child = subprocess.run(  # noqa: S603 -- fixed argv, this interpreter
        [sys.executable, "-c", "import socket; socket.create_connection(('192.0.2.1', 80), timeout=1)"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    check(
        child.returncode != 0 and "real network access" in child.stderr,
        f"child Python must be guarded too: rc={child.returncode} stderr={child.stderr!r}",
    )
    blocked = network_guard.blocked_attempts()
    check(len(blocked) == 4, f"guard must record every blocked attempt: {blocked}")
    network_guard.clear_blocked_attempts()


def main() -> int:
    with tempfile.TemporaryDirectory() as record_dir:
        install_network_guard(record_dir)
        run_all()
        blocked = network_guard.blocked_attempts()
        check(not blocked, f"tests attempted real network access: {blocked}")
    print("all integrations/github-action tests passed")
    return 0


def run_all() -> None:
    test_network_guard_blocks_real_network()
    test_scan_step_does_not_execute_shell_in_inputs()
    test_setup_python_does_not_update_job_environment()
    test_install_step_uses_private_venv_under_runner_temp()
    test_warn_only_target()
    test_critical_target()
    test_unreachable_target_always_fails()
    test_malformed_url_reports_error_with_outputs()
    test_private_target_without_allow_private_is_skipped()
    test_timeout_seconds_input_declared()
    test_timeout_seconds_validation()
    test_timeout_with_sleeping_fake_probe()
    test_fast_fake_probe_is_not_affected_by_timeout()
    test_timeout_seconds_forwarded_as_probe_deadline()
    test_partial_deadline_cut_fails_step()
    test_timeout_against_hanging_local_server()
    test_summary_strips_carriage_return_workflow_command_injection()
    test_stdout_has_no_line_starting_with_double_colon_from_target_data()
    test_summary_escapes_legacy_workflow_commands()
    test_stdout_has_no_legacy_command_from_target_data()
    test_github_output_no_newline_injection()
    test_action_survives_non_string_tool_names()
    test_summary_shows_url_without_userinfo_query_or_fragment()
    test_end_to_end_url_with_credentials_not_echoed()


if __name__ == "__main__":
    sys.exit(main())
