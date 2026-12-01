"""`adminkit-mcp --http [HOST]:PORT` parsing: IPv6 brackets stripped, port 1-65535 required,
bad values are argparse usage errors (exit 2), never a traceback. No server is started."""

from __future__ import annotations

import argparse

import pytest

from adminkit_mcp.cli import _parse_http_target, main

_ALL_V4 = "0.0.0.0"  # noqa: S104 -- parsing only, nothing binds


def test_parse_http_target_ipv6_and_bad_port(capsys: pytest.CaptureFixture[str]) -> None:
    assert _parse_http_target("[::1]:8080") == ("::1", 8080)
    assert _parse_http_target("[2001:db8::1]:443") == ("2001:db8::1", 443)
    assert _parse_http_target(":8080") == ("127.0.0.1", 8080)
    assert _parse_http_target(f"{_ALL_V4}:1") == (_ALL_V4, 1)
    assert _parse_http_target("localhost:65535") == ("localhost", 65535)

    for bad in (_ALL_V4, ":abc", ":0", ":65536", ":-1", "[::1]", "::1:8080", "[127.0.0.1]:80", ":", ""):
        with pytest.raises(argparse.ArgumentTypeError):
            _parse_http_target(bad)

    for bad in (_ALL_V4, ":abc", "[::1]:99999"):
        with pytest.raises(SystemExit) as info:
            main(["--http", bad])
        assert info.value.code == 2
        err = capsys.readouterr().err
        assert "usage:" in err
        assert "--http" in err
        assert "Traceback" not in err
