"""The MCP probe never echoes credentials from the scanned URL: user info, query and fragment are
dropped from every URL in the result (`url`, summary, finding text, evidence), and a URL carrying
credentials adds the `mcp.credentials_in_url` warning. Real fake MCP servers on 127.0.0.1 only."""

from __future__ import annotations

import json

import httpx
import pytest

from adminkit_mcp.client import AdminKitClient
from adminkit_mcp.envelope import ToolResponse
from adminkit_mcp.probe.mcp_probe import probe_mcp_endpoint, url_without_secrets
from adminkit_mcp.tools.check_mcp_endpoint import check_mcp_endpoint
from fakes.fake_api import all_not_implemented_api
from fakes.fake_mcp_server import FakeMcpConfig

SECRETS = ("scanuser", "pass", "SECRET", "api_key", "frag")


async def _run_tool(url: str) -> ToolResponse:
    client = AdminKitClient(
        all_not_implemented_api(), all_not_implemented_api(base_url="https://adminkit.net")
    )
    try:
        return await check_mcp_endpoint(client, url, allow_private=True)
    finally:
        await client.aclose()


def _finding_ids(response: ToolResponse) -> set[str]:
    return {f["id"] for f in response.result["findings"]}


async def test_credentials_in_url_are_not_echoed(fake_mcp_server) -> None:  # type: ignore[no-untyped-def]
    config = FakeMcpConfig(require_auth=False, tool_names=("search",))
    base_url = fake_mcp_server(config)
    host_port = base_url.removeprefix("http://")

    response = await _run_tool(f"http://scanuser:pass@{host_port}/mcp?api_key=SECRET#frag")

    text = json.dumps(response.to_dict())
    for secret in SECRETS:
        assert secret not in text, f"{secret!r} echoed in {text}"
    assert response.result["url"] == f"{base_url}/mcp"
    # The probe still connected to the URL as given and produced its usual findings.
    assert "initialize" in config.received_methods
    assert {"mcp.no_auth_required", "mcp.no_tls", "mcp.credentials_in_url"} <= _finding_ids(response)
    warning = next(f for f in response.result["findings"] if f["id"] == "mcp.credentials_in_url")
    assert warning["severity"] == "low"
    assert "credentials in the URL travel in logs and history; use a header" in warning["detail"]
    assert "user info" in warning["detail"] and "query string" in warning["detail"]
    no_tls = next(f for f in response.result["findings"] if f["id"] == "mcp.no_tls")
    assert no_tls["detail"] == f"{base_url}/mcp uses plain HTTP."


async def test_clean_url_unchanged_and_no_warning(fake_mcp_server) -> None:  # type: ignore[no-untyped-def]
    base_url = fake_mcp_server(FakeMcpConfig(require_auth=False, tool_names=("search",)))

    response = await _run_tool(base_url + "/mcp")

    assert response.result["url"] == base_url + "/mcp"
    assert "mcp.credentials_in_url" not in _finding_ids(response)
    no_tls = next(f for f in response.result["findings"] if f["id"] == "mcp.no_tls")
    assert no_tls["detail"] == f"{base_url}/mcp uses plain HTTP."


async def test_harmless_query_kept_out_but_no_warning(fake_mcp_server) -> None:  # type: ignore[no-untyped-def]
    base_url = fake_mcp_server(FakeMcpConfig(require_auth=False, tool_names=("search",)))

    response = await _run_tool(base_url + "/mcp?tenant=acme")

    assert response.result["url"] == base_url + "/mcp"
    assert "acme" not in json.dumps(response.to_dict())
    assert "mcp.credentials_in_url" not in _finding_ids(response)


@pytest.mark.parametrize("key", ["token", "access_token", "Signature", "client_secret", "password", "auth"])
async def test_secret_like_query_keys_warn(fake_mcp_server, key: str) -> None:  # type: ignore[no-untyped-def]
    base_url = fake_mcp_server(FakeMcpConfig(require_auth=True))

    result = await probe_mcp_endpoint(f"{base_url}/mcp?{key}=SECRET", allow_private=True)

    assert "mcp.credentials_in_url" in {f.id for f in result.findings}
    assert result.status == "warn"
    assert "SECRET" not in json.dumps(result.to_dict())


async def test_legacy_sse_finding_and_server_metadata_scrubbed(fake_mcp_server) -> None:  # type: ignore[no-untyped-def]
    """The legacy-SSE finding embeds the derived /sse URL, and a server may echo the scanned URL
    back in its OAuth metadata: both reach the result only without user info and query."""
    config = FakeMcpConfig(require_auth=False, support_streamable_http=False, support_legacy_sse=True)
    base_url = fake_mcp_server(config)
    host_port = base_url.removeprefix("http://")
    secret_url = f"http://scanuser:pass@{host_port}/sse?token=SECRET"
    config.oauth_protected_resource = {"resource": secret_url, "authorization_servers": []}

    result = await probe_mcp_endpoint(secret_url, allow_private=True)

    text = json.dumps(result.to_dict())
    for secret in SECRETS:
        assert secret not in text, f"{secret!r} echoed in {text}"
    assert result.evidence["transport"] == "legacy-sse"
    assert result.url == f"{base_url}/sse"


async def test_error_results_are_scrubbed() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(refuse)) as client:
        result = await probe_mcp_endpoint(
            "http://scanuser:pass@127.0.0.1:9/mcp?api_key=SECRET", client=client, allow_private=True
        )

    assert result.status == "error"
    assert result.url == "http://127.0.0.1:9/mcp"
    for secret in SECRETS:
        assert secret not in json.dumps(result.to_dict())


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://user:tok@h.example/p?k=s#frag", "https://h.example/p"),
        ("http://a:b@[::1]:8080/m?x=1#f", "http://[::1]:8080/m"),
        ("https://h.example:443/mcp", "https://h.example:443/mcp"),
        ("http://[::1", "<url>"),
        ("https://host:99999/", "<url>"),
        ("mcp.example.test/mcp", "<url>"),
        ("", "<url>"),
    ],
)
def test_url_without_secrets(url: str, expected: str) -> None:
    assert url_without_secrets(url) == expected
