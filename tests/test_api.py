"""Unit tests for the MCP ASGI app transport, routes, and metrics endpoint."""

import importlib
import sys
from typing import Any

import pytest
from fastapi.testclient import TestClient
from fastmcp import settings as fastmcp_settings


def load_app_with_transport(transport: str) -> Any:
    # Reload settings with desired transport
    settings_mod = importlib.import_module("assisted_service_mcp.src.settings")
    with pytest.MonkeyPatch().context() as mp:
        mp.setenv("TRANSPORT", transport)
        importlib.reload(settings_mod)
        # Reload api module to pick up new settings
        if "assisted_service_mcp.src.api" in sys.modules:
            del sys.modules["assisted_service_mcp.src.api"]
        api_mod = importlib.import_module("assisted_service_mcp.src.api")
        return api_mod


def test_api_uses_sse_when_configured() -> None:
    api_mod = load_app_with_transport("sse")
    assert api_mod.app.state.transport_type == "sse"
    assert api_mod.app.state.path == "/sse"


def test_api_uses_streamable_http_when_configured() -> None:
    api_mod = load_app_with_transport("streamable-http")
    assert api_mod.app.state.transport_type == "streamable-http"
    assert api_mod.app.state.path == "/mcp"


def ensure_metrics_route(app) -> None:  # type: ignore[no-untyped-def]
    # Attach /metrics route for the test (normally added in main())
    from assisted_service_mcp.src.metrics import (
        metrics as metrics_endpoint,
    )  # pylint: disable=import-outside-toplevel

    existing_paths = {r.path for r in getattr(app, "routes", []) if hasattr(r, "path")}
    if "/metrics" not in existing_paths:
        app.add_route("/metrics", metrics_endpoint)


@pytest.mark.parametrize("transport", ["sse", "streamable-http"])
def test_metrics_endpoint_present_and_exposes_prometheus(transport: str) -> None:
    api_mod = load_app_with_transport(transport)
    app = api_mod.app
    ensure_metrics_route(app)

    with TestClient(app) as client:
        resp = client.get("/metrics")
        assert resp.status_code == 200
        # Prometheus exposition format typically includes HELP/TYPE lines
        assert "HELP" in resp.text or "# HELP" in resp.text


def _expected_transport_paths(transport: str) -> set[str]:
    """Routes FastMCP mounts for this transport, using the library's own path settings."""
    if transport == "sse":
        return {
            fastmcp_settings.sse_path,
            fastmcp_settings.message_path.rstrip("/"),
        }
    return {fastmcp_settings.streamable_http_path}


@pytest.mark.parametrize("transport", ["sse", "streamable-http"])
def test_transport_routes_are_mounted(transport: str) -> None:
    """The app mounts MCP transport routes; there is no dedicated / liveness route."""
    api_mod = load_app_with_transport(transport)
    mounted_paths = {
        route.path for route in api_mod.app.routes if hasattr(route, "path")
    }
    assert _expected_transport_paths(transport).issubset(mounted_paths)


def test_sse_route_returns_endpoint_event() -> None:
    """GET the SSE route and read the first event. The stream stays open after that."""
    api_mod = load_app_with_transport("sse")
    with (
        TestClient(api_mod.app) as client,
        client.stream("GET", fastmcp_settings.sse_path) as response,
    ):
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        chunk = next(response.iter_bytes()).decode()
    assert "event: endpoint" in chunk
    assert fastmcp_settings.message_path in chunk


def test_streamable_http_initialize_returns_server_info() -> None:
    """POST an MCP initialize request and check the server answers on the HTTP route."""
    api_mod = load_app_with_transport("streamable-http")
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"},
        },
    }
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    with TestClient(api_mod.app) as client:
        response = client.post(
            fastmcp_settings.streamable_http_path,
            json=request,
            headers=headers,
        )
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert '"protocolVersion":"2025-03-26"' in response.text
    assert '"name":"AssistedService"' in response.text


def test_supported_transports_match_settings() -> None:
    api_mod = load_app_with_transport("sse")
    assert api_mod.SUPPORTED_TRANSPORTS == {"sse", "streamable-http"}
