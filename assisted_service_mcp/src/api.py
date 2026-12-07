"""ASGI application setup for the MCP server for Red Hat OpenShift assisted installer.

This module initializes the FastMCP server and creates an ASGI app
for deployment with uvicorn or any ASGI server.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from assisted_service_mcp.src.logger import configure_logging
from assisted_service_mcp.src.settings import settings

if TYPE_CHECKING:
    from assisted_service_mcp.src.mcp import AssistedServiceMCPServer


configured_logger = configure_logging()


def _create_server() -> AssistedServiceMCPServer:
    from assisted_service_mcp.src.mcp import AssistedServiceMCPServer

    return AssistedServiceMCPServer()


server = _create_server()

# Create ASGI app with configured transport
SUPPORTED_TRANSPORTS = {"sse", "streamable-http"}
if settings.TRANSPORT and settings.TRANSPORT not in SUPPORTED_TRANSPORTS:
    configured_logger.warning(
        "Unsupported TRANSPORT=%r (supported: %s).",
        settings.TRANSPORT,
        ", ".join(sorted(SUPPORTED_TRANSPORTS)),
    )
stateless = settings.TRANSPORT == "streamable-http"
app = server.mcp.http_app(
    stateless_http=stateless,
    transport=settings.TRANSPORT,
)
configured_logger.info(
    "Using %s transport (%s)",
    "SSE" if settings.TRANSPORT == "sse" else "StreamableHTTP",
    "stateful" if settings.TRANSPORT == "sse" else "stateless",
)
