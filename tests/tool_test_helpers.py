"""Shared setup helpers for MCP tool unit tests that mock InventoryClient."""

import logging
from collections.abc import Awaitable, Iterator
from contextlib import contextmanager
from datetime import datetime
from unittest.mock import AsyncMock, Mock, patch

import pytest
from assisted_service_client import models

from assisted_service_mcp.src.logger import log
from tests.create_objects_helpers import create_test_cluster

TEST_TOKEN = "test-access-token"


class FakePresignedUrl:
    """Stand-in for the Assisted Service PresignedUrl model in download-tool tests."""

    def __init__(self, url: str | None, expires_at: datetime | None) -> None:
        self.url = url
        self.expires_at = expires_at


@contextmanager
def capture_app_logs(caplog: pytest.LogCaptureFixture) -> Iterator[None]:
    """Capture the application logger, including when it does not propagate.

    Logs a sentinel so later assertions that a secret is absent are based on
    records this handler actually received.
    """
    app_logger = logging.getLogger(log.name)
    app_logger.addHandler(caplog.handler)
    try:
        with caplog.at_level(logging.INFO, logger=log.name):
            app_logger.info("download-log-capture-sentinel")
            yield
    finally:
        app_logger.removeHandler(caplog.handler)


def test_token() -> str:
    """Zero-arg token callable passed into tool functions under test."""
    return TEST_TOKEN


test_token.__test__ = False  # pyright: ignore[reportFunctionMemberAccess]


@contextmanager
def patch_inventory_client(import_path: str, client: Mock) -> Iterator[Mock]:
    """Patch InventoryClient where a tool module imports it."""
    with patch(import_path, return_value=client) as inventory_client:
        yield inventory_client


async def invoke_with_client[T](
    import_path: str,
    client: Mock,
    tool_call: Awaitable[T],
) -> tuple[T, Mock]:
    """Await a tool call while InventoryClient is patched to return client."""
    with patch_inventory_client(import_path, client) as inventory_client:
        result = await tool_call
    return result, inventory_client


def update_cluster_client(
    cluster: models.Cluster | None = None,
) -> Mock:
    """InventoryClient mock whose update_cluster returns a Cluster model."""
    client = Mock()
    client.update_cluster = AsyncMock(
        return_value=cluster or create_test_cluster(cluster_id="cid")
    )
    return client


def events_client(events: str) -> Mock:
    """InventoryClient mock whose get_events returns the given events payload."""
    client = Mock()
    client.get_events = AsyncMock(return_value=events)
    return client
