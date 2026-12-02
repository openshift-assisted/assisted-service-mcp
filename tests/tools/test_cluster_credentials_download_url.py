"""Unit tests for the cluster_credentials_download_url tool.

The Assisted Service client is mocked. These tests call the tool function
directly and do not start the MCP server.
"""

import json
import logging
from datetime import datetime
from unittest.mock import AsyncMock, Mock

import pytest

from assisted_service_mcp.src.logger import log
from assisted_service_mcp.src.service_client.exceptions import AssistedServiceAPIError
from assisted_service_mcp.src.tools import download_tools
from tests.tool_test_helpers import (
    TEST_TOKEN,
    patch_inventory_client,
    test_token,
)

DOWNLOAD_TOOLS_CLIENT = "assisted_service_mcp.src.tools.download_tools.InventoryClient"
CLUSTER_ID = "cid"
FILE_NAME = "kubeconfig"
PRESIGNED_CREDENTIALS_URL = (
    "https://s3.example/kubeconfig?X-Amz-Credential=AKIA&X-Amz-Signature=cred123"
    "&X-Amz-Security-Token=tok"
)


class _PresignedUrl:
    def __init__(self, url: str, expires_at: datetime | None) -> None:
        self.url = url
        self.expires_at = expires_at


def _client(result: object) -> Mock:
    client = Mock()
    client.get_presigned_for_cluster_credentials = AsyncMock(return_value=result)
    return client


async def _invoke(
    client: Mock,
    *,
    cluster_id: str = CLUSTER_ID,
    file_name: str = FILE_NAME,
) -> tuple[str, Mock]:
    with patch_inventory_client(DOWNLOAD_TOOLS_CLIENT, client) as inventory_client:
        result = await download_tools.cluster_credentials_download_url(
            test_token, cluster_id, file_name
        )
    client.get_presigned_for_cluster_credentials.assert_awaited_once_with(
        cluster_id, file_name
    )
    return result, inventory_client


@pytest.mark.asyncio
async def test_cluster_credentials_download_url_returns_url_without_expiration(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = _client(_PresignedUrl(PRESIGNED_CREDENTIALS_URL, None))

    with caplog.at_level(logging.INFO, logger=log.name):
        result, inventory_client = await _invoke(client)

    assert json.loads(result) == {"url": PRESIGNED_CREDENTIALS_URL}
    assert PRESIGNED_CREDENTIALS_URL not in caplog.text
    assert "X-Amz-Signature=cred123" not in caplog.text
    inventory_client.assert_called_once_with(TEST_TOKEN)


@pytest.mark.asyncio
async def test_cluster_credentials_download_url_includes_expiration() -> None:
    client = _client(
        _PresignedUrl(
            "https://u/kubeconfig",
            datetime.fromisoformat("2025-01-01T00:00:00+00:00"),
        )
    )

    result, _inventory_client = await _invoke(client)

    assert json.loads(result) == {
        "url": "https://u/kubeconfig",
        "expires_at": "2025-01-01T00:00:00Z",
    }


@pytest.mark.asyncio
async def test_cluster_credentials_download_url_error_redacts_secrets() -> None:
    secret_url = (
        "https://s3.example/kubeconfig?X-Amz-Credential=AKIA&X-Amz-Signature=leak"
    )
    client = _client(None)
    client.get_presigned_for_cluster_credentials.side_effect = AssistedServiceAPIError(
        f"bad ssh_public_key='ssh-rsa SECRETKEY' url {secret_url}"
    )

    result, _inventory_client = await _invoke(client)

    assert "SECRETKEY" not in result
    assert secret_url not in result
    assert "leak" not in result
    assert "Failed to retrieve credentials URL" in result


@pytest.mark.asyncio
async def test_cluster_credentials_download_url_api_error_returns_json() -> None:
    client = _client(None)
    client.get_presigned_for_cluster_credentials.side_effect = AssistedServiceAPIError(
        "boom"
    )

    result, _inventory_client = await _invoke(client)

    assert json.loads(result) == {"error": "Failed to retrieve credentials URL: boom"}


@pytest.mark.asyncio
async def test_cluster_credentials_download_url_missing_url_returns_json() -> None:
    client = _client(None)

    result, _inventory_client = await _invoke(client)

    assert json.loads(result) == {"error": "No credentials URL available"}
