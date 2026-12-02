"""Unit tests for the set_host_role tool.

The Assisted Service client is mocked. These tests call the tool function
directly and do not start the MCP server.
"""

from typing import Literal
from unittest.mock import AsyncMock, Mock, patch

import pytest

from assisted_service_mcp.src.service_client.exceptions import AssistedServiceAPIError
from assisted_service_mcp.src.tools import host_tools
from assisted_service_mcp.src.tools.response_formatting import format_host_summary
from tests.create_objects_helpers import create_test_host
from tests.tool_test_helpers import TEST_TOKEN, patch_inventory_client, test_token

HOST_TOOLS_CLIENT = "assisted_service_mcp.src.tools.host_tools.InventoryClient"
HOST_ID = "hid"
CLUSTER_ID = "cid"
INFRA_ENV_ID = "ie1"
ROLE: Literal["auto-assign", "master", "worker"] = "worker"


def _client() -> Mock:
    host = create_test_host(host_id=HOST_ID, role=ROLE)
    host.fencing_credentials = "password=secret"
    host.user_name = "roni"
    client = Mock()
    client.update_host = AsyncMock(return_value=host)
    return client


async def _invoke(
    client: Mock,
    *,
    infra_env_id: str | None = INFRA_ENV_ID,
    infra_env_error: Exception | None = None,
) -> tuple[str, Mock, AsyncMock]:
    lookup = AsyncMock(return_value=infra_env_id)
    if infra_env_error is not None:
        lookup = AsyncMock(side_effect=infra_env_error)
    with (
        patch(
            "assisted_service_mcp.src.tools.host_tools._get_cluster_infra_env_id",
            new=lookup,
        ),
        patch_inventory_client(HOST_TOOLS_CLIENT, client) as inventory_client,
    ):
        result = await host_tools.set_host_role(test_token, HOST_ID, CLUSTER_ID, ROLE)
    return result, inventory_client, lookup


@pytest.mark.asyncio
async def test_set_host_role_returns_allowlisted_host_summary() -> None:
    client = _client()
    host = client.update_host.return_value

    result, inventory_client, infra_env_lookup = await _invoke(client)

    assert result == format_host_summary(host)
    assert "secret" not in result
    assert "roni" not in result
    inventory_client.assert_called_once_with(TEST_TOKEN)
    infra_env_lookup.assert_awaited_once_with(client, CLUSTER_ID)
    client.update_host.assert_awaited_once_with(HOST_ID, INFRA_ENV_ID, host_role=ROLE)


@pytest.mark.asyncio
async def test_set_host_role_missing_infra_env_propagates() -> None:
    client = _client()

    with pytest.raises(ValueError, match="No InfraEnv found for cluster cid"):
        await _invoke(
            client,
            infra_env_error=ValueError("No InfraEnv found for cluster cid"),
        )

    client.update_host.assert_not_called()


@pytest.mark.asyncio
async def test_set_host_role_api_error_propagates() -> None:
    client = _client()
    client.update_host.side_effect = AssistedServiceAPIError("role update failed")

    with pytest.raises(AssistedServiceAPIError, match="role update failed"):
        await _invoke(client)

    client.update_host.assert_awaited_once_with(HOST_ID, INFRA_ENV_ID, host_role=ROLE)
