"""Unit tests for the set_cluster_vips tool.

The Assisted Service client is mocked. These tests call the tool function
directly and do not start the MCP server.
"""

from unittest.mock import Mock

import pytest

from assisted_service_mcp.src.service_client.exceptions import AssistedServiceAPIError
from assisted_service_mcp.src.tools import cluster_tools
from assisted_service_mcp.src.tools.response_formatting import format_cluster_summary
from tests.create_objects_helpers import create_test_cluster
from tests.tool_test_helpers import (
    TEST_TOKEN,
    invoke_with_client,
    test_token,
    update_cluster_client,
)

CLUSTER_TOOLS_CLIENT = "assisted_service_mcp.src.tools.cluster_tools.InventoryClient"
CLUSTER_ID = "cid"
API_VIP = "10.0.0.2"
INGRESS_VIP = "10.0.0.3"


async def _invoke(
    client: Mock,
    *,
    cluster_id: str = CLUSTER_ID,
    api_vip: str = API_VIP,
    ingress_vip: str = INGRESS_VIP,
) -> tuple[str, Mock]:
    return await invoke_with_client(
        CLUSTER_TOOLS_CLIENT,
        client,
        cluster_tools.set_cluster_vips(test_token, cluster_id, api_vip, ingress_vip),
    )


@pytest.mark.asyncio
async def test_set_cluster_vips_returns_allowlisted_cluster_summary() -> None:
    cluster = create_test_cluster(cluster_id=CLUSTER_ID)
    cluster.ssh_public_key = "ssh-rsa AAAA should-not-appear"
    client = update_cluster_client(cluster)

    result, inventory_client = await _invoke(client)

    assert result == format_cluster_summary(cluster)
    assert "should-not-appear" not in result
    inventory_client.assert_called_once_with(TEST_TOKEN)
    client.update_cluster.assert_awaited_once_with(
        CLUSTER_ID, api_vip=API_VIP, ingress_vip=INGRESS_VIP
    )


@pytest.mark.asyncio
async def test_set_cluster_vips_api_error_propagates() -> None:
    client = update_cluster_client()
    client.update_cluster.side_effect = AssistedServiceAPIError("vip update failed")

    with pytest.raises(AssistedServiceAPIError, match="vip update failed"):
        await _invoke(client)

    client.update_cluster.assert_awaited_once_with(
        CLUSTER_ID, api_vip=API_VIP, ingress_vip=INGRESS_VIP
    )
