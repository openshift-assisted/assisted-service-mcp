"""Unit tests for the list_static_network_config tool.

The Assisted Service client is mocked. These tests call the tool function
directly and do not start the MCP server.
"""

import json
from unittest.mock import AsyncMock, Mock

import pytest

from assisted_service_mcp.src.service_client.exceptions import AssistedServiceAPIError
from assisted_service_mcp.src.tools import network_tools
from tests.tool_test_helpers import TEST_TOKEN, invoke_with_client, test_token

NETWORK_TOOLS_CLIENT = "assisted_service_mcp.src.tools.network_tools.InventoryClient"
CLUSTER_ID = "cid"
INFRA_ENV_ERROR = (
    "ERROR: this cluster doesn't have exactly 1 infra env, "
    "cannot manage static network config"
)
# Assisted Installer types InfraEnv.static_network_config as a JSON string.
STATIC_NETWORK_CONFIG_JSON = (
    '[{"mac_interface_map": [{"logical_nic_name": "eth0", '
    '"mac_address": "00:11:22:33:44:55"}], "network_yaml": "interfaces: []\\n"}]'
)


def _client(infra_envs: list[dict[str, object]]) -> Mock:
    client = Mock()
    client.list_infra_envs = AsyncMock(return_value=infra_envs)
    return client


async def _invoke(client: Mock) -> tuple[str, Mock]:
    return await invoke_with_client(
        NETWORK_TOOLS_CLIENT,
        client,
        network_tools.list_static_network_config(test_token, CLUSTER_ID),
    )


@pytest.mark.asyncio
async def test_list_static_network_config_returns_encoded_string() -> None:
    client = _client([{"static_network_config": STATIC_NETWORK_CONFIG_JSON}])

    result, inventory_client = await _invoke(client)

    # Tool returns the API string as-is (not double-encoded).
    assert result == STATIC_NETWORK_CONFIG_JSON
    assert isinstance(result, str)
    parsed = json.loads(result)
    assert isinstance(parsed, list)
    assert len(parsed) == 1
    assert parsed[0]["mac_interface_map"][0]["logical_nic_name"] == "eth0"
    inventory_client.assert_called_once_with(TEST_TOKEN)
    client.list_infra_envs.assert_awaited_once_with(CLUSTER_ID)


@pytest.mark.asyncio
async def test_list_static_network_config_missing_config_returns_empty_list() -> None:
    client = _client([{"id": "ie1"}])

    result, _inventory_client = await _invoke(client)

    assert result == "[]"
    assert json.loads(result) == []


@pytest.mark.asyncio
async def test_list_static_network_config_wrong_infra_env_count_returns_error() -> None:
    client = _client([{"id": "a"}, {"id": "b"}])

    result, _inventory_client = await _invoke(client)

    assert result == INFRA_ENV_ERROR


@pytest.mark.asyncio
async def test_list_static_network_config_api_error_propagates() -> None:
    client = _client([])
    client.list_infra_envs.side_effect = AssistedServiceAPIError("list failed")

    with pytest.raises(AssistedServiceAPIError, match="list failed"):
        await _invoke(client)


@pytest.mark.asyncio
@pytest.mark.parametrize("encoded", [True, False])
async def test_list_redacts_network_credentials_without_mutating_hosts(
    encoded: bool,
) -> None:
    network = "interfaces: [{name: eth0, 802-1x: {private-key-password: SECRET}}]"
    hosts = [{"network_yaml": network}, {"network_yaml": "interfaces: []"}]
    client = _client(
        [{"static_network_config": json.dumps(hosts) if encoded else hosts}]
    )

    result, _ = await _invoke(client)

    assert "SECRET" not in result
    assert json.loads(result) == [
        {"network_yaml": network.replace("SECRET", "'*** REDACTED ***'")},
        hosts[1],
    ]
    assert hosts[0]["network_yaml"] == network


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "config",
    [
        '[{"network_yaml":"password: SECRET"}',
        '{"network_yaml":"password: SECRET"}',
        [{"network_yaml": {"password": "SECRET"}}],
        ["password: SECRET"],
        [{"password": "SECRET"}],
    ],
)
async def test_list_withholds_invalid_network_config(config: object) -> None:
    result, _ = await _invoke(_client([{"static_network_config": config}]))
    assert result.startswith("ERROR:")
    assert "SECRET" not in result
