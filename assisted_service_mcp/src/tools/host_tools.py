"""Host management tools for the MCP server for Red Hat OpenShift assisted installer."""

from collections.abc import Callable
from typing import Annotated, Literal

from pydantic import Field

from assisted_service_mcp.src.logger import log
from assisted_service_mcp.src.metrics import track_tool_usage
from assisted_service_mcp.src.service_client.assisted_service_api import InventoryClient
from assisted_service_mcp.src.tools.response_formatting import format_host_summary
from assisted_service_mcp.src.tools.shared_helpers import _get_cluster_infra_env_id


@track_tool_usage()
async def set_host_role(
    get_access_token_func: Callable[[], str],
    host_id: Annotated[
        str, Field(description="The unique identifier of the host to configure.")
    ],
    cluster_id: Annotated[
        str,
        Field(description="The unique identifier of the cluster containing the host."),
    ],
    role: Annotated[
        Literal["auto-assign", "master", "worker"],
        Field(
            description="The role to assign to the host. Valid options: 'auto-assign' (let installer decide), 'master' (control plane node with API server, etcd, scheduler), 'worker' (compute node for application workloads)."
        ),
    ],
) -> str:
    """Assign a specific role to a discovered host in the cluster.

    Sets whether a host will be a control plane (master) node or worker node. Use 'master'
    for nodes that will run the Kubernetes control plane (API server, etcd, scheduler).
    Use 'worker' for nodes that will only run application workloads. Use 'auto-assign' to
    let the installer choose based on cluster requirements. HA clusters require at least
    3 master nodes.

    Prerequisites:
        - Discovered host (boot from cluster ISO to discover)
        - Host ID from cluster_info host list
        - Cluster with infrastructure environment

    Returns:
        str: Allowlisted host summary (id, role, status, hostname).
            Inventory, fencing credentials, and usernames are omitted.
    """
    log.info("Setting role '%s' for host %s in cluster %s", role, host_id, cluster_id)
    client = InventoryClient(get_access_token_func())

    # Get the InfraEnv ID for the cluster
    infra_env_id = await _get_cluster_infra_env_id(client, cluster_id)

    # Update the host with the specified role
    result = await client.update_host(host_id, infra_env_id, host_role=role)
    log.info("Successfully set role for host %s in cluster %s", host_id, cluster_id)
    return format_host_summary(result)
