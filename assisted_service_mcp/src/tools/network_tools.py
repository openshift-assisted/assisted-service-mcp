"""Network configuration tools for the MCP server for Red Hat OpenShift assisted installer."""

import json
from collections.abc import Callable
from typing import Annotated

import yaml
from jinja2 import TemplateError
from pydantic import Field

from assisted_service_mcp.src.logger import log
from assisted_service_mcp.src.metrics import track_tool_usage
from assisted_service_mcp.src.service_client.assisted_service_api import InventoryClient
from assisted_service_mcp.src.tools.response_formatting import (
    REDACTION_MARKER,
    format_infra_env_summary,
    redact_static_network_config,
)
from assisted_service_mcp.src.tools.shared_helpers import _get_cluster_infra_env_id
from assisted_service_mcp.src.utils.static_network import (
    NMStateTemplateParams,
    add_or_replace_static_host_config_yaml,
    generate_nmstate_from_template,
    remove_static_host_config_by_index,
    validate_and_parse_nmstate,
)


@track_tool_usage()
async def validate_nmstate_yaml(
    _get_access_token_func: Callable[[], str],
    nmstate_yaml: Annotated[
        str,
        Field(
            description="The NMState YAML document to validate. This defines static network configuration for a host."
        ),
    ],
) -> str:
    r"""Validate an NMState YAML document before applying to hosts.

    Validates the YAML syntax and structure to ensure it's correct before submitting to the
    cluster. Always validate YAML after generating or manually editing before applying it to
    hosts. Invalid YAML will cause host configuration failures.

    Prerequisites:
        - NMState YAML document (from generate_nmstate_yaml or manual creation)

    Returns:
        str: "YAML is valid" if successful, otherwise error message.
    """
    validate_and_parse_nmstate(nmstate_yaml)
    return "YAML is valid"


@track_tool_usage()
async def generate_nmstate_yaml(
    _get_access_token_func: Callable[[], str],
    params: Annotated[
        NMStateTemplateParams,
        Field(
            description="Structured network configuration parameters including interface name, IP addresses (IPv4/IPv6), DNS servers, gateway, and routes. Use NMStateTemplateParams schema."
        ),
    ],
) -> str:
    """Generate NMState YAML from structured network parameters.

    Creates NMState YAML configuration from structured parameters rather than writing YAML
    manually. Always use this to generate initial YAML from user requirements, then validate
    and optionally tweak the result. Do not generate nmstate yaml from scratch without calling
    this tool.

    Prerequisites:
        - Network information from user (interface, IPs, gateway, DNS)

    Returns:
        str: Generated nmstate YAML or error message.
    """
    log.info("Generate nmstate yaml with params: %s", params.model_dump_json(indent=2))
    try:
        generated = generate_nmstate_from_template(params)
        log.debug("Generated yaml: %s", generated)
        return generated
    except TemplateError as e:
        log.error("Failed to render nmstate template", exc_info=e)
        return f"ERROR: Failed to generate nmstate yaml: {e!s}"
    except yaml.YAMLError as e:
        log.error("Failed to generate valid nmstate yaml", exc_info=e)
        return f"ERROR: Failed to generate nmstate yaml: {e!s}"


@track_tool_usage()
async def alter_static_network_config_nmstate_for_host(
    get_access_token_func: Callable[[], str],
    cluster_id: Annotated[
        str,
        Field(description="The unique identifier of the cluster to configure."),
    ],
    index: Annotated[
        int | None,
        Field(
            description="The position of the host in the static network configuration list. Use None to append a new host configuration. Use 0, 1, 2, etc. to replace or delete an existing host configuration."
        ),
    ],
    new_nmstate_yaml: Annotated[
        str | None,
        Field(
            description="The validated NMState YAML to apply. Use None to delete the configuration at the specified index. Provide YAML to add or update a configuration."
        ),
    ],
) -> str:
    r"""Add, replace, or delete static network configuration for a host.

    Manages static network configurations for cluster hosts. To add a new host config, use
    index=None and provide YAML. To update an existing host config, provide the index and
    new YAML. To remove a host config, provide the index and set YAML=None.
    Masked credentials from list_static_network_config cannot be submitted.

    Examples:
        - alter_static_network_config_nmstate_for_host("cluster-uuid", None, "interfaces:\\n- name: eth0...")  # Add new host config
        - alter_static_network_config_nmstate_for_host("cluster-uuid", 0, "interfaces:\\n- name: eth1...")  # Update first host
        - alter_static_network_config_nmstate_for_host("cluster-uuid", 1, None)  # Delete second host config

    Prerequisites:
        - Validated NMState YAML (from validate_nmstate_yaml), when adding or updating hosts
        - Cluster with infrastructure environment
        - Know which host corresponds to which index (first boot = index 0, second = 1, etc.)

    Returns:
        str: Allowlisted InfraEnv summary, including static_network_config.
            The download URL and SSH key value are omitted.
    """
    if new_nmstate_yaml is not None and REDACTION_MARKER in new_nmstate_yaml:
        raise ValueError(
            "Cannot apply YAML with redacted values. Restore the original "
            "credentials from a secure source before applying the configuration."
        )

    client = InventoryClient(get_access_token_func())
    infra_env_id = await _get_cluster_infra_env_id(client, cluster_id)
    infra_env = await client.get_infra_env(infra_env_id)

    if new_nmstate_yaml is None:
        if index is None:
            raise ValueError("index cannot be null when removing a host yaml")
        if not infra_env.static_network_config:
            raise ValueError(
                "cannot remove host yaml with empty existing static network config"
            )
        static_network_config = remove_static_host_config_by_index(
            existing_static_network_config=infra_env.static_network_config, index=index
        )
    else:
        static_network_config = add_or_replace_static_host_config_yaml(
            existing_static_network_config=infra_env.static_network_config,
            index=index,
            new_nmstate_yaml=new_nmstate_yaml,
        )

    result = await client.update_infra_env(
        infra_env_id, static_network_config=static_network_config
    )
    return format_infra_env_summary(result)


@track_tool_usage()
async def list_static_network_config(
    get_access_token_func: Callable[[], str],
    cluster_id: Annotated[
        str,
        Field(description="The unique identifier of the cluster to query."),
    ],
) -> str:
    """List all static network configurations for cluster hosts.

    Shows all static network configurations applied to the cluster's infrastructure
    environment. Each configuration in the array corresponds to one host, in the order
    they were added. Use the array index when updating or deleting specific host
    configurations.

    Prerequisites:
        - Cluster with infrastructure environment

    Returns:
        str: JSON-encoded array of static network configs, or an error message.
            Credentials are masked. A missing value returns ``[]``.
    """
    client = InventoryClient(get_access_token_func())
    infra_envs = await client.list_infra_envs(cluster_id)
    log.info("Found %d InfraEnvs for cluster %s", len(infra_envs), cluster_id)

    if len(infra_envs) != 1:
        log.warning(
            "cluster %s has %d infra_envs, expected 1", cluster_id, len(infra_envs)
        )
        return "ERROR: this cluster doesn't have exactly 1 infra env, cannot manage static network config"

    raw = infra_envs[0].get("static_network_config")
    if raw is None or raw == "":
        return "[]"
    config = redact_static_network_config(raw)
    if config is None:
        return "ERROR: cannot safely display invalid static network configuration"
    # The API types this field as a JSON string. Do not json.dumps a string again.
    if isinstance(config, str):
        return config
    return json.dumps(config)
