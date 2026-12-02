"""Download URL tools for the MCP server for Red Hat OpenShift assisted installer.

Presigned download URLs are intentional capability tokens for these tools only:
return them to the calling client, include expiry when available, and never log
the URL value (query credentials are also covered by log redaction).
"""

import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated, Any

from assisted_service_client import models
from pydantic import Field

from assisted_service_mcp.src.logger import log, redact_sensitive_data
from assisted_service_mcp.src.metrics import track_tool_usage
from assisted_service_mcp.src.service_client.assisted_service_api import InventoryClient

# Define a constant for zero datetime
ZERO_DATETIME = datetime(1, 1, 1, tzinfo=UTC)


def _format_presigned_url(presigned_url: models.PresignedUrl) -> dict[str, Any]:
    r"""
    Format a presigned URL object into a readable string.

    Args:
        presigned_url: A PresignedUrl object with url and optional expires_at attributes.

    Returns:
        dict: A dict containing URL and optional expiration time.
            Format:
                {
                    url: <url>
                    expires_at: <expiration> (if expiration exists)
                }
    """
    presigned_url_dict = {
        "url": presigned_url.url,
    }

    # Only include expiration time if it's a meaningful date (not a zero/default value)
    if presigned_url.expires_at and presigned_url.expires_at != ZERO_DATETIME:
        presigned_url_dict["expires_at"] = presigned_url.expires_at.isoformat().replace(
            "+00:00", "Z"
        )

    return presigned_url_dict


@track_tool_usage()
async def cluster_iso_download_url(
    get_access_token_func: Callable[[], str],
    cluster_id: Annotated[
        str,
        Field(
            description="The unique identifier of the cluster whose ISO image URL will be retrieved."
        ),
    ],
) -> str:
    """Get ISO download URL(s) for cluster boot images.

    Retrieves time-limited download URLs for all infrastructure environment ISOs
    associated with the cluster. These bootable ISOs are used to boot hosts for automatic
    discovery and installation. Download the ISO and boot your hosts from it (USB, virtual
    media) to add them to the cluster. URLs are time-limited for security and will
    expire after a period.

    Prerequisites:
        - Cluster with created infrastructure environment (automatically created by create_cluster)

    Returns:
        str: JSON array with ISO URLs and optional expiration times, or message if no ISOs found.
    """
    log.info("Retrieving InfraEnv ISO URLs for cluster_id: %s", cluster_id)
    try:
        token = get_access_token_func()
        client = InventoryClient(token)
        infra_envs = await client.list_infra_envs(cluster_id)
    except Exception as e:  # noqa: BLE001
        # Preserve the tool's user-facing error response for retrieval failures.
        log.error("Failed to retrieve infrastructure environments: %s", e)
        return redact_sensitive_data(f"Error retrieving ISO URLs: {e!s}")

    if not infra_envs:
        log.info("No infrastructure environments found for cluster %s", cluster_id)
        return "No ISO download URLs found for this cluster."

    log.info(
        "Found %d infrastructure environments for cluster %s",
        len(infra_envs),
        cluster_id,
    )

    # Get presigned URLs for each infra env
    iso_info = []
    for infra_env in infra_envs:
        infra_env_id = infra_env.get("id", "unknown")

        try:
            presigned_url = await client.get_infra_env_download_url(infra_env_id)
        except Exception as e:  # noqa: BLE001
            # Keep processing other InfraEnvs if one ISO URL retrieval fails.
            log.error(
                "Failed to get download URL for infra env %s: %s", infra_env_id, e
            )
            continue

        if presigned_url and presigned_url.url:
            iso_info.append(_format_presigned_url(presigned_url))
        else:
            log.warning(
                "No ISO download URL found for infra env %s",
                infra_env_id,
            )

    if not iso_info:
        log.info(
            "No ISO download URLs found in infrastructure environments for cluster %s",
            cluster_id,
        )
        return "No ISO download URLs found for this cluster."

    log.info("Returning %d ISO URLs for cluster %s", len(iso_info), cluster_id)
    return json.dumps(iso_info)


@track_tool_usage()
async def cluster_credentials_download_url(
    get_access_token_func: Callable[[], str],
    cluster_id: Annotated[
        str,
        Field(
            description="The unique identifier of the cluster to get credentials for."
        ),
    ],
    file_name: Annotated[
        str,
        Field(
            description="The type of credential file to download. Valid options: 'kubeconfig' (standard kubeconfig for cluster access - use this), 'kubeconfig-noingress' (kubeconfig without ingress), 'kubeadmin-password' (the kubeadmin user password)."
        ),
    ],
) -> str:
    """Get presigned download URL for cluster credentials after installation completes.

    Retrieves a presigned URL for downloading cluster credential files such as
    kubeconfig, kubeadmin password, or kubeconfig without ingress configuration.
    For a successfully installed cluster the kubeconfig file should always be used
    over the kubeconfig-noingress file.
    The URL is time-limited and provides secure access to sensitive cluster files.
    Whenever a URL is returned provide the user with information on the expiration
    of that URL if possible.

    Prerequisites:
        - Successfully completed cluster installation (check status with cluster_info)

    Returns:
        str: JSON with presigned URL and optional expiration timestamp.
    """
    log.info(
        "Getting presigned URL for cluster %s credentials file %s",
        cluster_id,
        file_name,
    )
    try:
        client = InventoryClient(get_access_token_func())
        result = await client.get_presigned_for_cluster_credentials(
            cluster_id, file_name
        )
    except Exception as e:  # noqa: BLE001
        # Preserve the JSON error response expected by callers.
        log.error("Failed to retrieve credentials URL: %s", e)
        return json.dumps(
            {
                "error": redact_sensitive_data(
                    f"Failed to retrieve credentials URL: {e!s}"
                )
            }
        )

    if not result:
        log.warning(
            "No presigned URL returned for cluster %s file %s", cluster_id, file_name
        )
        return json.dumps({"error": "No credentials URL available"})

    log.info(
        "Successfully retrieved presigned URL for cluster %s credentials file %s",
        cluster_id,
        file_name,
    )

    return json.dumps(_format_presigned_url(result))


@track_tool_usage()
async def cluster_logs_download_url(
    get_access_token_func: Callable[[], str],
    cluster_id: Annotated[
        str,
        Field(description="The unique identifier of the cluster to get logs for."),
    ],
) -> str:
    """Get the logs URL for a cluster.

    Returns:
        str: JSON with presigned URL for downloading cluster logs.
    """
    log.info("Getting presigned URL for cluster %s logs", cluster_id)
    try:
        client = InventoryClient(get_access_token_func())
        logs_url = await client.get_presigned_cluster_logs_url(cluster_id)
    except Exception as e:  # noqa: BLE001
        # Preserve the JSON error response expected by callers.
        log.error("Failed to retrieve logs URL: %s", e)
        return json.dumps(
            {
                "error": redact_sensitive_data(
                    f"Failed to retrieve logs URL for cluster {cluster_id}: {e!s}"
                )
            }
        )

    if not logs_url:
        log.warning("No logs URL available for cluster %s", cluster_id)
        return json.dumps({"error": f"No logs URL available for cluster {cluster_id}"})

    log.info("Successfully retrieved logs URL for cluster %s", cluster_id)
    return json.dumps({"url": logs_url})
