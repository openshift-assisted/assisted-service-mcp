"""Allowlisted formatting of API models for MCP tool responses.

Full model dumps (``to_str()`` / ``to_dict()``) can include SSH keys, download
URLs, PII, and other fields that should not be returned to MCP clients unless a
tool specifically needs them. These helpers pick safe, tool-relevant fields.
"""

from __future__ import annotations

import json
import pprint
from collections.abc import Iterable, Mapping
from typing import Any

import yaml

from assisted_service_mcp.src.logger import (
    redact_sensitive_data,
    redact_sensitive_object,
)

# Credential fields that nmstate may embed in network_yaml. Redacted only on
# the copy rendered to the client.
_NMSTATE_SECRET_KEYS = frozenset(
    {"private-key-password", "private-key", "password", "psk"}
)
REDACTION_MARKER = "*** REDACTED ***"

# Cluster fields useful across mutate/read tools. Intentionally omits:
# ssh_public_key, user_name, email_domain, http(s)_proxy, image_info (may embed
# download URLs / SSH), ignition_endpoint, install_config_overrides, org_id.
_CLUSTER_SUMMARY_FIELDS: tuple[str, ...] = (
    "id",
    "name",
    "openshift_version",
    "status",
    "status_info",
    "base_dns_domain",
    "cpu_architecture",
    "high_availability_mode",
    "platform",
    "api_vips",
    "ingress_vips",
    "machine_networks",
    "cluster_networks",
    "service_networks",
    "user_managed_networking",
    "network_type",
    "control_plane_count",
    "total_host_count",
    "ready_host_count",
    "enabled_host_count",
    "progress",
    "validations_info",
    "operator_bundles",
    "monitored_operators",
    "pull_secret_set",
)

# Extra fields for cluster_info (still no SSH / PII / download URLs).
_CLUSTER_DETAIL_EXTRA_FIELDS: tuple[str, ...] = (
    "api_vip_dns_name",
    "vip_dhcp_allocation",
    "schedulable_masters",
    "logs_info",
    "install_started_at",
    "install_completed_at",
    "created_at",
    "updated_at",
)

_HOST_SUMMARY_FIELDS: tuple[str, ...] = (
    "id",
    "requested_hostname",
    "status",
    "status_info",
    "role",
    "suggested_role",
    "bootstrap",
    "progress",
    "infra_env_id",
    "installation_disk_path",
    "validations_info",
)

# Hardware inventory is required for cluster_info (NICs, disks, addresses).
# Fencing credentials and usernames stay omitted.
_HOST_DETAIL_FIELDS: tuple[str, ...] = _HOST_SUMMARY_FIELDS + ("inventory",)

# InfraEnv fields for static-network updates. Omits download_url,
# ssh_authorized_key, user_name, email_domain, proxy, trust bundle.
_INFRA_ENV_SUMMARY_FIELDS: tuple[str, ...] = (
    "id",
    "name",
    "cluster_id",
    "type",
    "openshift_version",
    "cpu_architecture",
    "static_network_config",
    "pull_secret_set",
)


def _model_to_dict(obj: Any) -> dict[str, Any]:
    """Convert an API model to a plain dict."""
    if obj is None:
        return {}
    if isinstance(obj, Mapping):
        return dict(obj)
    to_dict = getattr(obj, "to_dict", None)
    if not callable(to_dict):
        raise TypeError(f"Cannot format {type(obj).__name__}: missing to_dict()")
    data = to_dict()
    if not isinstance(data, dict):
        raise TypeError(f"to_dict() on {type(obj).__name__} did not return a dict")
    return data


def _pick_fields(data: Mapping[str, Any], fields: Iterable[str]) -> dict[str, Any]:
    """Return only listed keys that are present and not None."""
    return {key: data[key] for key in fields if key in data and data[key] is not None}


def _redact_strings(value: Any) -> Any:
    """Redact secrets in strings before pprint escapes their quotes."""
    return redact_sensitive_object(value)


def _format_payload(payload: Mapping[str, Any]) -> str:
    """Render an allowlisted payload and strip any secret that slipped into a field."""
    cleaned = _redact_strings(dict(payload))
    return redact_sensitive_data(pprint.pformat(cleaned, sort_dicts=False))


def _with_ssh_public_key_set(
    data: Mapping[str, Any], model: Mapping[str, Any]
) -> dict[str, Any]:
    """Add ssh_public_key_set without exposing the key value."""
    payload = dict(data)
    payload["ssh_public_key_set"] = bool(model.get("ssh_public_key"))
    return payload


def format_host_summary(host: Any) -> str:
    """Format a Host for tool responses (no inventory / fencing / username)."""
    data = _pick_fields(_model_to_dict(host), _HOST_SUMMARY_FIELDS)
    return _format_payload(data)


def _credential_nodes(root: yaml.Node) -> set[yaml.Node] | None:
    """Find credential scalars, or return None for ambiguous structures."""
    # Composition resolves aliases to shared nodes. Avoid expanding cycles or
    # editing an anchor that another field relies on.
    pending: list[yaml.Node] = [root]
    seen: set[yaml.Node] = set()
    secrets: set[yaml.Node] = set()
    shared: set[yaml.Node] = set()
    while pending:
        node = pending.pop()
        if node in seen:
            shared.add(node)
            continue
        seen.add(node)
        if isinstance(node, yaml.SequenceNode):
            pending.extend(node.value)
        elif isinstance(node, yaml.MappingNode):
            for key, value in node.value:
                if not isinstance(key, yaml.ScalarNode):
                    return None
                if key.value.lower() in _NMSTATE_SECRET_KEYS:
                    if not isinstance(value, yaml.ScalarNode):
                        return None
                    secrets.add(value)
                pending.extend((key, value))

    return None if shared & secrets else secrets


def _redact_network_yaml(network_yaml: str) -> str:
    """Mask credential spans without reinterpreting or rewriting other YAML."""
    try:
        root = yaml.compose(network_yaml, Loader=yaml.SafeLoader)
    except (yaml.YAMLError, RecursionError):
        return REDACTION_MARKER
    if root is None:
        return network_yaml
    if not isinstance(root, (yaml.MappingNode, yaml.SequenceNode)):
        return REDACTION_MARKER

    secrets = _credential_nodes(root)
    if secrets is None:
        return REDACTION_MARKER
    parts: list[str] = []
    cursor = 0
    for secret in sorted(secrets, key=lambda item: item.start_mark.index):
        start, end = secret.start_mark.index, secret.end_mark.index
        # Block scalar spans include the line break before the next field.
        end = start + len(network_yaml[start:end].rstrip("\r\n"))
        if start != end:
            parts.extend((network_yaml[cursor:start], f"'{REDACTION_MARKER}'"))
            cursor = end
    parts.append(network_yaml[cursor:])
    return "".join(parts)


def redact_static_network_config(config: Any) -> str | list[Any] | None:
    """Preserve the API representation, returning None for unsafe host data."""
    try:
        hosts = json.loads(config) if isinstance(config, str) else config
    except (ValueError, RecursionError):
        return None
    if not isinstance(hosts, list):
        return None

    # Keep host positions stable. Clients address hosts by their array index.
    copied = hosts.copy()
    for index, host in enumerate(hosts):
        if not isinstance(host, Mapping):
            return None
        network = host.get("network_yaml")
        if not isinstance(network, str):
            return None
        redacted = _redact_network_yaml(network)
        if redacted != network:
            copied[index] = {**host, "network_yaml": redacted}
    if isinstance(config, str):
        return config if copied == hosts else json.dumps(copied)
    return copied


def format_infra_env_summary(infra_env: Any) -> str:
    """Format an InfraEnv without download URLs, SSH keys, or nmstate credentials."""
    model = _model_to_dict(infra_env)
    data = _pick_fields(model, _INFRA_ENV_SUMMARY_FIELDS)
    if "static_network_config" in data:
        config = redact_static_network_config(data.pop("static_network_config"))
        if config is not None:
            data["static_network_config"] = config
    data["ssh_authorized_key_set"] = bool(model.get("ssh_authorized_key"))
    return _format_payload(data)


def format_cluster_summary(cluster: Any) -> str:
    """Format a Cluster for mutate-tool confirmations (allowlisted fields only)."""
    model = _model_to_dict(cluster)
    data = _with_ssh_public_key_set(_pick_fields(model, _CLUSTER_SUMMARY_FIELDS), model)
    return _format_payload(data)


def format_cluster_detail(cluster: Any) -> str:
    """Format a Cluster for cluster_info with slim host entries.

    Includes operational detail needed for install triage, but omits SSH keys,
    PII, proxies, and download URLs.
    """
    model = _model_to_dict(cluster)
    fields = _CLUSTER_SUMMARY_FIELDS + _CLUSTER_DETAIL_EXTRA_FIELDS
    data = _with_ssh_public_key_set(_pick_fields(model, fields), model)

    if "hosts" in model and model["hosts"] is not None:
        data["hosts"] = [
            _pick_fields(_model_to_dict(host), _HOST_DETAIL_FIELDS)
            for host in model["hosts"]
        ]

    return _format_payload(data)
