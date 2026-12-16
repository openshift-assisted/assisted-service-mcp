"""Unit tests for allowlisted MCP tool response formatting."""

import ast
import json

import pytest
from assisted_service_client import models

from assisted_service_mcp.src.tools.response_formatting import (
    format_cluster_detail,
    format_cluster_summary,
    format_host_summary,
    format_infra_env_summary,
)
from tests.create_objects_helpers import (
    create_test_cluster,
    create_test_host,
    create_test_infra_env,
)

SSH_KEY = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCtest user@example.com"
DOWNLOAD_URL = (
    "https://s3.example/iso?X-Amz-Credential=AKIA&X-Amz-Signature=abc123"
    "&X-Amz-Security-Token=FQo"
)


def test_format_cluster_summary_omits_secrets_and_pii() -> None:
    cluster = create_test_cluster(cluster_id="cid-1", name="demo")
    cluster.ssh_public_key = SSH_KEY
    cluster.user_name = "roni"
    cluster.email_domain = "redhat.com"
    cluster.http_proxy = "http://user:pass@proxy.example:8080"
    cluster.image_info = models.ImageInfo(
        download_url=DOWNLOAD_URL,
        ssh_public_key=SSH_KEY,
    )

    result = format_cluster_summary(cluster)

    assert "cid-1" in result
    assert "demo" in result
    assert "ssh_public_key_set': True" in result
    assert SSH_KEY not in result
    assert "roni" not in result
    assert "redhat.com" not in result
    assert "user:pass" not in result
    assert DOWNLOAD_URL not in result
    assert "X-Amz-Signature" not in result


def test_format_cluster_summary_redacts_secret_embedded_in_status() -> None:
    cluster = create_test_cluster(
        status_info="failed ssh_public_key='ssh-rsa SECRETKEY'"
    )
    result = format_cluster_summary(cluster)
    assert "SECRETKEY" not in result
    assert "*** SSH_KEY ***" in result


def test_format_cluster_summary_redacts_secret_before_pprint_escapes_quotes() -> None:
    cluster = create_test_cluster(status_info="pull_secret='LEAK VALUE' \"x\"")
    result = format_cluster_summary(cluster)
    assert "LEAK" not in result
    assert "VALUE" not in result
    assert "*** PULL_SECRET ***" in result


def test_format_cluster_detail_includes_empty_host_list() -> None:
    cluster = create_test_cluster()
    cluster.hosts = []
    result = format_cluster_detail(cluster)
    assert "'hosts': []" in result


def test_format_cluster_summary_reports_ssh_key_unset() -> None:
    cluster = create_test_cluster()
    result = format_cluster_summary(cluster)
    assert "ssh_public_key_set': False" in result


def test_format_cluster_detail_includes_slim_hosts_without_sensitive_fields() -> None:
    host = create_test_host(host_id="hid-1", role="worker")
    host.requested_hostname = "worker-1"
    host.user_name = "roni"
    host.fencing_credentials = "password=super-secret"
    host.inventory = '{"hostname": "worker-1", "interfaces": []}'

    cluster = create_test_cluster(cluster_id="cid-2")
    cluster.ssh_public_key = SSH_KEY
    cluster.hosts = [host]

    result = format_cluster_detail(cluster)

    assert "hid-1" in result
    assert "worker-1" in result
    assert "hosts" in result
    assert "inventory" in result
    assert SSH_KEY not in result
    assert "super-secret" not in result
    assert "fencing_credentials" not in result
    assert "user_name" not in result


def test_format_host_summary_omits_inventory_and_fencing() -> None:
    host = create_test_host(host_id="hid-2", role="master")
    host.requested_hostname = "master-1"
    host.user_name = "roni"
    host.fencing_credentials = "secret"
    host.inventory = '{"disks": []}'

    result = format_host_summary(host)

    assert "hid-2" in result
    assert "master" in result
    assert "master-1" in result
    assert "secret" not in result
    assert "inventory" not in result
    assert "roni" not in result


def test_format_infra_env_summary_omits_download_url_and_ssh_key() -> None:
    infra_env = create_test_infra_env(infra_env_id="ie-1", cluster_id="cid")
    infra_env.ssh_authorized_key = SSH_KEY
    infra_env.download_url = DOWNLOAD_URL
    infra_env.user_name = "roni"
    infra_env.email_domain = "redhat.com"
    infra_env.static_network_config = '[{"network_yaml": "interfaces: []\\n"}]'

    result = format_infra_env_summary(infra_env)

    assert "ie-1" in result
    assert "static_network_config" in result
    assert "ssh_authorized_key_set': True" in result
    assert SSH_KEY not in result
    assert DOWNLOAD_URL not in result
    assert "roni" not in result
    assert "redhat.com" not in result


def test_format_infra_env_summary_redacts_network_yaml_credentials() -> None:
    network_yaml = (
        "interfaces:\n"
        "- name: eth0\n"
        "  type: ethernet\n"
        "  ipv4:\n"
        "    address:\n"
        "    - ip: 192.0.2.10\n"
        "  802-1x:\n"
        "    identity: alice\n"
        "    private-key-password: SECRET-PASS\n"
    )
    config = json.dumps(
        [
            {
                "mac_interface_map": [
                    {"logical_nic_name": "eth0", "mac_address": "00:11:22:33:44:55"}
                ],
                "network_yaml": network_yaml,
            }
        ]
    )
    infra_env = create_test_infra_env(infra_env_id="ie-1", cluster_id="cid")
    infra_env.static_network_config = config

    result = format_infra_env_summary(infra_env)

    assert infra_env.static_network_config == config
    assert "SECRET-PASS" not in result
    assert "eth0" in result
    assert "alice" in result
    assert "192.0.2.10" in result
    assert "00:11:22:33:44:55" in result


def test_network_redaction_preserves_unrelated_yaml_verbatim() -> None:
    network = (
        "interfaces:\n"
        "- name: on  # uplink\n"
        "  802-1x: {identity: 0123, 'private-key-password': SECRET-PASS}\n"
        "  password: |\n"
        "    MULTILINE\n"
        "    SECRET\n"
        "  state: up\n"
    )
    config = json.dumps([{"network_yaml": network}])
    result = format_infra_env_summary({"static_network_config": config})
    rendered = json.loads(ast.literal_eval(result)["static_network_config"])
    assert rendered[0]["network_yaml"] == network.replace(
        "SECRET-PASS", "'*** REDACTED ***'"
    ).replace("|\n    MULTILINE\n    SECRET", "'*** REDACTED ***'")


@pytest.mark.parametrize(
    "network",
    [
        "interfaces: [{802-1x: {private-key-password: SECRET}}]\nbroken: [",
        "password: |\n  SECRET\nbroken: [",
        "interfaces: []\n---\npassword: SECRET",
        "identity: &shared SECRET\npassword: *shared",
    ],
)
def test_unsafe_network_yaml_is_withheld_only_for_affected_host(network: str) -> None:
    config = [{"network_yaml": network}, {"network_yaml": "interfaces: []\n"}]
    result = format_infra_env_summary({"static_network_config": config})
    assert "SECRET" not in result
    assert ast.literal_eval(result)["static_network_config"] == [
        {"network_yaml": "*** REDACTED ***"},
        {"network_yaml": "interfaces: []\n"},
    ]
    assert config[0]["network_yaml"] == network


@pytest.mark.parametrize(
    "config",
    ['[{"network_yaml": "password: SECRET"}', {"network_yaml": "password: SECRET"}],
)
def test_infra_env_summary_withholds_invalid_network_config(config: object) -> None:
    result = format_infra_env_summary({"id": "ie-1", "static_network_config": config})
    assert "ie-1" in result
    assert "SECRET" not in result
    assert "static_network_config" not in result
