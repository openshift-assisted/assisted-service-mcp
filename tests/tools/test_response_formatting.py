"""Unit tests for allowlisted MCP tool response formatting."""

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
