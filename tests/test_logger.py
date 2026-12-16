import importlib
import json
import logging
import os
import sys
from collections.abc import Generator
from contextlib import contextmanager

from assisted_service_mcp.src.logger import (
    SensitiveFormatter,
    redact_sensitive_data,
)

_SETTINGS_MODULE = "assisted_service_mcp.src.settings"


def _reload_settings() -> None:
    if _SETTINGS_MODULE in sys.modules:
        importlib.reload(sys.modules[_SETTINGS_MODULE])
    else:
        importlib.import_module(_SETTINGS_MODULE)


@contextmanager
def _temporary_settings(env: dict[str, str]) -> Generator[None]:
    """Apply test settings, then restore the environment and settings module."""
    settings_module = importlib.import_module(_SETTINGS_MODULE)
    previous_settings = settings_module.settings
    previous_values = {name: os.environ.get(name) for name in env}
    try:
        os.environ.update(env)
        _reload_settings()
        yield
    finally:
        for name, value in previous_values.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        settings_module.__dict__["settings"] = previous_settings


def test_configure_logging_stream_only() -> None:
    with _temporary_settings(
        {
            "LOGGER_NAME": "assisted-mcp-test",
            "LOGGING_LEVEL": "DEBUG",
            "LOG_TO_FILE": "false",
        }
    ):
        logger_mod = importlib.import_module("assisted_service_mcp.src.logger")
        logger = logger_mod.configure_logging()

        assert logger.name == "assisted-mcp-test"
        assert logger.level == logging.DEBUG
        # At least one StreamHandler present
        assert any(isinstance(h, logging.StreamHandler) for h in logger.handlers)
        # No FileHandler when LOG_TO_FILE is false
        assert not any(isinstance(h, logging.FileHandler) for h in logger.handlers)


def test_configure_logging_with_file() -> None:
    with _temporary_settings(
        {
            "LOGGER_NAME": "assisted-mcp-test-file",
            "LOGGING_LEVEL": "INFO",
            "LOG_TO_FILE": "true",
        }
    ):
        logger_mod = importlib.import_module("assisted_service_mcp.src.logger")
        logger = logger_mod.configure_logging()

        assert logger.name == "assisted-mcp-test-file"
        assert logger.level == logging.INFO
        assert any(isinstance(h, logging.StreamHandler) for h in logger.handlers)
        assert any(isinstance(h, logging.FileHandler) for h in logger.handlers)


def test_configure_logging_uses_safe_propagation_and_module_logger() -> None:
    with _temporary_settings(
        {
            "LOGGER_NAME": "assisted-mcp-wiring",
            "LOGGING_LEVEL": "INFO",
            "LOG_TO_FILE": "false",
        }
    ):
        logger_mod = importlib.import_module("assisted_service_mcp.src.logger")
        logger = logger_mod.configure_logging()

        assert logger_mod.log is logger
        assert logger.propagate is False
        assert logging.getLogger("urllib3").propagate is False
        assert logging.getLogger("requests").propagate is False
        assert all(
            isinstance(handler.formatter, SensitiveFormatter)
            for handler in logger.handlers
        )


def filter_text(text: str) -> str:
    return SensitiveFormatter._filter(text)  # pylint: disable=protected-access


def test_redact_object_style_single_quotes() -> None:
    original = "pull_secret='abc123' ssh_public_key='ssh-rsa AAA' vsphere_username='user' vsphere_password='pass'"
    redacted = filter_text(original)
    assert "pull_secret='*** PULL_SECRET ***'" in redacted
    assert "ssh_public_key='*** SSH_KEY ***'" in redacted
    assert "vsphere_username='*** VSPHERE_USER ***'" in redacted
    assert "vsphere_password='*** VSPHERE_PASSWORD ***'" in redacted


def test_redact_object_style_double_quotes() -> None:
    original = 'pull_secret="abc123" ssh_public_key="ssh-rsa AAA" vsphere_username="user" vsphere_password="pass"'
    redacted = filter_text(original)
    assert 'pull_secret="*** PULL_SECRET ***"' in redacted
    assert 'ssh_public_key="*** SSH_KEY ***"' in redacted
    assert 'vsphere_username="*** VSPHERE_USER ***"' in redacted
    assert 'vsphere_password="*** VSPHERE_PASSWORD ***"' in redacted


def test_redact_object_style_unquoted() -> None:
    original = "pull_secret=abc123 ssh_public_key=ssh-rsaAAA vsphere_username=user vsphere_password=pass"
    redacted = filter_text(original)
    assert "pull_secret=*** PULL_SECRET ***" in redacted
    assert "ssh_public_key=*** SSH_KEY ***" in redacted
    assert "vsphere_username=*** VSPHERE_USER ***" in redacted
    assert "vsphere_password=*** VSPHERE_PASSWORD ***" in redacted


def test_preserve_spaces_around_equals() -> None:
    original = "pull_secret =  'abc123'  ssh_public_key=\t\t\"k\"  vsphere_username= user vsphere_password =pass"
    redacted = filter_text(original)
    assert "pull_secret =  '*** PULL_SECRET ***'" in redacted
    assert 'ssh_public_key=\t\t"*** SSH_KEY ***"' in redacted
    assert "vsphere_username= *** VSPHERE_USER ***" in redacted
    assert "vsphere_password =*** VSPHERE_PASSWORD ***" in redacted


def test_redact_authorization_bearer_token() -> None:
    original = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    redacted = filter_text(original)
    assert "Authorization: Bearer *** TOKEN ***" in redacted


def test_redact_authorization_bearer_token_case_insensitive() -> None:
    original = "authorization: bearer abc123xyz"
    redacted = filter_text(original)
    assert "*** TOKEN ***" in redacted
    assert "abc123xyz" not in redacted


def test_redact_authorization_bearer_token_with_quotes() -> None:
    original = '"Authorization": "Bearer token_value_here"'
    redacted = filter_text(original)
    assert "*** TOKEN ***" in redacted
    assert "token_value_here" not in redacted


def test_redact_x_amz_signature() -> None:
    original = "X-Amz-Signature=abcdef1234567890ABCDEF"
    redacted = filter_text(original)
    assert "X-Amz-Signature=*** REDACTED ***" in redacted
    assert "abcdef1234567890ABCDEF" not in redacted


def test_redact_json_pull_secret() -> None:
    original = '{"pull_secret": "super-secret-value", "other": "data"}'
    redacted = filter_text(original)
    assert json.loads(redacted) == {
        "pull_secret": "*** REDACTED ***",
        "other": "data",
    }
    assert "super-secret-value" not in redacted


def test_redact_json_pull_secret_with_escaped_quotes() -> None:
    original = r'{"pull_secret": "prefix \"secret-token\" suffix", "other": "data"}'
    redacted = filter_text(original)

    assert json.loads(redacted) == {
        "pull_secret": "*** REDACTED ***",
        "other": "data",
    }
    assert "secret-token" not in redacted


def test_redact_json_ssh_public_key() -> None:
    original = '{"ssh_public_key": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC...", "other": "data"}'
    redacted = filter_text(original)
    assert json.loads(redacted) == {
        "ssh_public_key": "*** REDACTED ***",
        "other": "data",
    }
    assert "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC" not in redacted


def test_redact_json_vsphere_credentials() -> None:
    original = (
        '{"vsphere_username": "admin-user", "vsphere_password": "s3cret-pass", '
        '"other": "data"}'
    )
    redacted = filter_text(original)
    assert json.loads(redacted) == {
        "vsphere_username": "*** REDACTED ***",
        "vsphere_password": "*** REDACTED ***",
        "other": "data",
    }
    assert "admin-user" not in redacted
    assert "s3cret-pass" not in redacted


def test_redact_json_ssh_authorized_key() -> None:
    original = (
        '{"ssh_authorized_key": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC...", '
        '"other": "data"}'
    )
    redacted = filter_text(original)
    assert json.loads(redacted) == {
        "ssh_authorized_key": "*** REDACTED ***",
        "other": "data",
    }
    assert "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC" not in redacted


def test_redact_json_without_secrets_keeps_original_text() -> None:
    original = '{"message": "Cluster not found", "code": "CLUSTER_NOT_FOUND"}'
    assert redact_sensitive_data(original) == original


def test_redact_json_string_without_secrets_keeps_original_text() -> None:
    original = json.dumps('{"message": "Cluster not found"}')
    assert redact_sensitive_data(original) == original


def test_redact_json_string_wrapping_secret_object() -> None:
    original = json.dumps('{"pull_secret":"super-secret","other":"data"}')
    redacted = redact_sensitive_data(original)

    assert "super-secret" not in redacted
    assert json.loads(json.loads(redacted)) == {
        "pull_secret": "*** REDACTED ***",
        "other": "data",
    }


def test_redact_nested_json_string() -> None:
    inner = json.dumps({"ssh_public_key": "ssh-rsa SHOULD-NOT-LEAK"})
    body = json.dumps(
        {
            "message": inner,
            "nested": {"pull_secret": "SHOULD-NOT-LEAK"},
            "items": [{"authorization": "Bearer SHOULD-NOT-LEAK"}],
        }
    )

    redacted = redact_sensitive_data(body)
    parsed = json.loads(redacted)

    assert json.loads(parsed["message"]) == {"ssh_public_key": "*** REDACTED ***"}
    assert parsed["nested"] == {"pull_secret": "*** REDACTED ***"}
    assert parsed["items"] == [{"authorization": "*** TOKEN ***"}]
    assert "SHOULD-NOT-LEAK" not in redacted


def test_redact_free_text_ssh_key() -> None:
    original = "Invalid SSH key ssh-rsa SHOULD-NOT-LEAK user@example.com"
    redacted = redact_sensitive_data(original)

    assert redacted == "Invalid SSH key ssh-rsa *** SSH_KEY ***"
    assert "SHOULD-NOT-LEAK" not in redacted
    assert "user@example.com" not in redacted


def test_ssh_algorithm_diagnostic_is_preserved() -> None:
    original = "ssh-rsa is not supported"
    assert redact_sensitive_data(original) == original


def test_redact_lowercase_malformed_ssh_key_in_validation_message() -> None:
    original = "Invalid SSH key ssh-rsa invalid user@example.com"
    redacted = redact_sensitive_data(original)

    assert redacted == "Invalid SSH key ssh-rsa *** SSH_KEY ***"
    assert "user@example.com" not in redacted
    assert " invalid " not in redacted


def test_redact_ssh_key_does_not_swallow_following_bearer_token() -> None:
    original = "Invalid SSH key ssh-rsa AAAA\nBearer SECRET-TOKEN"
    redacted = redact_sensitive_data(original)

    assert redacted == "Invalid SSH key ssh-rsa *** SSH_KEY ***\nBearer *** TOKEN ***"
    assert "AAAA" not in redacted
    assert "SECRET-TOKEN" not in redacted


def test_redact_object_style_ssh_authorized_key() -> None:
    original = "ssh_authorized_key='ssh-rsa AAAA'"
    redacted = filter_text(original)
    assert "ssh_authorized_key='*** SSH_KEY ***'" in redacted
    assert "AAAA" not in redacted


def test_redact_json_pull_secret_with_spaces() -> None:
    original = '{ "pull_secret"  :  "value-here" }'
    redacted = filter_text(original)
    assert '"pull_secret"' in redacted
    assert "*** REDACTED ***" in redacted
    assert "value-here" not in redacted


def test_redact_bearer_token_with_base64url_chars() -> None:
    """Test that Bearer tokens with +, /, ~, = are fully redacted."""
    # Token with plus and slash (base64url encoding)
    original = "Authorization: Bearer abc+DEF/123="
    redacted = filter_text(original)
    assert "Authorization: Bearer *** TOKEN ***" in redacted
    assert "abc+DEF/123=" not in redacted
    assert "+" not in redacted
    assert "/" not in redacted

    # Token with tilde
    original = "Authorization: Bearer token~with~tildes"
    redacted = filter_text(original)
    assert "*** TOKEN ***" in redacted
    assert "token~with~tildes" not in redacted


def test_redact_bare_bearer_token() -> None:
    """Test that bare Bearer tokens without Authorization header are redacted."""
    # Bare Bearer in log message
    original = "Request failed with Bearer eyJhbGc+iJIUzI1/NiIsInR5cCI="
    redacted = filter_text(original)
    assert "Bearer *** TOKEN ***" in redacted
    assert "eyJhbGc+iJIUzI1/NiIsInR5cCI=" not in redacted

    # Bearer in debug output
    original = "Debug: token is Bearer abc+123/xyz="
    redacted = filter_text(original)
    assert "Bearer *** TOKEN ***" in redacted
    assert "abc+123/xyz=" not in redacted


def test_redact_bearer_token_case_insensitive_with_special_chars() -> None:
    """Test case-insensitive Bearer redaction with special characters."""
    original = "bearer abc+DEF/123="
    redacted = filter_text(original)
    assert "bearer *** TOKEN ***" in redacted
    assert "abc+DEF/123=" not in redacted


def test_redact_x_amz_security_token() -> None:
    """Test that X-Amz-Security-Token (AWS session tokens) are redacted."""
    original = "X-Amz-Security-Token=FQoDYXdzEPT%2F%2FwEaDEMkL5C%2BnZmvgFiuziK3A9OQ"
    redacted = filter_text(original)
    assert "X-Amz-Security-Token=*** REDACTED ***" in redacted
    assert "FQoDYXdzEPT" not in redacted


def test_redact_x_amz_credential() -> None:
    """Test that X-Amz-Credential (AWS access key material) is redacted."""
    original = (
        "X-Amz-Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request"
    )
    redacted = filter_text(original)
    assert "X-Amz-Credential=*** REDACTED ***" in redacted
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted


def test_redact_full_presigned_url() -> None:
    """Test redaction of a complete AWS presigned URL with all credentials."""
    original = (
        "https://s3.amazonaws.com/bucket/file?"
        "X-Amz-Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request&"
        "X-Amz-Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7&"
        "X-Amz-Security-Token=FQoDYXdzEPT%2F%2FwEaDEMkL5C%2BnZmvgFiuziK3A9OQ"
    )
    redacted = filter_text(original)
    assert "*** PRESIGNED_URL ***" in redacted
    assert "https://s3.amazonaws.com/bucket/file?" not in redacted
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert (
        "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
        not in redacted
    )
    assert "FQoDYXdzEPT" not in redacted


def test_redact_presigned_url_query_fragments_without_full_url() -> None:
    """Field-level AWS query redaction still applies outside a full URL."""
    original = (
        "params X-Amz-Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request "
        "X-Amz-Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
    )
    redacted = filter_text(original)
    assert "X-Amz-Credential=*** REDACTED ***" in redacted
    assert "X-Amz-Signature=*** REDACTED ***" in redacted
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
