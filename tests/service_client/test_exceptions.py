"""Unit tests for API exception sanitization."""

import json
from unittest.mock import Mock

import pytest
from assisted_service_client.rest import ApiException
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.server import logger as fastmcp_logger

from assisted_service_mcp.src.logger import SensitiveFormatter, log
from assisted_service_mcp.src.service_client.exceptions import (
    AssistedServiceAPIError,
    sanitize_exceptions,
)
from tests.tool_test_helpers import capture_app_logs


def _api_exception(status: int, reason: str, body: str | bytes) -> ApiException:
    http_resp = Mock()
    http_resp.status = status
    http_resp.reason = reason
    http_resp.data = body
    http_resp.getheaders.return_value = {}
    return ApiException(http_resp=http_resp)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (
            _api_exception(400, "Bad Request", b'{"pull_secret":"TRACE-MARKER"}'),
            "Status 400",
        ),
        (RuntimeError("TRACE-MARKER"), "An internal error occurred"),
    ],
)
async def test_fastmcp_tracebacks_exclude_original_error(
    caplog: pytest.LogCaptureFixture, error: Exception, expected: str
) -> None:
    server = FastMCP("test")

    @sanitize_exceptions
    async def failing_call() -> None:
        raise error

    server.tool(failing_call)
    fastmcp_logger.addHandler(caplog.handler)
    try:
        with capture_app_logs(caplog), pytest.raises(ToolError) as exc_info:
            await server.call_tool("failing_call", {})
    finally:
        fastmcp_logger.removeHandler(caplog.handler)

    assert expected in str(exc_info.value)
    assert "TRACE-MARKER" not in str(exc_info.value)
    assert any(r.name == fastmcp_logger.name and r.exc_info for r in caplog.records)
    assert "AssistedServiceAPIError" in caplog.text
    assert "TRACE-MARKER" not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    [
        json.dumps(
            {
                "static_network_config": json.dumps(
                    [{"network_yaml": "password: YAML-MARKER"}]
                )
            }
        ),
        json.dumps(
            {
                "network_yaml": "interfaces:\n- 802-1x:\n    private-key-password: YAML-MARKER"
            }
        ),
        "Invalid config: psk: YAML-MARKER",
    ],
)
async def test_network_error_details_are_omitted(
    caplog: pytest.LogCaptureFixture, body: str
) -> None:
    @sanitize_exceptions
    async def failing_call() -> None:
        raise _api_exception(422, "Invalid config", body.encode())

    with capture_app_logs(caplog), pytest.raises(AssistedServiceAPIError) as exc_info:
        await failing_call()

    assert str(exc_info.value) == "API error: Status 422"
    assert "Status 422" in caplog.text
    assert "YAML-MARKER" not in caplog.text


@pytest.mark.asyncio
async def test_sanitize_exceptions_redacts_secrets_in_4xx_details() -> None:
    @sanitize_exceptions
    async def failing_call() -> None:
        raise _api_exception(
            400,
            "Bad Request",
            '{"message":"invalid","ssh_public_key":"ssh-rsa AAA-SECRET","pull_secret":"ps-SECRET"}',
        )

    with pytest.raises(AssistedServiceAPIError) as exc_info:
        await failing_call()

    message = str(exc_info.value)
    assert "API error: Status 400" in message
    assert "Details:" in message
    assert "AAA-SECRET" not in message
    assert "ps-SECRET" not in message
    assert "*** REDACTED ***" in message


@pytest.mark.asyncio
async def test_sanitize_exceptions_decodes_bytes_body_before_redaction() -> None:
    @sanitize_exceptions
    async def failing_call() -> None:
        raise _api_exception(
            400,
            "Bad Request",
            b'{"ssh_public_key": "ssh-rsa BYTE-SECRET", "message": "bad key"}',
        )

    with pytest.raises(AssistedServiceAPIError) as exc_info:
        await failing_call()

    message = str(exc_info.value)
    assert "BYTE-SECRET" not in message
    assert "bad key" in message
    assert not message.startswith("b'")


@pytest.mark.asyncio
async def test_sanitize_exceptions_keeps_non_secret_4xx_details() -> None:
    @sanitize_exceptions
    async def failing_call() -> None:
        raise _api_exception(
            404,
            "Not Found",
            '{"message":"Cluster not found","code":"CLUSTER_NOT_FOUND"}',
        )

    with pytest.raises(AssistedServiceAPIError) as exc_info:
        await failing_call()

    message = str(exc_info.value)
    assert "API error: Status 404" in message
    assert (
        'Details: {"message":"Cluster not found","code":"CLUSTER_NOT_FOUND"}' in message
    )


@pytest.mark.asyncio
async def test_sanitize_exceptions_omits_body_for_5xx() -> None:
    @sanitize_exceptions
    async def failing_call() -> None:
        raise _api_exception(500, "Internal", '{"ssh_public_key":"ssh-rsa SECRET"}')

    with pytest.raises(AssistedServiceAPIError) as exc_info:
        await failing_call()

    assert str(exc_info.value) == "API error: Status 500"
    assert "SECRET" not in str(exc_info.value)


@pytest.mark.asyncio
async def test_sanitize_exceptions_unexpected_error_is_generic() -> None:
    @sanitize_exceptions
    async def failing_call() -> None:
        raise RuntimeError("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secret")

    with pytest.raises(AssistedServiceAPIError) as exc_info:
        await failing_call()

    assert str(exc_info.value) == "An internal error occurred"


@pytest.mark.asyncio
async def test_sanitize_exceptions_passes_through_success() -> None:
    @sanitize_exceptions
    async def ok_call() -> str:
        return "ok"

    assert await ok_call() == "ok"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 500])
async def test_api_error_logs_exclude_nested_secrets(
    caplog: pytest.LogCaptureFixture, status: int
) -> None:
    body = json.dumps(
        {
            "detail": json.dumps({"pull_secret": "INNER-MARKER"}),
            "pull_secret": {"auths": {"registry": "OBJECT-MARKER"}},
        }
    ).encode()

    @sanitize_exceptions
    async def failing_call() -> None:
        raise _api_exception(status, "Bad Request", body)

    with capture_app_logs(caplog), pytest.raises(AssistedServiceAPIError):
        await failing_call()

    records = [
        r for r in caplog.records if r.name == log.name and r.levelname == "ERROR"
    ]
    assert records
    for record in records:
        for output in (record.getMessage(), SensitiveFormatter().format(record)):
            assert "failing_call" in output
            assert str(status) in output
            assert "INNER-MARKER" not in output
            assert "OBJECT-MARKER" not in output
