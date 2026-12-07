"""Unit tests for API exception sanitization."""

from unittest.mock import Mock

import pytest
from assisted_service_client.rest import ApiException

from assisted_service_mcp.src.service_client.exceptions import (
    AssistedServiceAPIError,
    sanitize_exceptions,
)


def _api_exception(status: int, reason: str, body: str | bytes) -> ApiException:
    http_resp = Mock()
    http_resp.status = status
    http_resp.reason = reason
    http_resp.data = body
    http_resp.getheaders.return_value = {}
    return ApiException(http_resp=http_resp)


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
