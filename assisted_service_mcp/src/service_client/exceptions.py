"""
Exception handling utilities for the Assisted Service client.

This module provides custom exception classes and decorators for sanitizing
exceptions from the Assisted Service API.
"""

import re
from collections.abc import Awaitable, Callable
from functools import wraps
from typing import ParamSpec, TypeVar

from assisted_service_client.rest import ApiException

from assisted_service_mcp.src.logger import log, redact_sensitive_data


class AssistedServiceAPIError(Exception):
    """Exception for Assisted Service API errors."""


# Type variables for the decorator
P = ParamSpec("P")
T = TypeVar("T")

# Validation errors can embed partial YAML or JSON-encoded network data.
# Such fragments cannot reliably be parsed and redacted field by field.
_NETWORK_ERROR_FIELDS = re.compile(
    r"static_network_config|network_yaml|private-key|password|psk", re.IGNORECASE
)


def _body_as_text(body: object) -> str:
    """Normalize an API error body to text before redaction."""
    if isinstance(body, bytes):
        return body.decode("utf-8", errors="replace")
    return str(body)


def _client_safe_api_error_message(status: int | None, body: object) -> str:
    """Build an API error message safe to return to MCP clients.

    4xx bodies can be useful for validation feedback, but may echo secrets
    (SSH keys, tokens, etc.). Redact known sensitive patterns before including
    the body in the client-facing exception message. Omit network and
    credential details that may contain unstructured secrets.
    """
    error_msg = f"API error: Status {status}"
    if status and 400 <= status <= 499 and body:
        details = _body_as_text(body)
        if not _NETWORK_ERROR_FIELDS.search(details):
            error_msg += f", Details: {redact_sensitive_data(details)}"
    return error_msg


# Keep the existing ParamSpec/TypeVar form to preserve runtime type metadata.
def sanitize_exceptions(  # noqa: UP047
    func: Callable[P, Awaitable[T]],
) -> Callable[P, Awaitable[T]]:
    """
    Decorate a function to sanitize exceptions from API calls.

    The operation name for logging is automatically derived from the function name.
    For 4xx status codes, include safe validation details when available.

    Returns:
        Decorated function that catches and sanitizes exceptions
    """

    @wraps(func)
    async def wrapper(*args: P.args, **kwargs: P.kwargs) -> T:
        operation_name = func.__name__
        try:
            return await func(*args, **kwargs)
        except ApiException as e:
            # Sanitize structured bodies before adding the log message prefix.
            message = _client_safe_api_error_message(e.status, e.body)
            log.error("API error during %s: %s", operation_name, message)
            # FastMCP logs chained tracebacks, including the raw API body.
            raise AssistedServiceAPIError(message) from None
        except Exception as e:  # noqa: BLE001 - sanitize all SDK errors
            log.error(
                "Unexpected error during %s: %s", operation_name, type(e).__name__
            )
            raise AssistedServiceAPIError("An internal error occurred") from None

    return wrapper
