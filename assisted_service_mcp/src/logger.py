"""
Logging utilities with sensitive information filtering.

This module provides logging configuration and formatting utilities that
automatically filter sensitive information like pull secrets, SSH keys,
and vSphere credentials from log messages.
"""

# -*- coding: utf-8 -*-
import json
import logging
import re
import sys
from collections.abc import Mapping
from typing import Any


class SensitiveFormatter(logging.Formatter):
    """Formatter that removes sensitive info."""

    # Default log format used by this formatter
    DEFAULT_FORMAT = "%(asctime)s - %(name)s - %(levelname)-8s - %(thread)d:%(process)d - %(message)s - (%(pathname)s:%(lineno)d)->%(funcName)s"

    def __init__(self, fmt: str | None = None) -> None:
        """Initialize with default format if none provided."""
        if fmt is None:
            fmt = self.DEFAULT_FORMAT
        super().__init__(fmt)

    @staticmethod
    def _filter(s: str) -> str:
        return redact_sensitive_data(s)

    def format(self, record: logging.LogRecord) -> str:
        """
        Format log record while filtering sensitive information.

        Args:
            record: The LogRecord instance to be formatted.

        Returns:
            str: The formatted log message with sensitive info redacted.
        """
        original = logging.Formatter.format(self, record)
        return self._filter(original)


_SENSITIVE_VALUE_KEYS: dict[str, str] = {
    "pull_secret": "*** REDACTED ***",
    "ssh_public_key": "*** REDACTED ***",
    "ssh_authorized_key": "*** REDACTED ***",
    "vsphere_username": "*** REDACTED ***",
    "vsphere_password": "*** REDACTED ***",
    "authorization": "*** TOKEN ***",
}

_SSH_KEY_TYPE = (
    r"(?:ssh-(?:rsa|ed25519|dss)"
    r"|ecdsa-sha2-nistp(?:256|384|521)"
    r"|sk-(?:ssh-ed25519@openssh\.com|ecdsa-sha2-nistp256@openssh\.com))"
)
# Key blob, not an ordinary word. Requires 4+ base64-like characters and at
# least one uppercase letter, digit, or base64 symbol so "is" / "not" stay put.
_SSH_KEY_BLOB = (
    r"(?=[A-Za-z0-9+/=-]{4,})(?=[A-Za-z0-9+/=-]*[A-Z0-9+/=])[A-Za-z0-9+/=-]+"
)
# One free-text token after a key type: blob or comment, not a new line.
_SSH_FREE_TEXT_TOKEN = r"[^\s,}\]]+"


def _parse_json(text: str) -> tuple[bool, Any]:
    """Return whether text is JSON and the parsed value.

    ``None`` is a valid JSON value, so parse failure cannot be represented by it.
    """
    try:
        return True, json.loads(text)
    except (json.JSONDecodeError, TypeError, ValueError):
        return False, None


def redact_sensitive_object(value: Any) -> Any:
    """Recursively redact sensitive keys and JSON strings in structured data."""
    if isinstance(value, Mapping):
        redacted: dict[Any, Any] = {}
        for key, item in value.items():
            normalized_key = key.lower() if isinstance(key, str) else key
            if normalized_key in _SENSITIVE_VALUE_KEYS:
                redacted[key] = _SENSITIVE_VALUE_KEYS[normalized_key]
            else:
                redacted[key] = redact_sensitive_object(item)
        return redacted
    if isinstance(value, list):
        return [redact_sensitive_object(item) for item in value]
    if isinstance(value, str):
        return redact_sensitive_data(value)
    return value


def redact_sensitive_data(s: str) -> str:
    """Redact known credentials, tokens, and secrets from a string.

    Used for log formatting and for sanitizing client-facing API error details
    so sensitive values are not echoed back through MCP tool errors.
    """
    parsed_ok, parsed_json = _parse_json(s)
    if parsed_ok and isinstance(parsed_json, str):
        redacted_string = redact_sensitive_data(parsed_json)
        # A JSON string may wrap another JSON document. Redact that text, then
        # re-encode only when the inner value changed.
        if redacted_string == parsed_json:
            return s
        return json.dumps(redacted_string, ensure_ascii=False)
    if parsed_ok and isinstance(parsed_json, dict | list):
        redacted = redact_sensitive_object(parsed_json)
        # Leave harmless JSON untouched. Re-serializing every object strips
        # spaces from API error bodies that contain no secrets.
        if redacted == parsed_json:
            return s
        return json.dumps(
            redacted,
            separators=(",", ":"),
            ensure_ascii=False,
        )

    # Dict filter
    s = re.sub(r"('_pull_secret':\s+)'(.*?)'", r"\g<1>'*** PULL_SECRET ***'", s)
    s = re.sub(r"('_ssh_public_key':\s+)'(.*?)'", r"\g<1>'*** SSH_KEY ***'", s)
    s = re.sub(r"('_ssh_authorized_key':\s+)'(.*?)'", r"\g<1>'*** SSH_KEY ***'", s)
    s = re.sub(r"('_vsphere_username':\s+)'(.*?)'", r"\g<1>'*** VSPHERE USER ***'", s)
    s = re.sub(
        r"('_vsphere_password':\s+)'(.*?)'", r"\g<1>'*** VSPHERE PASSWORD ***'", s
    )

    # Object filter
    def _redact_value(text: str, key: str, placeholder: str) -> str:
        # Match quoted (single or double) or unquoted values, preserving spacing and quotes
        pattern = re.compile(
            rf"({re.escape(key)})(\s*=\s*)(?:'([^']*)'|\"([^\"]*)\"|([^\s,}}]+))"
        )

        def _repl(m: re.Match) -> str:
            key_part = m.group(1)
            eq_spaces = m.group(2)
            if m.group(3) is not None:  # single-quoted
                return f"{key_part}{eq_spaces}'{placeholder}'"
            if m.group(4) is not None:  # double-quoted
                return f'{key_part}{eq_spaces}"{placeholder}"'
            # unquoted
            return f"{key_part}{eq_spaces}{placeholder}"

        return pattern.sub(_repl, text)

    s = _redact_value(s, "pull_secret", "*** PULL_SECRET ***")
    s = _redact_value(s, "ssh_public_key", "*** SSH_KEY ***")
    s = _redact_value(s, "ssh_authorized_key", "*** SSH_KEY ***")
    s = _redact_value(s, "vsphere_username", "*** VSPHERE_USER ***")
    s = _redact_value(s, "vsphere_password", "*** VSPHERE_PASSWORD ***")

    # Redact bearer tokens before SSH matching. The SSH comment would otherwise
    # consume a following "Bearer" prefix and leave the token in place.
    s = re.sub(
        r"(['\"]?Authorization['\"]?\s*:\s*['\"]?Bearer\s+)[A-Za-z0-9._\-+/~=]+",
        r"\g<1>*** TOKEN ***",
        s,
        flags=re.IGNORECASE,
    )
    s = re.sub(
        r"(Bearer\s+)[A-Za-z0-9._\-+/~=]+",
        r"\g<1>*** TOKEN ***",
        s,
        flags=re.IGNORECASE,
    )
    # Validation messages can echo a malformed lowercase blob and a comment.
    # Those are not key-shaped, so the general blob rule would leave them.
    # "ssh-rsa is not supported" has no "Invalid SSH key" prefix and stays put.
    s = re.sub(
        rf"((?i:invalid[ \t]+ssh[ \t]+key)[ \t]+)"
        rf"({_SSH_KEY_TYPE})[ \t]+{_SSH_FREE_TEXT_TOKEN}"
        rf"(?:[ \t]+{_SSH_FREE_TEXT_TOKEN})?",
        r"\1\2 *** SSH_KEY ***",
        s,
    )
    # Redact SSH key material in other free text. Horizontal whitespace only,
    # so a key cannot swallow a Bearer token on the next line.
    s = re.sub(
        rf"\b({_SSH_KEY_TYPE})[ \t]+{_SSH_KEY_BLOB}"
        rf"(?:[ \t]+{_SSH_FREE_TEXT_TOKEN})?",
        r"\1 *** SSH_KEY ***",
        s,
    )
    # Replace whole AWS-signed URLs first (they are capability tokens).
    s = re.sub(
        r"https?://[^\s'\"<>]+[?&][^\s'\"<>]*"
        r"(?:X-Amz-(?:Credential|Signature|Security-Token))[^\s'\"<>]*",
        "*** PRESIGNED_URL ***",
        s,
        flags=re.IGNORECASE,
    )
    # Redact AWS query credential fragments if they appear outside a full URL
    s = re.sub(r"(X-Amz-Signature=)[A-Fa-f0-9]+", r"\g<1>*** REDACTED ***", s)
    s = re.sub(r"(X-Amz-Security-Token=)[A-Za-z0-9%+/=]+", r"\g<1>*** REDACTED ***", s)
    s = re.sub(r"(X-Amz-Credential=)[A-Za-z0-9%/]+", r"\g<1>*** REDACTED ***", s)

    s = re.sub(
        r'("pull_secret"\s*:\s*")(?:\\.|[^"\\])*"',
        r'\g<1>*** REDACTED ***"',
        s,
    )

    s = re.sub(
        r'("ssh_public_key"\s*:\s*")(?:\\.|[^"\\])*"',
        r'\g<1>*** REDACTED ***"',
        s,
    )
    s = re.sub(
        r'("ssh_authorized_key"\s*:\s*")(?:\\.|[^"\\])*"',
        r'\g<1>*** REDACTED ***"',
        s,
    )
    s = re.sub(
        r'("vsphere_username"\s*:\s*")(?:\\.|[^"\\])*"',
        r'\g<1>*** REDACTED ***"',
        s,
    )
    s = re.sub(
        r'("vsphere_password"\s*:\s*")(?:\\.|[^"\\])*"',
        r'\g<1>*** REDACTED ***"',
        s,
    )

    return s


def _get_logging_level() -> int:
    """
    Get the logging level from settings.

    Returns:
        int: The logging level (defaults to INFO if not set or invalid).
    """
    # Import here to avoid circular dependency at module load time
    from assisted_service_mcp.src.settings import settings

    level = settings.LOGGING_LEVEL
    return getattr(logging, str(level).upper(), logging.INFO) if level else logging.INFO


logging.getLogger("requests").setLevel(logging.ERROR)
logging.getLogger("urllib3").setLevel(logging.ERROR)
logging.getLogger("asyncio").setLevel(logging.ERROR)


def add_log_file_handler(logger: logging.Logger, filename: str) -> logging.FileHandler:
    """
    Add a file handler to the logger with sensitive information filtering.

    Args:
        logger: The logger instance to add the handler to.
        filename: The path to the log file.

    Returns:
        logging.FileHandler: The created file handler.
    """
    fh = logging.FileHandler(filename)
    fh.setFormatter(SensitiveFormatter())
    logger.addHandler(fh)
    return fh


def add_stream_handler(logger: logging.Logger) -> None:
    """
    Add a stream handler to the logger with sensitive information filtering.

    Args:
        logger: The logger instance to add the handler to.
    """
    ch = logging.StreamHandler(sys.stderr)
    ch.setFormatter(SensitiveFormatter())
    logger.addHandler(ch)


# Export a module-level logger with a safe default name to avoid circular imports.
# Configuration should be done by calling configure_logging() after settings are ready.
log = logging.getLogger("assisted-service-mcp")


def configure_logging() -> logging.Logger:
    """
    Configure logging after settings are available.

    This sets logger names/levels, third-party logger levels, and attaches
    file/stream handlers with the SensitiveFormatter. Importing settings here
    avoids circular imports at module load time.

    Returns:
        logging.Logger: The configured application logger.
    """
    # Import inside function to avoid circular dependency
    from assisted_service_mcp.src.settings import settings

    # Resolve logger name, falling back to a stable default
    logger_name = settings.LOGGER_NAME or "assisted-service-mcp"
    target_logger = logging.getLogger(logger_name)

    # Configure third-party loggers
    requests_logger = logging.getLogger("requests")
    requests_logger.setLevel(logging.ERROR)
    urllib3_logger = logging.getLogger("urllib3")

    # Reset handlers to prevent duplicates on reconfiguration
    for handler in target_logger.handlers:
        handler.close()
    target_logger.handlers = []
    for handler in urllib3_logger.handlers:
        handler.close()
    urllib3_logger.handlers = []

    # Set levels
    urllib3_logger.setLevel(logging.ERROR)
    target_logger.setLevel(_get_logging_level())

    # Keep sensitive records inside handlers that use SensitiveFormatter.
    target_logger.propagate = False
    urllib3_logger.propagate = False
    requests_logger.propagate = False

    # Optional file logging
    if settings.LOG_TO_FILE:
        add_log_file_handler(target_logger, "assisted-service-mcp.log")
        add_log_file_handler(urllib3_logger, "assisted-service-mcp.log")

    # Always add stream handlers
    add_stream_handler(target_logger)
    add_stream_handler(urllib3_logger)

    # Ensure modules using `from ...logger import log` get the configured logger
    global log  # pylint: disable=global-statement
    log = target_logger
    return target_logger
