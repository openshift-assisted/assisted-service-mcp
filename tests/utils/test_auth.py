"""Unit tests for offline-token and access-token authentication helpers."""

import importlib
import sys
from collections.abc import Iterator
from unittest.mock import MagicMock, Mock, patch

import pytest
import requests

# Don't import auth at module level - import it fresh in each test


@pytest.fixture(autouse=True)
def reset_auth_module() -> Iterator[None]:
    """Reload auth module before each test to ensure clean state."""
    module_name = "assisted_service_mcp.src.utils.auth"
    if module_name in sys.modules:
        importlib.reload(sys.modules[module_name])
    yield
    if module_name in sys.modules:
        importlib.reload(sys.modules[module_name])


def test_get_offline_token_prefers_request_header() -> None:
    from assisted_service_mcp.src.utils import auth as auth_mod

    with (
        patch(
            "assisted_service_mcp.src.settings.settings.OFFLINE_TOKEN",
            "env-token",
        ),
        patch(
            "assisted_service_mcp.src.utils.auth.get_http_headers",
            return_value={"ocm-offline-token": "header-token"},
        ),
    ):
        assert auth_mod.get_offline_token() == "header-token"


def test_get_offline_token_from_env_when_no_header() -> None:
    from assisted_service_mcp.src.utils import auth as auth_mod

    with (
        patch(
            "assisted_service_mcp.src.settings.settings.OFFLINE_TOKEN",
            "env-token",
        ),
        patch(
            "assisted_service_mcp.src.utils.auth.get_http_headers",
            return_value={},
        ),
    ):
        assert auth_mod.get_offline_token() == "env-token"


def test_get_offline_token_raises_when_missing() -> None:
    from assisted_service_mcp.src.utils import auth as auth_mod

    with (
        patch("assisted_service_mcp.src.settings.settings.OFFLINE_TOKEN", None),
        patch(
            "assisted_service_mcp.src.utils.auth.get_http_headers",
            return_value={},
        ),
        pytest.raises(RuntimeError),
    ):
        auth_mod.get_offline_token()


def test_get_access_token_from_authorization_header() -> None:
    from assisted_service_mcp.src.utils import auth as auth_mod

    with patch(
        "assisted_service_mcp.src.utils.auth.get_http_headers",
        return_value={"authorization": "Bearer abc"},
    ):
        assert auth_mod.get_access_token() == "abc"


@pytest.mark.parametrize(
    "authorization",
    [None, "Basic abc", "Bearer", "Bearer abc extra"],
)
def test_extract_bearer_token_rejects_missing_and_malformed(
    authorization: str | None,
) -> None:
    from assisted_service_mcp.src.utils import auth as auth_mod

    assert auth_mod.extract_bearer_token(authorization) is None


@pytest.mark.parametrize(
    "authorization",
    ["Basic abc", "Bearer", "Bearer abc extra"],
)
@patch("requests.post")
def test_get_access_token_falls_back_for_malformed_authorization(
    mock_post: Mock,
    authorization: str,
) -> None:
    """A present but unusable Authorization header still exchanges the offline token."""
    from assisted_service_mcp.src.utils import auth as auth_mod

    headers = {"authorization": authorization}
    mock_resp = Mock()
    mock_resp.json.return_value = {"access_token": "offline-flow-token"}
    mock_post.return_value = mock_resp

    with (
        patch(
            "assisted_service_mcp.src.settings.settings.OFFLINE_TOKEN",
            "offline",
        ),
        patch(
            "assisted_service_mcp.src.settings.settings.SSO_URL",
            "https://sso/token",
        ),
        patch(
            "assisted_service_mcp.src.utils.auth.get_http_headers",
            return_value=headers,
        ),
    ):
        assert auth_mod.get_access_token() == "offline-flow-token"

    mock_post.assert_called_once()


@patch("requests.post")
def test_get_access_token_via_offline_token(mock_post: Mock) -> None:  # type: ignore[no-untyped-def]
    from assisted_service_mcp.src.utils import auth as auth_mod

    with (
        patch("assisted_service_mcp.src.settings.settings.OFFLINE_TOKEN", "offline"),
        patch(
            "assisted_service_mcp.src.settings.settings.SSO_URL", "https://sso/token"
        ),
        patch(
            "assisted_service_mcp.src.utils.auth.get_http_headers",
            return_value={},
        ),
    ):
        mock_resp = Mock()
        mock_resp.json.return_value = {"access_token": "new-token"}
        mock_post.return_value = mock_resp

        token = auth_mod.get_access_token()
        assert token == "new-token"
        mock_post.assert_called_once()


def test_get_access_token_sso_request_exception() -> None:
    mod = importlib.import_module("assisted_service_mcp.src.utils.auth")

    with (
        patch(
            "assisted_service_mcp.src.utils.auth.get_http_headers",
            return_value={},
        ),
        patch("assisted_service_mcp.src.utils.auth.requests.post") as mock_post,
        patch(
            "assisted_service_mcp.src.settings.settings.SSO_URL",
            "https://sso.example.com",
        ),
    ):
        mock_post.side_effect = requests.exceptions.RequestException("network error")
        with pytest.raises(
            RuntimeError, match="Failed to obtain access token from SSO"
        ):
            mod.get_access_token(offline_token_func=lambda: "offline")


def test_get_access_token_missing_sso_url_raises() -> None:
    mod = importlib.import_module("assisted_service_mcp.src.utils.auth")

    with (
        patch(
            "assisted_service_mcp.src.utils.auth.get_http_headers",
            return_value={},
        ),
        patch("assisted_service_mcp.src.utils.auth.requests.post") as mock_post,
        patch("assisted_service_mcp.src.settings.settings.SSO_URL", ""),
        pytest.raises(RuntimeError, match="SSO_URL is not configured"),
    ):
        mod.get_access_token(offline_token_func=lambda: "offline")

    mock_post.assert_not_called()


@pytest.mark.parametrize(
    "response_data",
    [
        [],
        None,
        {},
        {"access_token": None},
        {"access_token": ""},
        {"access_token": "   "},
        {"access_token": 123},
    ],
)
def test_get_access_token_rejects_malformed_sso_response(
    response_data: object,
) -> None:
    mod = importlib.import_module("assisted_service_mcp.src.utils.auth")

    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.return_value = response_data

    with (
        patch(
            "assisted_service_mcp.src.utils.auth.get_http_headers",
            return_value={},
        ),
        patch(
            "assisted_service_mcp.src.utils.auth.requests.post", return_value=mock_resp
        ),
        patch(
            "assisted_service_mcp.src.settings.settings.SSO_URL",
            "https://sso.example.com",
        ),
        pytest.raises(RuntimeError, match="Invalid SSO response"),
    ):
        mod.get_access_token(offline_token_func=lambda: "offline")


def test_get_access_token_rejects_invalid_json_response() -> None:
    mod = importlib.import_module("assisted_service_mcp.src.utils.auth")

    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.side_effect = ValueError("invalid JSON")

    with (
        patch(
            "assisted_service_mcp.src.utils.auth.get_http_headers",
            return_value={},
        ),
        patch(
            "assisted_service_mcp.src.utils.auth.requests.post", return_value=mock_resp
        ),
        patch(
            "assisted_service_mcp.src.settings.settings.SSO_URL",
            "https://sso.example.com",
        ),
        pytest.raises(RuntimeError, match="Invalid SSO response"),
    ):
        mod.get_access_token(offline_token_func=lambda: "offline")
