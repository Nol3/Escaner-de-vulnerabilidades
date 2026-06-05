from __future__ import annotations

import pytest
from fastapi import HTTPException
from unittest.mock import MagicMock

from app.api.deps import CurrentUser, get_current_user, require_role
from app.core.security import create_access_token, decode_token_full


class TestCreateAccessTokenWithRole:
    def test_role_in_payload(self):
        token = create_access_token("alice", role="operator")
        payload = decode_token_full(token)
        assert payload["sub"] == "alice"
        assert payload["role"] == "operator"

    def test_default_role_is_admin(self):
        token = create_access_token("alice")
        payload = decode_token_full(token)
        assert payload["role"] == "admin"

    def test_viewer_role(self):
        token = create_access_token("bob", role="viewer")
        assert decode_token_full(token)["role"] == "viewer"


class TestGetCurrentUser:
    def _make_credentials(self, username: str, role: str) -> MagicMock:
        token = create_access_token(username, role=role)
        creds = MagicMock()
        creds.credentials = token
        return creds

    def test_returns_current_user(self):
        creds = self._make_credentials("alice", "operator")
        user = get_current_user(credentials=creds)
        assert user.username == "alice"
        assert user.role == "operator"

    def test_invalid_token_raises_401(self):
        creds = MagicMock()
        creds.credentials = "not.a.valid.token"
        with pytest.raises(HTTPException) as exc_info:
            get_current_user(credentials=creds)
        assert exc_info.value.status_code == 401

    def test_missing_role_defaults_to_admin(self):
        from jose import jwt
        from app.core.config import settings
        from app.core.security import ALGORITHM, TokenType
        from datetime import datetime, timedelta, timezone
        payload = {
            "sub": "legacy_user",
            "exp": datetime.now(timezone.utc) + timedelta(minutes=15),
            "type": TokenType.ACCESS.value,
        }
        token = jwt.encode(payload, settings.secret_key, algorithm=ALGORITHM)
        creds = MagicMock()
        creds.credentials = token
        user = get_current_user(credentials=creds)
        assert user.role == "admin"


class TestRequireRole:
    def _user(self, role: str) -> CurrentUser:
        return CurrentUser(username="test", role=role)

    def test_admin_passes_admin_only(self):
        checker = require_role("admin")
        result = checker(self._user("admin"))
        assert result.role == "admin"

    def test_operator_blocked_from_admin_only(self):
        checker = require_role("admin")
        with pytest.raises(HTTPException) as exc_info:
            checker(self._user("operator"))
        assert exc_info.value.status_code == 403

    def test_viewer_blocked_from_admin_only(self):
        checker = require_role("admin")
        with pytest.raises(HTTPException):
            checker(self._user("viewer"))

    def test_operator_passes_multi_role(self):
        checker = require_role("admin", "operator")
        result = checker(self._user("operator"))
        assert result.role == "operator"

    def test_viewer_passes_all_roles(self):
        checker = require_role("admin", "operator", "viewer")
        result = checker(self._user("viewer"))
        assert result.role == "viewer"

    def test_viewer_blocked_from_operator_and_above(self):
        checker = require_role("admin", "operator")
        with pytest.raises(HTTPException) as exc_info:
            checker(self._user("viewer"))
        assert exc_info.value.status_code == 403
