from __future__ import annotations

import pytest
from fastapi import HTTPException

from app.api.deps import CurrentUser, require_role
from app.core.security import create_access_token, decode_token_full


class TestCreateAccessTokenWithRole:
    def test_role_in_payload(self):
        token = create_access_token("alice", role="operator")
        payload = decode_token_full(token)
        assert payload["sub"] == "alice"
        assert payload["role"] == "operator"
        assert payload["ver"] == 0

    def test_default_role_is_viewer_not_admin(self):
        token = create_access_token("alice")
        payload = decode_token_full(token)
        assert payload["role"] == "viewer"

    def test_token_version_in_payload(self):
        token = create_access_token("bob", role="operator", token_version=7)
        assert decode_token_full(token)["ver"] == 7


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
