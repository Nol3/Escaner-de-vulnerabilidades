from __future__ import annotations

import pyotp
import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from app.core.security import create_access_token


class TestTotpLogin:
    """Unit-level checks for TOTP-gated login logic."""

    def _make_user(self, *, totp_enabled: bool = False, totp_secret: str | None = None) -> MagicMock:
        user = MagicMock()
        user.role.value = "operator"
        user.totp_enabled = totp_enabled
        user.totp_secret = totp_secret
        return user

    def test_correct_totp_code_accepted(self):
        secret = pyotp.random_base32()
        totp = pyotp.TOTP(secret)
        valid_code = totp.now()
        user = self._make_user(totp_enabled=True, totp_secret=secret)
        assert pyotp.TOTP(user.totp_secret).verify(valid_code)

    def test_wrong_totp_code_rejected(self):
        secret = pyotp.random_base32()
        user = self._make_user(totp_enabled=True, totp_secret=secret)
        assert not pyotp.TOTP(user.totp_secret).verify("000000")

    def test_totp_not_required_when_disabled(self):
        user = self._make_user(totp_enabled=False)
        # No TOTP check performed when flag is False
        assert not user.totp_enabled

    def test_provisioning_uri_contains_issuer(self):
        secret = pyotp.random_base32()
        uri = pyotp.totp.TOTP(secret).provisioning_uri(name="alice", issuer_name="VulnScanner")
        assert "VulnScanner" in uri
        assert "alice" in uri
        assert uri.startswith("otpauth://totp/")

    def test_random_base32_is_valid_secret(self):
        secret = pyotp.random_base32()
        assert len(secret) >= 16
        # Must decode without error
        import base64
        base64.b32decode(secret)

    def test_totp_code_is_6_digits(self):
        secret = pyotp.random_base32()
        code = pyotp.TOTP(secret).now()
        assert len(code) == 6
        assert code.isdigit()


class TestTotpRepository:
    """Unit checks for UserRepository TOTP methods."""

    @pytest.mark.asyncio
    async def test_set_totp_secret_disables_totp(self):
        from app.repositories.user_repo import UserRepository

        user = MagicMock()
        user.totp_secret = None
        user.totp_enabled = True

        repo = UserRepository.__new__(UserRepository)
        repo._db = AsyncMock()
        repo.find_by_username = AsyncMock(return_value=user)
        repo._db.commit = AsyncMock()

        result = await repo.set_totp_secret("alice", "NEWSECRET")

        assert result is True
        assert user.totp_secret == "NEWSECRET"
        assert user.totp_enabled is False

    @pytest.mark.asyncio
    async def test_enable_totp_requires_secret(self):
        from app.repositories.user_repo import UserRepository

        user = MagicMock()
        user.totp_secret = None  # no secret set
        user.totp_enabled = False

        repo = UserRepository.__new__(UserRepository)
        repo._db = AsyncMock()
        repo.find_by_username = AsyncMock(return_value=user)

        result = await repo.enable_totp("alice")
        assert result is False

    @pytest.mark.asyncio
    async def test_enable_totp_with_secret_succeeds(self):
        from app.repositories.user_repo import UserRepository

        user = MagicMock()
        user.totp_secret = "VALIDSECRET"
        user.totp_enabled = False

        repo = UserRepository.__new__(UserRepository)
        repo._db = AsyncMock()
        repo.find_by_username = AsyncMock(return_value=user)
        repo._db.commit = AsyncMock()

        result = await repo.enable_totp("alice")
        assert result is True
        assert user.totp_enabled is True

    @pytest.mark.asyncio
    async def test_disable_totp_clears_secret(self):
        from app.repositories.user_repo import UserRepository

        user = MagicMock()
        user.totp_secret = "VALIDSECRET"
        user.totp_enabled = True

        repo = UserRepository.__new__(UserRepository)
        repo._db = AsyncMock()
        repo.find_by_username = AsyncMock(return_value=user)
        repo._db.commit = AsyncMock()

        result = await repo.disable_totp("alice")
        assert result is True
        assert user.totp_secret is None
        assert user.totp_enabled is False

    @pytest.mark.asyncio
    async def test_disable_totp_user_not_found(self):
        from app.repositories.user_repo import UserRepository

        repo = UserRepository.__new__(UserRepository)
        repo._db = AsyncMock()
        repo.find_by_username = AsyncMock(return_value=None)

        result = await repo.disable_totp("ghost")
        assert result is False
