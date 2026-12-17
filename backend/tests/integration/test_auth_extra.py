from __future__ import annotations

from uuid import uuid4

import pyotp
import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.db.models.scan import UserRole
from app.repositories.user_repo import UserRepository


@pytest.mark.asyncio
async def test_totp_required_and_wrong_code_rejected(
    anon_client: AsyncClient, db_session: AsyncSession
) -> None:
    username = f"mfa2-{uuid4().hex[:8]}"
    password = "mfa2-password-12345"
    await UserRepository(db_session).create(
        username, hash_password(password), UserRole.OPERATOR
    )
    login = await anon_client.post(
        "/api/v1/auth/login", json={"username": username, "password": password}
    )
    token = login.json()["data"]["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    setup = await anon_client.post(
        "/api/v1/auth/totp/setup", headers=headers, json={"password": password}
    )
    secret = setup.json()["data"]["secret"]
    code = pyotp.TOTP(secret).now()
    assert (
        await anon_client.post(
            "/api/v1/auth/totp/verify", headers=headers, json={"code": code}
        )
    ).status_code == 200

    missing = await anon_client.post(
        "/api/v1/auth/login", json={"username": username, "password": password}
    )
    assert missing.status_code == 401
    assert missing.json()["detail"] == "TOTP code required"

    wrong = await anon_client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password, "totp_code": "000000"},
    )
    assert wrong.status_code == 401
    assert wrong.json()["detail"] == "Invalid TOTP code"

    valid = await anon_client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password, "totp_code": code},
    )
    assert valid.status_code == 200


@pytest.mark.asyncio
async def test_refresh_cookie_path_and_logout_invalid_tokens(
    anon_client: AsyncClient, db_session: AsyncSession, test_admin_password: str
) -> None:
    from app.core.config import settings

    login = await anon_client.post(
        "/api/v1/auth/login",
        json={
            "username": settings.admin_username,
            "password": test_admin_password,
        },
    )
    assert login.status_code == 200
    # Refresh token is in an httpOnly cookie; empty body uses it.
    refreshed = await anon_client.post("/api/v1/auth/refresh", json={})
    assert refreshed.status_code == 200, refreshed.text

    anon_client.cookies.clear()
    no_token = await anon_client.post("/api/v1/auth/refresh", json={})
    assert no_token.status_code == 401
    bad_token = await anon_client.post(
        "/api/v1/auth/refresh", json={"refresh_token": "garbage"}
    )
    assert bad_token.status_code == 401

    invalid_logout = await anon_client.post(
        "/api/v1/auth/logout",
        cookies={"access_token": "bad", "refresh_token": "also-bad"},
    )
    assert invalid_logout.status_code == 200
