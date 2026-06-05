from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from httpx import AsyncClient
from jose import jwt

from app.core.config import settings
from app.core.security import ALGORITHM, TokenType, create_refresh_token


@pytest.mark.asyncio
async def test_login_valid_credentials(anon_client: AsyncClient, test_admin_password: str):
    resp = await anon_client.post(
        "/api/v1/auth/login",
        json={"username": settings.admin_username, "password": test_admin_password},
    )
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["token_type"] == "bearer"


@pytest.mark.asyncio
async def test_login_invalid_username(anon_client: AsyncClient):
    resp = await anon_client.post(
        "/api/v1/auth/login",
        json={"username": "nonexistent-user", "password": "whatever"},
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid credentials"


@pytest.mark.asyncio
async def test_login_invalid_password(anon_client: AsyncClient):
    resp = await anon_client.post(
        "/api/v1/auth/login",
        json={"username": settings.admin_username, "password": "wrong-password-12345"},
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid credentials"


@pytest.mark.asyncio
async def test_login_missing_fields(anon_client: AsyncClient):
    resp = await anon_client.post("/api/v1/auth/login", json={"username": "admin"})
    assert resp.status_code == 422  # Pydantic validation error


@pytest.mark.asyncio
async def test_refresh_with_valid_token(anon_client: AsyncClient):
    refresh_token = create_refresh_token("test-admin")
    resp = await anon_client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_token},
    )
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert "access_token" in data
    assert data["token_type"] == "bearer"


@pytest.mark.asyncio
async def test_refresh_with_invalid_token(anon_client: AsyncClient):
    resp = await anon_client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": "not-a-real-jwt-token"},
    )
    assert resp.status_code == 401
    assert "Invalid" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_refresh_with_access_token_rejected(anon_client: AsyncClient):
    """Access tokens must not be usable as refresh tokens."""
    access_token = jwt.encode(
        {
            "sub": "test-admin",
            "exp": datetime.now(timezone.utc) + timedelta(minutes=15),
            "type": TokenType.ACCESS.value,
        },
        settings.secret_key,
        algorithm=ALGORITHM,
    )
    resp = await anon_client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": access_token},
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_refresh_with_expired_token(anon_client: AsyncClient):
    expired = jwt.encode(
        {
            "sub": "test-admin",
            "exp": datetime.now(timezone.utc) - timedelta(days=1),
            "type": TokenType.REFRESH.value,
        },
        settings.secret_key,
        algorithm=ALGORITHM,
    )
    resp = await anon_client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": expired},
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_protected_endpoint_requires_auth(anon_client: AsyncClient):
    """Endpoints with verify_token Depends must return 401 without token."""
    resp = await anon_client.get("/api/v1/scans/assets")
    assert resp.status_code in (401, 403)  # HTTPBearer may return 403


@pytest.mark.asyncio
async def test_protected_endpoint_rejects_invalid_token(anon_client: AsyncClient):
    resp = await anon_client.get(
        "/api/v1/scans/assets",
        headers={"Authorization": "Bearer invalid.jwt.token"},
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_protected_endpoint_accepts_valid_token(anon_client: AsyncClient, auth_headers):
    resp = await anon_client.get("/api/v1/scans/assets", headers=auth_headers)
    assert resp.status_code == 200
