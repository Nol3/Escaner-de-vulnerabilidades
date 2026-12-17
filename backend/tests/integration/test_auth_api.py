from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from httpx import AsyncClient
from jose import jwt
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import (
    ALGORITHM,
    TokenType,
    create_refresh_token,
    hash_password,
)
from app.db.models.scan import UserRole
from app.repositories.scan_repo import AssetRepository
from app.repositories.user_repo import UserRepository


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
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_refresh_with_valid_token(anon_client: AsyncClient):
    refresh_token = create_refresh_token(settings.admin_username)
    resp = await anon_client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_token},
    )
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert "access_token" in data
    assert data["token_type"] == "bearer"
    assert "refresh_token" in resp.cookies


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
    access_token = jwt.encode(
        {
            "sub": settings.admin_username,
            "exp": datetime.now(timezone.utc) + timedelta(minutes=15),
            "type": TokenType.ACCESS.value,
            "role": "admin",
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
            "sub": settings.admin_username,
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
    resp = await anon_client.get("/api/v1/scans/assets")
    assert resp.status_code in (401, 403)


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


@pytest.mark.asyncio
async def test_deactivated_user_refresh_is_rejected_not_admin(
    anon_client: AsyncClient, db_session: AsyncSession
):
    """Regression: a deactivated viewer must never refresh into an admin session."""
    username = f"viewer-{uuid4().hex[:8]}"
    repo = UserRepository(db_session)
    user = await repo.create(
        username, hash_password("viewer-password-123"), UserRole.VIEWER
    )
    refresh = create_refresh_token(username, token_version=user.token_version)
    await repo.deactivate(user.id)

    resp = await anon_client.post(
        "/api/v1/auth/refresh", json={"refresh_token": refresh}
    )
    assert resp.status_code == 401

    access = resp.cookies.get("access_token")
    assert not access


@pytest.mark.asyncio
async def test_deactivated_user_access_token_is_rejected(
    anon_client: AsyncClient, db_session: AsyncSession
):
    from app.core.security import create_access_token

    username = f"viewer-{uuid4().hex[:8]}"
    repo = UserRepository(db_session)
    user = await repo.create(
        username, hash_password("viewer-password-123"), UserRole.VIEWER
    )
    token = create_access_token(username, role="viewer", token_version=user.token_version)
    await repo.deactivate(user.id)

    resp = await anon_client.get(
        "/api/v1/scans/assets", headers={"Authorization": f"Bearer {token}"}
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_logout_revokes_existing_access_token(
    anon_client: AsyncClient, db_session: AsyncSession
):
    username = f"op-{uuid4().hex[:8]}"
    repo = UserRepository(db_session)
    await repo.create(
        username, hash_password("operator-password-123"), UserRole.OPERATOR
    )
    login = await anon_client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": "operator-password-123"},
    )
    assert login.status_code == 200
    access = login.json()["data"]["access_token"]

    logout = await anon_client.post(
        "/api/v1/auth/logout", headers={"Authorization": f"Bearer {access}"}
    )
    assert logout.status_code == 200

    resp = await anon_client.get(
        "/api/v1/scans/assets", headers={"Authorization": f"Bearer {access}"}
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_viewer_cannot_trigger_scan_or_create_asset(
    anon_client: AsyncClient, db_session: AsyncSession
):
    username = f"viewer-{uuid4().hex[:8]}"
    await UserRepository(db_session).create(
        username, hash_password("viewer-password-123"), UserRole.VIEWER
    )
    asset = await AssetRepository(db_session).create("10.200.0.0/24", "rbac-test")
    login = await anon_client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": "viewer-password-123"},
    )
    token = login.json()["data"]["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    scan = await anon_client.post(
        f"/api/v1/scans/assets/{asset.id}/scan",
        headers=headers,
        json={"target_ip": "10.200.0.10", "port_start": 1, "port_end": 10},
    )
    assert scan.status_code == 403

    new_asset = await anon_client.post(
        "/api/v1/scans/assets",
        headers=headers,
        json={"subnet": "10.201.0.0/24", "label": "nope"},
    )
    assert new_asset.status_code == 403

    audit = await anon_client.get("/api/v1/audit", headers=headers)
    assert audit.status_code == 403


@pytest.mark.asyncio
async def test_target_outside_asset_is_rejected(
    anon_client: AsyncClient, db_session: AsyncSession
):
    username = f"op-{uuid4().hex[:8]}"
    await UserRepository(db_session).create(
        username, hash_password("operator-password-123"), UserRole.OPERATOR
    )
    asset = await AssetRepository(db_session).create("10.201.0.0/24", "scope-test")
    login = await anon_client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": "operator-password-123"},
    )
    token = login.json()["data"]["access_token"]

    resp = await anon_client.post(
        f"/api/v1/scans/assets/{asset.id}/scan",
        headers={"Authorization": f"Bearer {token}"},
        json={"target_ip": "10.202.0.5", "port_start": 1, "port_end": 10},
    )
    assert resp.status_code == 422
    assert "outside" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_backup_codes_are_hashed_and_single_use(
    anon_client: AsyncClient, db_session: AsyncSession
):
    from sqlalchemy import select

    from app.db.models.scan import TotpBackupCode
    from app.repositories.backup_code_repo import TotpBackupCodeRepository

    username = f"op-{uuid4().hex[:8]}"
    user = await UserRepository(db_session).create(
        username, hash_password("operator-password-123"), UserRole.OPERATOR
    )
    login = await anon_client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": "operator-password-123"},
    )
    token = login.json()["data"]["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    bad = await anon_client.post(
        "/api/v1/auth/totp/setup", headers=headers, json={"password": "wrong-password"}
    )
    assert bad.status_code == 401

    setup = await anon_client.post(
        "/api/v1/auth/totp/setup",
        headers=headers,
        json={"password": "operator-password-123"},
    )
    assert setup.status_code == 200
    codes = setup.json()["data"]["backup_codes"]
    assert len(codes) == 8

    rows = (
        await db_session.execute(
            select(TotpBackupCode).where(TotpBackupCode.user_id == user.id)
        )
    ).scalars().all()
    stored = {row.code for row in rows}
    assert codes[0] not in stored
    assert all(len(code) == 64 for code in stored)

    repo = TotpBackupCodeRepository(db_session)
    record = await repo.find_unused(user.id, codes[0])
    assert record is not None
    await repo.mark_used(record.id)
    assert await repo.find_unused(user.id, codes[0]) is None


@pytest.mark.asyncio
async def test_api_key_auth_is_wired_and_revocable(
    anon_client: AsyncClient, db_session: AsyncSession
):
    username = f"op-{uuid4().hex[:8]}"
    await UserRepository(db_session).create(
        username, hash_password("operator-password-123"), UserRole.OPERATOR
    )
    login = await anon_client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": "operator-password-123"},
    )
    token = login.json()["data"]["access_token"]

    created = await anon_client.post(
        "/api/v1/api-keys",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": "ci-key"},
    )
    assert created.status_code == 201
    key_id = created.json()["data"]["id"]
    raw_key = created.json()["data"]["key"]

    ok_resp = await anon_client.get(
        "/api/v1/scans/assets", headers={"Authorization": f"ApiKey {raw_key}"}
    )
    assert ok_resp.status_code == 200

    revoke = await anon_client.delete(
        f"/api/v1/api-keys/{key_id}", headers={"Authorization": f"Bearer {token}"}
    )
    assert revoke.status_code == 204
    denied = await anon_client.get(
        "/api/v1/scans/assets", headers={"Authorization": f"ApiKey {raw_key}"}
    )
    assert denied.status_code == 401
