from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import decode_token_full
from app.db.session import get_db
from app.repositories.apikey_repo import ApiKeyRepository
from app.repositories.user_repo import UserRepository

_bearer = HTTPBearer(auto_error=False)


@dataclass
class CurrentUser:
    username: str
    role: str


def _unauthorized(detail: str = "Not authenticated") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def _settings_admin_configured() -> bool:
    return bool(
        settings.admin_password_hash
        or (settings.debug and settings.admin_password)
    )


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: AsyncSession = Depends(get_db),
) -> CurrentUser:
    """Resolve the caller from an API key, Bearer token or httpOnly cookie.

    The user row is re-read on every request so deactivation, role changes and
    logout (token_version bump) take effect immediately.
    """
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("ApiKey "):
        raw_key = auth_header.removeprefix("ApiKey ").strip()
        key = await ApiKeyRepository(db).find_by_raw(raw_key)
        if key is None:
            raise _unauthorized("Invalid API key")
        owner = await UserRepository(db).find_by_username_any(key.username)
        if owner is None or not owner.is_active:
            raise _unauthorized("API key owner is not active")
        return CurrentUser(username=owner.username, role=owner.role.value)

    token: str | None = None
    if credentials is not None:
        token = credentials.credentials
    else:
        token = request.cookies.get("access_token")
    if not token:
        raise _unauthorized()

    try:
        payload = decode_token_full(token)
    except (JWTError, KeyError, TypeError):
        raise _unauthorized("Invalid or expired token")

    subject = str(payload.get("sub", ""))
    token_version = payload.get("ver", 0)
    user = await UserRepository(db).find_by_username_any(subject)

    if user is not None:
        if not user.is_active:
            raise _unauthorized("User is not active")
        if user.token_version != token_version:
            raise _unauthorized("Token has been revoked")
        return CurrentUser(username=user.username, role=user.role.value)

    # Legacy settings-admin fallback (no DB row). Never applies when a row
    # exists, so a deactivated admin cannot fall back into an admin session.
    if subject == settings.admin_username and _settings_admin_configured():
        if token_version not in (0, None):
            raise _unauthorized("Invalid or expired token")
        return CurrentUser(username=subject, role="admin")

    raise _unauthorized("Invalid or expired token")


async def verify_token(
    current: CurrentUser = Depends(get_current_user),
) -> str:
    return current.username


def require_role(*roles: str) -> Callable[..., CurrentUser]:
    def _inner(current: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if current.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{current.role}' is not permitted. Required: {list(roles)}",
            )
        return current

    return _inner


# Convenience dependency objects for routers.
AnyUser = Depends(get_current_user)
AdminOnly = Depends(require_role("admin"))
OperatorOrAdmin = Depends(require_role("admin", "operator"))
