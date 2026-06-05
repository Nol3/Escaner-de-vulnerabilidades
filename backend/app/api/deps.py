from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError

from app.core.security import decode_token, decode_token_full

_bearer = HTTPBearer(auto_error=False)


def verify_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> str:
    token: str | None = None
    if credentials:
        token = credentials.credentials
    else:
        token = request.cookies.get("access_token")
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        return decode_token(token)
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )


@dataclass
class CurrentUser:
    username: str
    role: str


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> CurrentUser:
    token: str | None = None
    if credentials:
        token = credentials.credentials
    else:
        token = request.cookies.get("access_token")
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        payload = decode_token_full(token)
        return CurrentUser(
            username=str(payload["sub"]),
            role=str(payload.get("role", "admin")),
        )
    except (JWTError, KeyError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )


async def get_api_key_user(
    request: "Request",
    db: "AsyncSession | None" = None,
) -> CurrentUser | None:
    from fastapi import Request as _Request
    from sqlalchemy.ext.asyncio import AsyncSession as _AsyncSession
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("ApiKey "):
        return None
    raw_key = auth.removeprefix("ApiKey ").strip()
    from app.db.session import AsyncSessionLocal
    from app.repositories.apikey_repo import ApiKeyRepository
    async with AsyncSessionLocal() as session:
        key = await ApiKeyRepository(session).find_by_raw(raw_key)
    if not key:
        return None
    return CurrentUser(username=key.username, role="operator")


def require_role(*roles: str) -> Callable:
    def _inner(current: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if current.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{current.role}' is not permitted. Required: {list(roles)}",
            )
        return current
    return _inner
