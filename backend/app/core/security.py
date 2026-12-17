from __future__ import annotations

from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Any
from uuid import uuid4

import bcrypt
from jose import JWTError, jwt

from app.core.config import settings

ALGORITHM = "HS256"


class TokenType(StrEnum):
    ACCESS = "access"
    REFRESH = "refresh"


def _password_bytes(plain: str) -> bytes:
    """bcrypt only considers the first 72 bytes (legacy behaviour)."""
    return plain.encode("utf-8")[:72]


def hash_password(plain: str) -> str:
    return bcrypt.hashpw(_password_bytes(plain), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(_password_bytes(plain), hashed.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def _encode(payload: dict[str, Any]) -> str:
    return str(jwt.encode(payload, settings.secret_key, algorithm=ALGORITHM))


def create_access_token(
    subject: str,
    role: str = "viewer",
    token_version: int = 0,
) -> str:
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=settings.access_token_expire_minutes
    )
    return _encode(
        {
            "sub": subject,
            "exp": expire,
            "type": TokenType.ACCESS,
            "role": role,
            "ver": token_version,
        }
    )


def create_refresh_token(subject: str, token_version: int = 0) -> str:
    expire = datetime.now(timezone.utc) + timedelta(
        days=settings.refresh_token_expire_days
    )
    return _encode(
        {
            "sub": subject,
            "exp": expire,
            "type": TokenType.REFRESH,
            "ver": token_version,
            "jti": uuid4().hex,
        }
    )


def _decode(token: str, expected_type: TokenType) -> dict[str, Any]:
    payload = jwt.decode(token, settings.secret_key, algorithms=[ALGORITHM])
    if payload.get("type") != expected_type.value:
        raise JWTError(f"Expected token type {expected_type.value!r}")
    if not payload.get("sub"):
        raise JWTError("Token has no subject")
    return dict(payload)


def decode_token(token: str) -> str:
    return str(_decode(token, TokenType.ACCESS)["sub"])


def decode_token_full(token: str) -> dict[str, Any]:
    return _decode(token, TokenType.ACCESS)


def decode_refresh_token(token: str) -> str:
    return str(_decode(token, TokenType.REFRESH)["sub"])


def decode_refresh_token_full(token: str) -> dict[str, Any]:
    return _decode(token, TokenType.REFRESH)
