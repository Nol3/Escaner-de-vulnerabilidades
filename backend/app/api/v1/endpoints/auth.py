from __future__ import annotations

import hmac

import pyotp
import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from jose import JWTError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import verify_token
from app.core.config import settings
from app.core.limiter import limiter
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_refresh_token_full,
    decode_token_full,
    hash_password,
    verify_password,
)
from app.db.session import get_db
from app.repositories.backup_code_repo import TotpBackupCodeRepository
from app.repositories.user_repo import UserRepository
from app.schemas.auth import (
    AccessTokenResponse,
    LoginRequest,
    RefreshRequest,
    TokenResponse,
    TotpBackupRequest,
    TotpDisableRequest,
    TotpSetupRequest,
    TotpSetupResponse,
    TotpVerifyRequest,
)
from app.schemas.response import APIResponse, ok

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])

# Equalises login timing when the username does not exist.
_DUMMY_HASH = hash_password("not-a-real-password")


def _is_secure(request: Request) -> bool:
    return settings.cookie_secure or request.url.scheme == "https"


def _set_auth_cookies(
    response: Response,
    access_token: str,
    refresh_token: str,
    *,
    secure: bool,
) -> None:
    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        secure=secure,
        samesite="strict",
        max_age=settings.access_token_expire_minutes * 60,
        path="/",
    )
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure,
        samesite="strict",
        max_age=settings.refresh_token_expire_days * 86400,
        path="/api/v1/auth/refresh",
    )


def _clear_auth_cookies(response: Response) -> None:
    response.delete_cookie("access_token", path="/")
    response.delete_cookie("refresh_token", path="/api/v1/auth/refresh")


def _check_settings_password(plain: str) -> bool:
    if settings.admin_password_hash:
        return verify_password(plain, settings.admin_password_hash)
    if settings.admin_password and settings.debug:
        return hmac.compare_digest(plain, settings.admin_password)
    return False


def _settings_admin_configured() -> bool:
    return bool(
        settings.admin_password_hash
        or (settings.debug and settings.admin_password)
    )


@router.post("/login", response_model=APIResponse[TokenResponse])
@limiter.limit(settings.login_rate_limit)
async def login(
    request: Request,
    response: Response,
    body: LoginRequest,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[TokenResponse]:
    repo = UserRepository(db)
    user = await repo.find_by_username_any(body.username)

    if user is not None:
        if not user.is_active or not verify_password(body.password, user.password_hash):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
            )
        role = user.role.value
        token_version = user.token_version
        if user.totp_enabled:
            if not user.totp_secret:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="TOTP is misconfigured",
                )
            if body.totp_code:
                if not pyotp.TOTP(user.totp_secret).verify(body.totp_code):
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Invalid TOTP code",
                    )
            elif body.backup_code:
                bc_repo = TotpBackupCodeRepository(db)
                record = await bc_repo.find_unused(user.id, body.backup_code)
                if not record:
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Invalid or already used backup code",
                    )
                await bc_repo.mark_used(record.id)
                logger.info("login_backup_code_used", username=body.username)
            else:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="TOTP code required",
                )
    elif (
        hmac.compare_digest(body.username, settings.admin_username)
        and _check_settings_password(body.password)
    ):
        role = "admin"
        token_version = 0
    else:
        # Run bcrypt even for unknown users to avoid a timing oracle.
        verify_password(body.password, _DUMMY_HASH)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    access_token = create_access_token(
        body.username, role=role, token_version=token_version
    )
    refresh_token = create_refresh_token(
        body.username, token_version=token_version
    )
    _set_auth_cookies(response, access_token, refresh_token, secure=_is_secure(request))

    logger.info("login_success", username=body.username, role=role)
    return ok(
        TokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
        )
    )


@router.post("/logout", response_model=APIResponse[None])
async def logout(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[None]:
    """Revoke all tokens for the caller (token_version bump) and clear cookies."""
    subjects: set[str] = set()
    candidates = [
        request.cookies.get("access_token", ""),
        request.cookies.get("refresh_token", ""),
    ]
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        candidates.append(auth_header.removeprefix("Bearer ").strip())

    for token in candidates:
        if not token:
            continue
        try:
            payload = decode_token_full(token)
        except JWTError:
            try:
                payload = decode_refresh_token_full(token)
            except JWTError:
                continue
        subjects.add(str(payload.get("sub", "")))

    repo = UserRepository(db)
    for subject in subjects:
        if subject:
            await repo.bump_token_version(subject)

    _clear_auth_cookies(response)
    return ok(None)


@router.post("/totp/setup", response_model=APIResponse[TotpSetupResponse])
@limiter.limit("5/minute")
async def totp_setup(
    request: Request,
    body: TotpSetupRequest,
    username: str = Depends(verify_token),
    db: AsyncSession = Depends(get_db),
) -> APIResponse[TotpSetupResponse]:
    user = await UserRepository(db).find_by_username_any(username)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    if not user.is_active:
        raise HTTPException(status_code=401, detail="User is not active")
    if not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid password")

    secret = pyotp.random_base32()
    await UserRepository(db).set_totp_secret(username, secret)
    backup_codes = await TotpBackupCodeRepository(db).generate(user.id)

    uri = pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name="VulnScanner")
    logger.info("totp_setup", username=username)
    return ok(TotpSetupResponse(secret=secret, otpauth_uri=uri, backup_codes=backup_codes))


@router.post("/totp/verify", response_model=APIResponse[None])
@limiter.limit("10/minute")
async def totp_verify(
    request: Request,
    body: TotpVerifyRequest,
    username: str = Depends(verify_token),
    db: AsyncSession = Depends(get_db),
) -> APIResponse[None]:
    repo = UserRepository(db)
    user = await repo.find_by_username(username)
    if user is None or not user.totp_secret:
        raise HTTPException(status_code=400, detail="TOTP not configured — call /totp/setup first")
    if not pyotp.TOTP(user.totp_secret).verify(body.code):
        raise HTTPException(status_code=400, detail="Invalid TOTP code")
    await repo.enable_totp(username)
    logger.info("totp_enabled", username=username)
    return ok(None)


@router.post("/totp/disable", response_model=APIResponse[None])
@limiter.limit("10/minute")
async def totp_disable(
    request: Request,
    body: TotpDisableRequest,
    username: str = Depends(verify_token),
    db: AsyncSession = Depends(get_db),
) -> APIResponse[None]:
    repo = UserRepository(db)
    user = await repo.find_by_username(username)
    if user is None or not user.totp_enabled or not user.totp_secret:
        raise HTTPException(status_code=400, detail="TOTP is not enabled")
    if not pyotp.TOTP(user.totp_secret).verify(body.code):
        raise HTTPException(status_code=400, detail="Invalid TOTP code")
    await repo.disable_totp(username)
    logger.info("totp_disabled", username=username)
    return ok(None)


@router.post("/totp/backup", response_model=APIResponse[AccessTokenResponse])
@limiter.limit("5/minute")
async def totp_backup_login(
    request: Request,
    response: Response,
    body: TotpBackupRequest,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[AccessTokenResponse]:
    """Standalone backup-code endpoint for users who lost their authenticator."""
    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Use /auth/login with backup_code field instead",
    )


@router.post("/refresh", response_model=APIResponse[AccessTokenResponse])
@limiter.limit("30/minute")
async def refresh_access_token(
    request: Request,
    response: Response,
    body: RefreshRequest,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[AccessTokenResponse]:
    token = body.refresh_token or request.cookies.get("refresh_token", "")
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="No refresh token provided",
        )
    try:
        payload = decode_refresh_token_full(token)
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )

    subject = str(payload.get("sub", ""))
    token_version = int(payload.get("ver", 0))
    user = await UserRepository(db).find_by_username_any(subject)

    if user is not None:
        if not user.is_active or user.token_version != token_version:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired refresh token",
            )
        role = user.role.value
        new_version = user.token_version
    elif (
        subject == settings.admin_username
        and _settings_admin_configured()
        and token_version == 0
    ):
        # Legacy settings-only admin (no DB row).
        role = "admin"
        new_version = 0
    else:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )

    access_token = create_access_token(
        subject, role=role, token_version=new_version
    )
    rotated_refresh = create_refresh_token(subject, token_version=new_version)
    _set_auth_cookies(
        response, access_token, rotated_refresh, secure=_is_secure(request)
    )
    return ok(AccessTokenResponse(access_token=access_token))
