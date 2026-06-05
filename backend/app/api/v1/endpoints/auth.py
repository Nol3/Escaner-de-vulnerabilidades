from __future__ import annotations

import hmac
import structlog
import pyotp

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from jose import JWTError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import verify_token
from app.core.config import settings
from app.core.limiter import limiter
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_refresh_token,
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
    TotpSetupResponse,
    TotpVerifyRequest,
)
from app.schemas.response import APIResponse, ok

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])


def _set_auth_cookies(response: Response, access_token: str, refresh_token: str) -> None:
    secure = not settings.debug
    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        secure=secure,
        samesite="strict",
        max_age=settings.access_token_expire_minutes * 60,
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


def _check_settings_password(plain: str) -> bool:
    if settings.admin_password_hash:
        try:
            return verify_password(plain, settings.admin_password_hash)
        except ValueError:
            logger.exception("Malformed admin_password_hash — rejecting login")
            return False
    if settings.admin_password and settings.debug:
        return hmac.compare_digest(plain, settings.admin_password)
    return False


@router.post("/login", response_model=APIResponse[TokenResponse])
@limiter.limit("5/minute")
async def login(
    request: Request,
    response: Response,
    body: LoginRequest,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[TokenResponse]:
    repo = UserRepository(db)
    user = await repo.find_by_username(body.username)

    if user is not None and verify_password(body.password, user.password_hash):
        role = user.role.value
        if user.totp_enabled:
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
    else:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    access_token = create_access_token(body.username, role=role)
    refresh_token = create_refresh_token(body.username)
    _set_auth_cookies(response, access_token, refresh_token)

    logger.info("login_success", username=body.username, role=role)
    return ok(
        TokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
        )
    )


@router.post("/logout", response_model=APIResponse[None])
async def logout(response: Response) -> APIResponse[None]:
    response.delete_cookie("access_token")
    response.delete_cookie("refresh_token", path="/api/v1/auth/refresh")
    return ok(None)


@router.post("/totp/setup", response_model=APIResponse[TotpSetupResponse])
@limiter.limit("5/minute")
async def totp_setup(
    request: Request,
    username: str = Depends(verify_token),
    db: AsyncSession = Depends(get_db),
) -> APIResponse[TotpSetupResponse]:
    secret = pyotp.random_base32()
    repo = UserRepository(db)
    user = await repo.find_by_username(username)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    await repo.set_totp_secret(username, secret)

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
    if user is None or not user.totp_enabled:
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
    # Accept token from body or httpOnly cookie
    token = body.refresh_token or request.cookies.get("refresh_token", "")
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="No refresh token provided",
        )
    try:
        subject = decode_refresh_token(token)
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )
    user = await UserRepository(db).find_by_username(subject)
    role = user.role.value if user else "admin"
    access_token = create_access_token(subject, role=role)

    secure = not settings.debug
    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        secure=secure,
        samesite="strict",
        max_age=settings.access_token_expire_minutes * 60,
    )

    return ok(AccessTokenResponse(access_token=access_token))
