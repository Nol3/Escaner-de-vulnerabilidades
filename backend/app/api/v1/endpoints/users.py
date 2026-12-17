from __future__ import annotations

import structlog
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AdminOnly, CurrentUser
from app.core.security import hash_password
from app.db.models.scan import UserRole
from app.db.session import get_db
from app.repositories.user_repo import UserRepository
from app.schemas.response import APIResponse, ok
from app.schemas.user import UserCreate, UserResponse, UserRoleUpdate

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/users", tags=["users"])


@router.get("", response_model=APIResponse[list[UserResponse]])
async def list_users(
    current: CurrentUser = AdminOnly,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[list[UserResponse]]:
    users = await UserRepository(db).get_all()
    return ok([UserResponse.model_validate(u) for u in users])


@router.post("", response_model=APIResponse[UserResponse], status_code=status.HTTP_201_CREATED)
async def create_user(
    body: UserCreate,
    current: CurrentUser = AdminOnly,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[UserResponse]:
    repo = UserRepository(db)
    if await repo.find_by_username_any(body.username):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Username '{body.username}' already exists",
        )
    try:
        user = await repo.create(
            username=body.username,
            password_hash=hash_password(body.password),
            role=UserRole(body.role.value),
        )
    except IntegrityError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Username already exists"
        )
    logger.info("user_created", by=current.username, new_user=user.username, role=user.role.value)
    return ok(UserResponse.model_validate(user))


@router.put("/{user_id}/role", response_model=APIResponse[UserResponse])
async def update_user_role(
    user_id: int,
    body: UserRoleUpdate,
    current: CurrentUser = AdminOnly,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[UserResponse]:
    user = await UserRepository(db).update_role(user_id, UserRole(body.role.value))
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    logger.info("user_role_updated", by=current.username, user_id=user_id, new_role=body.role)
    return ok(UserResponse.model_validate(user))


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def deactivate_user(
    user_id: int,
    current: CurrentUser = AdminOnly,
    db: AsyncSession = Depends(get_db),
) -> None:
    repo = UserRepository(db)
    target = await repo.get_by_id(user_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if target.username == current.username:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot deactivate your own account",
        )
    await repo.deactivate(user_id)
    logger.info("user_deactivated", by=current.username, user_id=user_id)
