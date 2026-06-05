from __future__ import annotations

import structlog
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, require_role
from app.core.security import hash_password
from app.db.models.scan import UserRole
from app.db.session import get_db
from app.repositories.user_repo import UserRepository
from app.schemas.response import APIResponse, ok
from app.schemas.user import UserCreate, UserResponse, UserRoleUpdate

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/users", tags=["users"])

_admin_only = Depends(require_role("admin"))


@router.get("", response_model=APIResponse[list[UserResponse]])
async def list_users(
    current: CurrentUser = _admin_only,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[list[UserResponse]]:
    users = await UserRepository(db).get_all()
    return ok([UserResponse.model_validate(u) for u in users])


@router.post("", response_model=APIResponse[UserResponse], status_code=status.HTTP_201_CREATED)
async def create_user(
    body: UserCreate,
    current: CurrentUser = _admin_only,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[UserResponse]:
    repo = UserRepository(db)
    if await repo.find_by_username(body.username):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Username '{body.username}' already exists",
        )
    user = await repo.create(
        username=body.username,
        password_hash=hash_password(body.password),
        role=UserRole(body.role.value),
    )
    logger.info("user_created", by=current.username, new_user=user.username, role=user.role.value)
    return ok(UserResponse.model_validate(user))


@router.put("/{user_id}/role", response_model=APIResponse[UserResponse])
async def update_user_role(
    user_id: int,
    body: UserRoleUpdate,
    current: CurrentUser = _admin_only,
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
    current: CurrentUser = _admin_only,
    db: AsyncSession = Depends(get_db),
) -> None:
    deleted = await UserRepository(db).deactivate(user_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    logger.info("user_deactivated", by=current.username, user_id=user_id)
