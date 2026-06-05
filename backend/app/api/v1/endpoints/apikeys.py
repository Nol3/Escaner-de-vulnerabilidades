from __future__ import annotations

from datetime import datetime

import structlog
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, get_current_user
from app.db.session import get_db
from app.repositories.apikey_repo import ApiKeyRepository
from app.schemas.response import APIResponse, ok

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/api-keys", tags=["api-keys"])


class ApiKeyCreate(BaseModel):
    name: str


class ApiKeyResponse(BaseModel):
    id: int
    name: str
    username: str
    is_active: bool
    created_at: datetime
    last_used_at: datetime | None = None

    model_config = {"from_attributes": True}


class ApiKeyCreated(ApiKeyResponse):
    key: str  # plaintext — returned only once at creation


@router.get("", response_model=APIResponse[list[ApiKeyResponse]])
async def list_api_keys(
    current: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> APIResponse[list[ApiKeyResponse]]:
    keys = await ApiKeyRepository(db).get_by_username(current.username)
    return ok([ApiKeyResponse.model_validate(k) for k in keys])


@router.post("", response_model=APIResponse[ApiKeyCreated], status_code=status.HTTP_201_CREATED)
async def create_api_key(
    body: ApiKeyCreate,
    current: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> APIResponse[ApiKeyCreated]:
    key_obj, raw_key = await ApiKeyRepository(db).create(current.username, body.name)
    logger.info("api_key_created", by=current.username, name=body.name, key_id=key_obj.id)
    resp = ApiKeyCreated(
        id=key_obj.id,
        name=key_obj.name,
        username=key_obj.username,
        is_active=key_obj.is_active,
        created_at=key_obj.created_at,
        last_used_at=key_obj.last_used_at,
        key=raw_key,
    )
    return ok(resp)


@router.delete("/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_api_key(
    key_id: int,
    current: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> None:
    revoked = await ApiKeyRepository(db).revoke(key_id, current.username)
    if not revoked:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Key not found")
    logger.info("api_key_revoked", by=current.username, key_id=key_id)
