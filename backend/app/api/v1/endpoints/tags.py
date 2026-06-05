from __future__ import annotations

import structlog
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, require_role, verify_token
from app.db.session import get_db
from app.repositories.scan_repo import AssetRepository
from app.repositories.tag_repo import TagRepository
from app.schemas.response import APIResponse, ok
from app.schemas.tag import AssetTagAdd, TagCreate, TagResponse

logger = structlog.get_logger(__name__)

router = APIRouter(tags=["tags"])

_op_or_admin = Depends(require_role("admin", "operator"))
_admin_only = Depends(require_role("admin"))


@router.get("/tags", response_model=APIResponse[list[TagResponse]])
async def list_tags(
    _: str = Depends(verify_token),
    db: AsyncSession = Depends(get_db),
) -> APIResponse[list[TagResponse]]:
    tags = await TagRepository(db).get_all()
    return ok([TagResponse.model_validate(t) for t in tags])


@router.post("/tags", response_model=APIResponse[TagResponse], status_code=status.HTTP_201_CREATED)
async def create_tag(
    body: TagCreate,
    current: CurrentUser = _op_or_admin,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[TagResponse]:
    repo = TagRepository(db)
    if await repo.get_by_name(body.name):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Tag '{body.name}' already exists",
        )
    tag = await repo.create(body.name, body.color)
    logger.info("tag_created", by=current.username, tag=tag.name)
    return ok(TagResponse.model_validate(tag))


@router.delete("/tags/{tag_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_tag(
    tag_id: int,
    current: CurrentUser = _admin_only,
    db: AsyncSession = Depends(get_db),
) -> None:
    deleted = await TagRepository(db).delete(tag_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tag not found")
    logger.info("tag_deleted", by=current.username, tag_id=tag_id)


@router.post(
    "/assets/{asset_id}/tags",
    response_model=APIResponse[list[TagResponse]],
    status_code=status.HTTP_200_OK,
)
async def add_tag_to_asset(
    asset_id: int,
    body: AssetTagAdd,
    current: CurrentUser = _op_or_admin,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[list[TagResponse]]:
    if not await AssetRepository(db).get_by_id(asset_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    tag_repo = TagRepository(db)
    if not await tag_repo.get_by_id(body.tag_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tag not found")
    await tag_repo.add_to_asset(asset_id, body.tag_id)
    logger.info("tag_added_to_asset", by=current.username, asset_id=asset_id, tag_id=body.tag_id)
    tags_map = await tag_repo.get_tags_by_assets([asset_id])
    all_tags = await tag_repo.get_all()
    tag_names = tags_map.get(asset_id, [])
    return ok([TagResponse.model_validate(t) for t in all_tags if t.name in tag_names])


@router.delete("/assets/{asset_id}/tags/{tag_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_tag_from_asset(
    asset_id: int,
    tag_id: int,
    current: CurrentUser = _op_or_admin,
    db: AsyncSession = Depends(get_db),
) -> None:
    removed = await TagRepository(db).remove_from_asset(asset_id, tag_id)
    if not removed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Tag not assigned to this asset",
        )
    logger.info("tag_removed_from_asset", by=current.username, asset_id=asset_id, tag_id=tag_id)
