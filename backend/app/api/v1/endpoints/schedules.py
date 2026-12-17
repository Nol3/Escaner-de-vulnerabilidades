from __future__ import annotations

import structlog
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AnyUser, CurrentUser, OperatorOrAdmin
from app.db.session import get_db
from app.domain.target_policy import TargetNotAllowed, validate_target
from app.repositories.scan_repo import AssetRepository
from app.repositories.schedule_repo import ScheduleRepository
from app.schemas.response import APIResponse, ok
from app.schemas.schedule import ScheduleCreate, ScheduleResponse

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/schedules", tags=["schedules"])


@router.get("", response_model=APIResponse[list[ScheduleResponse]])
async def list_schedules(
    active_only: bool = False,
    _: CurrentUser = AnyUser,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[list[ScheduleResponse]]:
    schedules = await ScheduleRepository(db).get_all(active_only=active_only)
    return ok([ScheduleResponse.model_validate(s) for s in schedules])


@router.post(
    "", response_model=APIResponse[ScheduleResponse], status_code=status.HTTP_201_CREATED
)
async def create_schedule(
    body: ScheduleCreate,
    current: CurrentUser = OperatorOrAdmin,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[ScheduleResponse]:
    asset = await AssetRepository(db).get_by_id(body.asset_id)
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    try:
        target = validate_target(asset.subnet, body.target_ip)
    except TargetNotAllowed as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    schedule = await ScheduleRepository(db).create(
        asset_id=body.asset_id,
        target_ip=str(target),
        interval_hours=body.interval_hours,
        port_start=body.port_start,
        port_end=body.port_end,
        banner_grab=body.banner_grab,
        udp=body.udp,
        first_run_at=body.first_run_at,
    )
    logger.info(
        "schedule_created",
        by=current.username,
        schedule_id=schedule.id,
        interval_hours=body.interval_hours,
    )
    return ok(ScheduleResponse.model_validate(schedule))


@router.get("/{schedule_id}", response_model=APIResponse[ScheduleResponse])
async def get_schedule(
    schedule_id: int,
    _: CurrentUser = AnyUser,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[ScheduleResponse]:
    schedule = await ScheduleRepository(db).get_by_id(schedule_id)
    if not schedule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found")
    return ok(ScheduleResponse.model_validate(schedule))


@router.put("/{schedule_id}/toggle", response_model=APIResponse[ScheduleResponse])
async def toggle_schedule(
    schedule_id: int,
    current: CurrentUser = OperatorOrAdmin,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[ScheduleResponse]:
    schedule = await ScheduleRepository(db).toggle_active(schedule_id)
    if not schedule:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found")
    logger.info("schedule_toggled", by=current.username, schedule_id=schedule_id, is_active=schedule.is_active)
    return ok(ScheduleResponse.model_validate(schedule))


@router.delete("/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_schedule(
    schedule_id: int,
    current: CurrentUser = OperatorOrAdmin,
    db: AsyncSession = Depends(get_db),
) -> None:
    deleted = await ScheduleRepository(db).delete(schedule_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Schedule not found")
    logger.info("schedule_deleted", by=current.username, schedule_id=schedule_id)
