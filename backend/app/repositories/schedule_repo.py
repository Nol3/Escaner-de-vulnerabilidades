from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.scan import ScanSchedule


class ScheduleRepository:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def get_all(self, active_only: bool = False) -> list[ScanSchedule]:
        stmt = select(ScanSchedule).order_by(ScanSchedule.id)
        if active_only:
            stmt = stmt.where(ScanSchedule.is_active == True)  # noqa: E712
        result = await self._db.execute(stmt)
        return list(result.scalars().all())

    async def get_by_id(self, schedule_id: int) -> ScanSchedule | None:
        result = await self._db.execute(
            select(ScanSchedule).where(ScanSchedule.id == schedule_id)
        )
        return result.scalar_one_or_none()

    async def get_due(self, now: datetime | None = None) -> list[ScanSchedule]:
        cutoff = now or datetime.now(timezone.utc)
        result = await self._db.execute(
            select(ScanSchedule).where(
                ScanSchedule.is_active == True,  # noqa: E712
                ScanSchedule.next_run_at <= cutoff,
            )
        )
        return list(result.scalars().all())

    async def create(
        self,
        asset_id: int,
        target_ip: str,
        interval_hours: int,
        port_start: int = 1,
        port_end: int = 1024,
        banner_grab: bool = True,
        udp: bool = False,
        first_run_at: datetime | None = None,
    ) -> ScanSchedule:
        next_run = first_run_at or datetime.now(timezone.utc) + timedelta(hours=interval_hours)
        schedule = ScanSchedule(
            asset_id=asset_id,
            target_ip=target_ip,
            interval_hours=interval_hours,
            port_start=port_start,
            port_end=port_end,
            banner_grab=banner_grab,
            udp=udp,
            next_run_at=next_run,
        )
        self._db.add(schedule)
        await self._db.commit()
        await self._db.refresh(schedule)
        return schedule

    async def update_next_run(self, schedule_id: int) -> None:
        schedule = await self.get_by_id(schedule_id)
        if schedule:
            schedule.next_run_at = datetime.now(timezone.utc) + timedelta(
                hours=schedule.interval_hours
            )
            await self._db.commit()

    async def toggle_active(self, schedule_id: int) -> ScanSchedule | None:
        schedule = await self.get_by_id(schedule_id)
        if schedule is None:
            return None
        schedule.is_active = not schedule.is_active
        await self._db.commit()
        await self._db.refresh(schedule)
        return schedule

    async def delete(self, schedule_id: int) -> bool:
        schedule = await self.get_by_id(schedule_id)
        if schedule is None:
            return False
        await self._db.delete(schedule)
        await self._db.commit()
        return True
