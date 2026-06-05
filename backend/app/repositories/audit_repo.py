from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.scan import AuditLog


class AuditRepository:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def log(
        self,
        user: str,
        action: str,
        resource: str,
        resource_id: str | int | None = None,
        detail: str = "",
    ) -> AuditLog:
        entry = AuditLog(
            user=user,
            action=action,
            resource=resource,
            resource_id=str(resource_id) if resource_id is not None else None,
            detail=detail,
        )
        self._db.add(entry)
        await self._db.commit()
        return entry

    async def get_recent(self, limit: int = 100) -> list[AuditLog]:
        result = await self._db.execute(
            select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)
        )
        return list(result.scalars().all())

    async def get_by_resource(
        self, resource: str, resource_id: str | int, limit: int = 50
    ) -> list[AuditLog]:
        result = await self._db.execute(
            select(AuditLog)
            .where(
                AuditLog.resource == resource,
                AuditLog.resource_id == str(resource_id),
            )
            .order_by(AuditLog.created_at.desc())
            .limit(limit)
        )
        return list(result.scalars().all())
