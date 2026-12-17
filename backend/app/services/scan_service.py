from __future__ import annotations

from typing import Any

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.scan import Scan
from app.repositories.scan_repo import AssetRepository, ScanRepository

logger = structlog.get_logger(__name__)


class ScanService:
    def __init__(self, db: AsyncSession) -> None:
        self._scan_repo = ScanRepository(db)
        self._asset_repo = AssetRepository(db)

    async def trigger_scan(
        self,
        asset_id: int,
        target_ip: str,
        port_start: int = 1,
        port_end: int = 1024,
        banner_grab: bool = True,
        udp: bool = False,
    ) -> int:
        scan = await self._scan_repo.create(asset_id, target_ip)
        from app.workers.tasks import run_scan_task

        task = run_scan_task.delay(
            scan.id, target_ip, port_start, port_end, banner_grab, udp
        )
        await self._scan_repo.attach_task_and_mark_pending(scan.id, task.id)

        return scan.id

    async def get_scan(self, scan_id: int) -> Scan | None:
        return await self._scan_repo.get_by_id(scan_id)

    async def list_scans(
        self,
        limit: int = 50,
        cursor: int | None = None,
        status: str | None = None,
        target_ip: str | None = None,
    ) -> tuple[list[Scan], int | None]:
        return await self._scan_repo.get_all(
            limit=limit, cursor=cursor, status=status, target_ip=target_ip
        )

    async def list_scans_by_asset(self, asset_id: int, limit: int = 100) -> list[Scan]:
        return await self._scan_repo.get_by_asset(asset_id, limit=limit)

    async def get_risk_summary(self) -> dict[str, Any]:
        return await self._scan_repo.risk_summary()

    async def cancel_scan(self, scan_id: int) -> bool:
        """Atomically check+mark FAILED, then revoke Celery task."""
        task_id = await self._scan_repo.cancel_atomic(scan_id)
        if task_id is None:
            return False
        if task_id:
            try:
                from app.workers.celery_app import celery_app

                celery_app.control.revoke(task_id, terminate=True, signal="SIGKILL")
            except (ConnectionError, OSError, TimeoutError) as exc:
                logger.warning("Celery revoke failed for task %s: %s", task_id, exc)
        return True
