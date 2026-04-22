from __future__ import annotations

import json
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.scan import ScanStatus
from app.repositories.scan_repo import AssetRepository, ScanRepository
from app.services.cve_service import enrich_with_cves


class ScanService:
    def __init__(self, db: AsyncSession) -> None:
        self._scan_repo  = ScanRepository(db)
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
        scan_obj = await self._scan_repo.get_by_id(scan.id)
        if scan_obj:
            scan_obj.celery_task_id = task.id
            scan_obj.status         = ScanStatus.PENDING
            await self._scan_repo._db.commit()

        return scan.id

    async def get_scan(self, scan_id: int):
        return await self._scan_repo.get_by_id(scan_id)

    async def list_scans(self, limit: int = 100, offset: int = 0):
        return await self._scan_repo.get_all(limit=limit, offset=offset)

    async def get_risk_summary(self):
        return await self._scan_repo.risk_summary()
