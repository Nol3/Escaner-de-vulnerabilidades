from __future__ import annotations

import asyncio
import concurrent.futures
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.scan import ScanStatus
from app.repositories.scan_repo import AssetRepository, ScanRepository
from app.workers.tasks import run_scan_task


def _fake_engine(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[bytes]:
    out_path = cmd[cmd.index("-o") + 1]
    Path(out_path).write_text(
        json.dumps(
            {
                "schema_version": 1,
                "target": "10.250.0.10",
                "hostname": "10.250.0.10",
                "scan_duration_ms": 12,
                "error_code": 0,
                "error_message": "",
                "ports": [
                    {
                        "port": 80,
                        "state": "open",
                        "service": "http",
                        "version": "nginx 1.24",
                        "banner": "HTTP/1.1 200 OK",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return subprocess.CompletedProcess(cmd, 0, b"", b"")


@pytest.mark.asyncio
async def test_scan_task_saves_cves_and_is_idempotent(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    asset = await AssetRepository(db_session).create("10.250.0.0/24", "worker-test")
    scan_repo = ScanRepository(db_session)
    scan = await scan_repo.create(asset.id, "10.250.0.10")

    async def fake_enrich(ports: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for port in ports:
            port.setdefault("vulnerabilities", []).append(
                {
                    "cve_id": "CVE-2026-0001",
                    "cvss_score": 9.8,
                    "severity": "CRITICAL",
                    "description": "test cve",
                    "published_date": "2026-01-01",
                }
            )
        return ports

    monkeypatch.setattr("app.workers.tasks.subprocess.run", _fake_engine)
    monkeypatch.setattr("app.services.cve_service.enrich_with_cves", fake_enrich)

    # Celery runs tasks in a worker process with its own event loop; use one
    # dedicated thread so the module-level runtime loop stays there.
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        def run_in_worker(scan_id: int, target: str) -> None:
            pool.submit(
                run_scan_task.run, scan_id, target, 80, 80, False, False
            ).result()

        await asyncio.to_thread(run_in_worker, scan.id, "10.250.0.10")
        await db_session.refresh(scan)
        assert scan.status == ScanStatus.DONE
        assert scan.finished_at is not None
        detail = await scan_repo.get_by_id(scan.id)
        assert detail is not None
        assert len(detail.ports) == 1
        assert len(detail.ports[0].vulnerabilities) == 1

        # Redelivery/retry must not duplicate rows or leave RUNNING.
        await asyncio.to_thread(run_in_worker, scan.id, "10.250.0.10")
        await db_session.refresh(scan)
        detail2 = await scan_repo.get_by_id(scan.id)
        assert detail2 is not None
        assert scan.status == ScanStatus.DONE
        assert len(detail2.ports) == 1
        assert len(detail2.ports[0].vulnerabilities) == 1

        # Second scan in the same worker process uses the same persistent loop.
        second = await scan_repo.create(asset.id, "10.250.0.11")
        await asyncio.to_thread(run_in_worker, second.id, "10.250.0.11")
        await db_session.refresh(second)
        assert second.status == ScanStatus.DONE
