from __future__ import annotations

import asyncio
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

import app.workers.tasks as tasks_mod
from app.db.models.scan import Scan, ScanSchedule, ScanStatus
from app.repositories.scan_repo import AssetRepository, ScanRepository
from app.repositories.schedule_repo import ScheduleRepository
from app.workers.runtime import WorkerRuntime


def _with_fresh_runtime(fn: Callable[[], Any]) -> Any:
    old_runtime = tasks_mod.runtime
    rt = WorkerRuntime()
    tasks_mod.runtime = rt
    try:
        return fn()
    finally:
        rt.stop()
        tasks_mod.runtime = old_runtime


@pytest.mark.asyncio
async def test_scheduled_scans_trigger_due_schedule(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    asset = await AssetRepository(db_session).create("10.252.0.0/24", "sched-worker")
    sched_repo = ScheduleRepository(db_session)
    schedule = await sched_repo.create(
        asset_id=asset.id,
        target_ip="10.252.0.5",
        interval_hours=24,
        port_start=80,
        port_end=80,
        banner_grab=False,
        udp=False,
        first_run_at=None,
    )
    await db_session.execute(
        update(ScanSchedule)
        .where(ScanSchedule.id == schedule.id)
        .values(next_run_at=datetime.now(timezone.utc) - timedelta(minutes=5))
    )
    await db_session.commit()

    delayed: list[tuple[Any, ...]] = []

    def fake_delay(*args: Any, **_kwargs: Any) -> SimpleNamespace:
        delayed.append(args)
        return SimpleNamespace(id="scheduled-task-1")

    monkeypatch.setattr(
        tasks_mod, "run_scan_task", SimpleNamespace(delay=fake_delay)
    )

    count = await asyncio.to_thread(
        _with_fresh_runtime, lambda: tasks_mod.run_scheduled_scans.run()
    )
    assert count == 1
    assert len(delayed) == 1

    await db_session.refresh(schedule)
    refreshed = schedule
    assert refreshed is not None
    assert refreshed.next_run_at > datetime.now(timezone.utc)

    scans = (
        await db_session.execute(
            select(Scan).where(Scan.asset_id == asset.id)
        )
    ).scalars().all()
    assert len(scans) == 1
    assert scans[0].celery_task_id == "scheduled-task-1"
    assert scans[0].target_ip == "10.252.0.5"

    # No remaining due schedules -> 0 (and no "triggered" log branch).
    second = await asyncio.to_thread(
        _with_fresh_runtime, lambda: tasks_mod.run_scheduled_scans.run()
    )
    assert second == 0


@pytest.mark.asyncio
async def test_mark_stale_scans_marks_old_pending_and_running(
    db_session: AsyncSession,
) -> None:
    asset = await AssetRepository(db_session).create("10.253.0.0/24", "stale-worker")
    repo = ScanRepository(db_session)
    old_pending = await repo.create(asset.id, "10.253.0.1")
    old_running = await repo.create(asset.id, "10.253.0.2")
    fresh = await repo.create(asset.id, "10.253.0.3")
    old_time = datetime.now(timezone.utc) - timedelta(hours=2)
    await db_session.execute(
        update(Scan)
        .where(Scan.id == old_pending.id)
        .values(created_at=old_time, status=ScanStatus.PENDING)
    )
    await db_session.execute(
        update(Scan)
        .where(Scan.id == old_running.id)
        .values(
            created_at=old_time,
            started_at=old_time,
            status=ScanStatus.RUNNING,
        )
    )
    await db_session.commit()

    marked = await asyncio.to_thread(
        _with_fresh_runtime, lambda: tasks_mod.mark_stale_scans.run()
    )
    assert marked == 2
    await db_session.refresh(old_pending)
    await db_session.refresh(old_running)
    await db_session.refresh(fresh)
    assert old_pending.status == ScanStatus.FAILED
    assert old_running.status == ScanStatus.FAILED
    assert fresh.status == ScanStatus.PENDING

    assert (
        await asyncio.to_thread(
            _with_fresh_runtime, lambda: tasks_mod.mark_stale_scans.run()
        )
        == 0
    )


@pytest.mark.asyncio
async def test_scan_task_error_paths_and_notification_failure(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    asset = await AssetRepository(db_session).create("10.254.0.0/24", "errors-worker")
    repo = ScanRepository(db_session)
    scans = {
        "rc": await repo.create(asset.id, "10.254.0.11"),
        "list": await repo.create(asset.id, "10.254.0.12"),
        "engine": await repo.create(asset.id, "10.254.0.13"),
        "ports": await repo.create(asset.id, "10.254.0.14"),
        "timeout": await repo.create(asset.id, "10.254.0.15"),
        "udp": await repo.create(asset.id, "10.254.0.16"),
        "notify": await repo.create(asset.id, "10.254.0.17"),
        "json": await repo.create(asset.id, "10.254.0.18"),
    }

    def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        target = cmd[-1]
        out_path = cmd[cmd.index("-o") + 1]
        if target.endswith(".11"):
            return subprocess.CompletedProcess(cmd, 2, b"", b"permission denied")
        if target.endswith(".12"):
            Path(out_path).write_text("[]", encoding="utf-8")
        elif target.endswith(".13"):
            Path(out_path).write_text(
                json.dumps(
                    {"error_code": 1, "error_message": "CAP_NET_RAW is required"}
                ),
                encoding="utf-8",
            )
        elif target.endswith(".14"):
            Path(out_path).write_text(
                json.dumps({"error_code": 0, "ports": "not-a-list"}),
                encoding="utf-8",
            )
        elif target.endswith(".15"):
            raise subprocess.TimeoutExpired(cmd, 300)
        elif target.endswith(".17"):
            Path(out_path).write_text(
                json.dumps(
                    {
                        "error_code": 0,
                        "scan_duration_ms": 5,
                        "ports": [],
                    }
                ),
                encoding="utf-8",
            )
        elif target.endswith(".18"):
            Path(out_path).write_text("{not json", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(tasks_mod.subprocess, "run", fake_run)

    async def failing_notify(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("notification backend down")

    monkeypatch.setattr(tasks_mod, "_notify_new_critical", failing_notify)

    def run_all() -> dict[str, str]:
        outcome: dict[str, str] = {}
        for key, scan in scans.items():
            try:
                tasks_mod.run_scan_task.run(
                    scan.id,
                    scan.target_ip,
                    80,
                    80,
                    True,  # banner_grab branch
                    key == "udp",
                )
                outcome[key] = "ok"
            except Exception as exc:  # noqa: BLE001
                outcome[key] = type(exc).__name__
        # Missing scan is a no-op.
        tasks_mod.run_scan_task.run(
            987654, "10.254.0.99", 80, 80, False, False
        )
        return outcome

    outcome = await asyncio.to_thread(_with_fresh_runtime, run_all)
    assert outcome["rc"] != "ok"
    assert outcome["list"] != "ok"
    assert outcome["engine"] != "ok"
    assert outcome["ports"] != "ok"
    assert outcome["timeout"] != "ok"
    assert outcome["udp"] != "ok"
    assert outcome["json"] != "ok"
    assert outcome["notify"] == "ok"

    by_key: dict[str, Scan] = {}
    for key, scan in scans.items():
        await db_session.refresh(scan)
        by_key[key] = scan
    for key in ("rc", "list", "engine", "ports", "udp", "json"):
        assert by_key[key].status == ScanStatus.FAILED
    assert by_key["timeout"].status == ScanStatus.PENDING
    assert by_key["notify"].status == ScanStatus.DONE
    assert "permission denied" in by_key["rc"].raw_json
    assert "CAP_NET_RAW" in by_key["engine"].raw_json
