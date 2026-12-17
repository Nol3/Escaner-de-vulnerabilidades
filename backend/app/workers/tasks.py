from __future__ import annotations

import json
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import structlog

from app.core.config import settings
from app.core.metrics import active_scans, cves_found_total, scans_total
from app.workers.celery_app import celery_app
from app.workers.runtime import runtime

logger = structlog.get_logger(__name__)


class ScanExecutionError(RuntimeError):
    """Non-retryable engine failure (bad capability, invalid JSON, etc.)."""


async def _run_scan(
    scan_id: int,
    target_ip: str,
    port_start: int,
    port_end: int,
    banner_grab: bool,
    udp: bool,
) -> None:
    from app.db.models.scan import ScanStatus
    from app.repositories.scan_repo import ScanRepository
    from app.services.cve_service import enrich_with_cves

    if udp:
        raise ValueError("UDP scanning is not supported")

    async with runtime.sessions()() as db:
        repo = ScanRepository(db)
        scan = await repo.get_by_id(scan_id)
        if not scan:
            return
        # Cancelled or already finished (redelivery) tasks must not resurrect.
        if scan.status == ScanStatus.DONE or (
            scan.status == ScanStatus.FAILED and scan.finished_at is not None
        ):
            return

        asset_id = scan.asset_id
        scan.status = ScanStatus.RUNNING
        scan.started_at = datetime.now(timezone.utc)
        active_scans.inc()
        await db.commit()

        out_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
                out_path = tmp.name

            cmd = [
                "vuln-scanner",
                "-p",
                f"{port_start}-{port_end}",
                "-o",
                out_path,
            ]
            if banner_grab:
                cmd.append("-b")
            cmd.append(target_ip)

            proc = subprocess.run(
                cmd,
                capture_output=True,
                timeout=settings.scan_timeout_seconds,
                check=False,
            )
            if proc.returncode != 0:
                err = proc.stderr.decode("utf-8", errors="replace").strip()
                raise ScanExecutionError(
                    err[-500:] or f"vuln-scanner exited with code {proc.returncode}"
                )

            raw_json = Path(out_path).read_text(encoding="utf-8")
            data = json.loads(raw_json)
            if not isinstance(data, dict):
                raise ScanExecutionError("vuln-scanner returned non-object JSON")
            if data.get("error_code", 0):
                raise ScanExecutionError(
                    str(data.get("error_message") or f"engine error {data['error_code']}")
                )
            ports = data.get("ports", [])
            if not isinstance(ports, list):
                raise ScanExecutionError("vuln-scanner returned invalid ports list")
            duration = int(data.get("scan_duration_ms", 0) or 0)

            ports = await enrich_with_cves(ports)

            # The scan may have been cancelled by another request while running.
            await db.refresh(scan)
            if scan.status != ScanStatus.RUNNING:
                logger.info("scan_cancelled_before_save", scan_id=scan_id)
                return

            for port in ports:
                for cve in port.get("vulnerabilities", []):
                    severity = cve.get("severity")
                    sev_label = getattr(severity, "value", severity) or "unknown"
                    cves_found_total.labels(severity=str(sev_label).upper()).inc()

            await repo.save_results(scan_id, raw_json, ports, duration)
            await db.refresh(scan)
            scan.finished_at = datetime.now(timezone.utc)
            await db.commit()
            scans_total.labels(status="done").inc()

            known_cve_ids = await repo.get_previous_critical_cve_ids(asset_id, scan_id)
            try:
                await _notify_new_critical(ports, target_ip, known_cve_ids)
            except Exception as exc:  # notifications must not flip a DONE scan
                logger.warning("scan_notification_failed", scan_id=scan_id, error=str(exc))
        finally:
            active_scans.dec()
            if out_path:
                Path(out_path).unlink(missing_ok=True)


async def _set_scan_pending_if_running(scan_id: int) -> None:
    from app.db.models.scan import ScanStatus
    from app.repositories.scan_repo import ScanRepository

    async with runtime.sessions()() as db:
        repo = ScanRepository(db)
        scan = await repo.get_by_id(scan_id)
        if scan is not None and scan.status == ScanStatus.RUNNING:
            scan.status = ScanStatus.PENDING
            scan.finished_at = None
            await db.commit()


async def _mark_scan_failed(scan_id: int, reason: str) -> None:
    from app.db.models.scan import ScanStatus
    from app.repositories.scan_repo import ScanRepository

    async with runtime.sessions()() as db:
        repo = ScanRepository(db)
        scan = await repo.get_by_id(scan_id)
        if scan is None:
            return
        if scan.status == ScanStatus.DONE:
            return
        scan.status = ScanStatus.FAILED
        scan.finished_at = datetime.now(timezone.utc)
        if not scan.raw_json:
            scan.raw_json = json.dumps({"error": reason[:500]})
        await db.commit()


@celery_app.task(bind=True, max_retries=2)
def run_scan_task(
    self: Any,
    scan_id: int,
    target_ip: str,
    port_start: int,
    port_end: int,
    banner_grab: bool,
    udp: bool,
) -> None:
    try:
        runtime.run(
            _run_scan(scan_id, target_ip, port_start, port_end, banner_grab, udp)
        )
    except subprocess.TimeoutExpired:
        logger.warning("scan_timeout", scan_id=scan_id)
        if self.request.retries < (self.max_retries or 0):
            runtime.run(_set_scan_pending_if_running(scan_id))
            raise self.retry(exc=TimeoutError("scan timed out"), countdown=30)
        runtime.run(_mark_scan_failed(scan_id, "scan timed out"))
        scans_total.labels(status="failed").inc()
        raise
    except Exception as exc:
        logger.exception("scan_task_failed", scan_id=scan_id)
        runtime.run(_mark_scan_failed(scan_id, str(exc)))
        scans_total.labels(status="failed").inc()
        raise


def _smtp_send(msg: Any) -> None:  # runs in thread executor
    import smtplib

    with smtplib.SMTP(settings.smtp_host, settings.smtp_port) as s:
        s.starttls()
        if settings.smtp_password:
            s.login(settings.smtp_user, settings.smtp_password)
        s.send_message(msg)


def _is_critical(cve: dict[str, Any]) -> bool:
    sev = cve.get("severity")
    return sev == "CRITICAL" or getattr(sev, "value", None) == "CRITICAL"


def _filter_new_critical_cves(
    ports: list[dict[str, Any]], known_ids: set[str]
) -> list[dict[str, Any]]:
    return [
        cve
        for port in ports
        for cve in port.get("vulnerabilities", [])
        if _is_critical(cve) and cve.get("cve_id") not in known_ids
    ]


async def _notify_new_critical(
    ports: list[dict[str, Any]], target_ip: str, known_cve_ids: set[str]
) -> None:
    import httpx

    new_cves = _filter_new_critical_cves(ports, known_cve_ids)
    if not new_cves:
        return

    header = f"NEW CRITICAL vulnerabilities on {target_ip}"
    lines = [header] + [
        f"• {cve['cve_id']} (CVSS {cve['cvss_score']}): {cve['description'][:100]}"
        for cve in new_cves[:5]
    ]
    plain_msg = "\n".join(lines)

    if settings.discord_webhook_url:
        async with httpx.AsyncClient(timeout=10.0) as client:
            await client.post(
                settings.discord_webhook_url,
                json={"content": f"**{lines[0]}**\n" + "\n".join(lines[1:])},
            )

    await _send_email_alert(plain_msg, target_ip)


async def _send_email_alert(body: str, target_ip: str) -> None:
    import asyncio
    from email.message import EmailMessage

    if not all([settings.smtp_host, settings.smtp_user, settings.alert_email_to]):
        return

    msg = EmailMessage()
    msg["Subject"] = f"[VulnScanner] CRITICAL findings on {target_ip}"
    msg["From"] = settings.smtp_user
    msg["To"] = settings.alert_email_to
    msg.set_content(body)

    loop = asyncio.get_running_loop()
    await loop.run_in_executor(None, _smtp_send, msg)


@celery_app.task(
    bind=True,
    autoretry_for=(Exception,),
    max_retries=3,
    default_retry_delay=30,
)
def run_scheduled_scans(self: Any) -> int:
    """Fire scans for all active schedules whose next_run_at is due."""
    from app.repositories.scan_repo import ScanRepository
    from app.repositories.schedule_repo import ScheduleRepository

    async def _run() -> int:
        triggered = 0
        async with runtime.sessions()() as db:
            sched_repo = ScheduleRepository(db)
            scan_repo = ScanRepository(db)
            due = await sched_repo.get_due()
            for sched in due:
                scan = await scan_repo.create(sched.asset_id, sched.target_ip)
                task = run_scan_task.delay(
                    scan.id,
                    sched.target_ip,
                    sched.port_start,
                    sched.port_end,
                    sched.banner_grab,
                    False,
                )
                await scan_repo.attach_task_and_mark_pending(scan.id, task.id)
                await sched_repo.update_next_run(sched.id)
                triggered += 1
        return triggered

    count = runtime.run(_run())
    if count:
        logger.info("scheduled_scans_triggered", count=count)
    return count


@celery_app.task(
    bind=True,
    autoretry_for=(Exception,),
    max_retries=3,
    default_retry_delay=60,
)
def mark_stale_scans(self: Any) -> int:
    """Mark scans stuck in RUNNING or PENDING beyond stale_scan_minutes as FAILED."""
    from sqlalchemy import or_, select, update

    from app.db.models.scan import Scan, ScanStatus

    threshold = datetime.now(timezone.utc) - timedelta(
        minutes=settings.stale_scan_minutes
    )

    async def _run() -> int:
        async with runtime.sessions()() as db:
            result = await db.execute(
                select(Scan.id).where(
                    or_(
                        (Scan.status == ScanStatus.RUNNING)
                        & Scan.started_at.is_not(None)
                        & (Scan.started_at < threshold),
                        (Scan.status == ScanStatus.PENDING)
                        & (Scan.created_at < threshold),
                    )
                )
            )
            ids = [row[0] for row in result.all()]
            if not ids:
                return 0
            await db.execute(
                update(Scan)
                .where(Scan.id.in_(ids))
                .values(
                    status=ScanStatus.FAILED,
                    finished_at=datetime.now(timezone.utc),
                )
            )
            await db.commit()
            logger.info("mark_stale_scans", marked=len(ids))
            return len(ids)

    return runtime.run(_run())
