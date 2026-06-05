from __future__ import annotations

import asyncio
import json
import structlog
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.core.config import settings
from app.core.metrics import active_scans, cves_found_total, scans_total
from app.workers.celery_app import celery_app

logger = structlog.get_logger(__name__)


@celery_app.task(bind=True, max_retries=2)
def run_scan_task(
    self,
    scan_id: int,
    target_ip: str,
    port_start: int,
    port_end: int,
    banner_grab: bool,
    udp: bool,
) -> None:
    from app.db.session import AsyncSessionLocal
    from app.db.models.scan import ScanStatus
    from app.services.cve_service import enrich_with_cves

    async def _run() -> None:
        async with AsyncSessionLocal() as db:
            from app.repositories.scan_repo import ScanRepository
            repo = ScanRepository(db)

            scan = await repo.get_by_id(scan_id)
            if not scan:
                return

            asset_id        = scan.asset_id
            scan.status     = ScanStatus.RUNNING
            scan.started_at = datetime.now(timezone.utc)
            active_scans.inc()
            await db.commit()

            with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
                out_path = tmp.name

            cmd = [
                "vuln-scanner",
                "-p", f"{port_start}-{port_end}",
                "-o", out_path,
            ]
            if banner_grab:
                cmd.append("-b")
            if udp:
                cmd.append("-U")
            cmd.append(target_ip)

            try:
                subprocess.run(
                    cmd, capture_output=True, timeout=settings.scan_timeout_seconds
                )
                raw_json = Path(out_path).read_text()
                data     = json.loads(raw_json)
                ports    = data.get("ports", [])
                duration = data.get("scan_duration_ms", 0)

                ports = await enrich_with_cves(ports)
                await repo.save_results(scan_id, raw_json, ports, duration)
                active_scans.dec()
                scans_total.labels(status="done").inc()
                for port in ports:
                    for cve in port.get("vulnerabilities", []):
                        sev = (cve.get("severity") or "unknown").upper()
                        cves_found_total.labels(severity=sev).inc()

                scan = await repo.get_by_id(scan_id)
                if scan:
                    scan.finished_at = datetime.now(timezone.utc)
                    await db.commit()

                known_cve_ids = await repo.get_previous_critical_cve_ids(
                    asset_id, scan_id
                )
                await _notify_new_critical(ports, target_ip, known_cve_ids)

            except Exception as exc:
                await repo.update_status(scan_id, ScanStatus.FAILED)
                active_scans.dec()
                scans_total.labels(status="failed").inc()
                raise self.retry(exc=exc)
            finally:
                Path(out_path).unlink(missing_ok=True)

    asyncio.run(_run())


def _smtp_send(msg) -> None:  # runs in thread executor
    from app.core.config import settings
    import smtplib

    with smtplib.SMTP(settings.smtp_host, settings.smtp_port) as s:
        s.starttls()
        if settings.smtp_password:
            s.login(settings.smtp_user, settings.smtp_password)
        s.send_message(msg)


def _is_critical(cve: dict) -> bool:
    sev = cve.get("severity")
    return sev == "CRITICAL" or getattr(sev, "value", None) == "CRITICAL"


def _filter_new_critical_cves(
    ports: list[dict], known_ids: set[str]
) -> list[dict]:
    return [
        cve
        for port in ports
        for cve in port.get("vulnerabilities", [])
        if _is_critical(cve) and cve.get("cve_id") not in known_ids
    ]


async def _notify_new_critical(
    ports: list[dict], target_ip: str, known_cve_ids: set[str]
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

    async with httpx.AsyncClient() as client:
        if settings.discord_webhook_url:
            await client.post(
                settings.discord_webhook_url,
                json={"content": f"**{lines[0]}**\n" + "\n".join(lines[1:])},
            )

    await _send_email_alert(plain_msg, target_ip)


async def _send_email_alert(body: str, target_ip: str) -> None:
    from email.message import EmailMessage

    if not all([settings.smtp_host, settings.smtp_user, settings.alert_email_to]):
        return

    msg = EmailMessage()
    msg["Subject"] = f"[VulnScanner] CRITICAL findings on {target_ip}"
    msg["From"]    = settings.smtp_user
    msg["To"]      = settings.alert_email_to
    msg.set_content(body)

    import asyncio
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, _smtp_send, msg)


@celery_app.task(
    bind=True,
    autoretry_for=(Exception,),
    max_retries=3,
    default_retry_delay=30,
)
def run_scheduled_scans(self) -> int:
    """Fire scans for all active schedules whose next_run_at is due. Returns count triggered."""
    from app.db.session import AsyncSessionLocal
    from app.repositories.schedule_repo import ScheduleRepository
    from app.repositories.scan_repo import ScanRepository

    async def _run() -> int:
        triggered = 0
        async with AsyncSessionLocal() as db:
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
                    sched.udp,
                )
                await scan_repo.attach_task_and_mark_pending(scan.id, task.id)
                await sched_repo.update_next_run(sched.id)
                triggered += 1
        return triggered

    count = asyncio.run(_run())
    if count:
        logger.info("scheduled_scans_triggered", count=count)
    return count


@celery_app.task(
    bind=True,
    autoretry_for=(Exception,),
    max_retries=3,
    default_retry_delay=60,
)
def mark_stale_scans(self) -> int:
    """Mark scans stuck in RUNNING beyond stale_scan_minutes as FAILED."""
    from app.db.session import AsyncSessionLocal
    from app.db.models.scan import Scan, ScanStatus
    from sqlalchemy import select, update

    threshold = datetime.now(timezone.utc) - timedelta(
        minutes=settings.stale_scan_minutes
    )

    async def _run() -> int:
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(Scan.id).where(
                    Scan.status == ScanStatus.RUNNING,
                    Scan.started_at.is_not(None),
                    Scan.started_at < threshold,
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
            logger.info("mark_stale_scans: marked %d scans as FAILED", len(ids))
            return len(ids)

    return asyncio.run(_run())

