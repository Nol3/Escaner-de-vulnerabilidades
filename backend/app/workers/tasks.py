from __future__ import annotations

import asyncio
import json
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from app.workers.celery_app import celery_app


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
    from app.db.models.scan import ScanStatus, PortResult, Vulnerability
    from app.services.cve_service import enrich_with_cves

    async def _run() -> None:
        async with AsyncSessionLocal() as db:
            from app.repositories.scan_repo import ScanRepository
            repo = ScanRepository(db)

            scan = await repo.get_by_id(scan_id)
            if not scan:
                return

            scan.status     = ScanStatus.RUNNING
            scan.started_at = datetime.now(timezone.utc)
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
                proc = subprocess.run(
                    cmd, capture_output=True, timeout=300
                )
                raw_json = Path(out_path).read_text()
                data     = json.loads(raw_json)
                ports    = data.get("ports", [])
                duration = data.get("scan_duration_ms", 0)

                ports = await enrich_with_cves(ports)
                await repo.save_results(scan_id, raw_json, ports, duration)

                scan = await repo.get_by_id(scan_id)
                if scan:
                    scan.finished_at = datetime.now(timezone.utc)
                    await db.commit()

                await _notify_critical(ports, target_ip)

            except Exception as exc:
                await repo.update_status(scan_id, ScanStatus.FAILED)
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


async def _notify_critical(ports: list[dict], target_ip: str) -> None:
    from app.core.config import settings
    import httpx

    critical_cves = [
        cve
        for port in ports
        for cve in port.get("vulnerabilities", [])
        if getattr(cve.get("severity"), "value", cve.get("severity")) == "CRITICAL"
    ]
    if not critical_cves:
        return

    lines = [f"CRITICAL vulnerabilities found on {target_ip}"]
    for cve in critical_cves[:5]:
        lines.append(
            f"• {cve['cve_id']} (CVSS {cve['cvss_score']}): {cve['description'][:100]}"
        )
    plain_msg = "\n".join(lines)

    async with httpx.AsyncClient() as client:
        if settings.discord_webhook_url:
            await client.post(
                settings.discord_webhook_url,
                json={"content": f"**{lines[0]}**\n" + "\n".join(lines[1:])},
            )

    await _send_email_alert(plain_msg, target_ip)


async def _send_email_alert(body: str, target_ip: str) -> None:
    from app.core.config import settings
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
