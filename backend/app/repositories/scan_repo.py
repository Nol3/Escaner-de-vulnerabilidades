from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.db.models.scan import Asset, PortResult, Scan, ScanStatus, Severity, Vulnerability


class AssetRepository:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def create(self, subnet: str, label: str | None = None) -> Asset:
        asset = Asset(subnet=subnet, label=label or "")
        self._db.add(asset)
        await self._db.commit()
        await self._db.refresh(asset)
        return asset

    async def get_all(self) -> list[Asset]:
        result = await self._db.execute(
            select(Asset).where(Asset.is_deleted == False)  # noqa: E712
        )
        return list(result.scalars().all())

    async def get_by_id(self, asset_id: int) -> Asset | None:
        result = await self._db.execute(
            select(Asset).where(Asset.id == asset_id, Asset.is_deleted == False)  # noqa: E712
        )
        return result.scalar_one_or_none()

    async def get_by_subnet(self, subnet: str) -> Asset | None:
        result = await self._db.execute(
            select(Asset).where(Asset.subnet == subnet, Asset.is_deleted == False)  # noqa: E712
        )
        return result.scalar_one_or_none()

    async def soft_delete(self, asset_id: int) -> bool:
        asset = await self.get_by_id(asset_id)
        if asset is None:
            return False
        asset.is_deleted = True
        asset.deleted_at = datetime.now(timezone.utc)
        await self._db.commit()
        return True

    def _meta_query(self, asset_filter: int | None = None) -> Any:
        """Return a select() with asset + last_scanned_at, status, vuln_count columns."""
        latest_sq = (
            select(Scan.asset_id, func.max(Scan.id).label("max_id"))
            .group_by(Scan.asset_id)
            .subquery()
        )
        vuln_sq = (
            select(PortResult.scan_id, func.count(Vulnerability.id).label("cnt"))
            .join(Vulnerability, Vulnerability.port_result_id == PortResult.id)
            .group_by(PortResult.scan_id)
            .subquery()
        )
        q = (
            select(
                Asset,
                Scan.started_at,
                Scan.status,
                func.coalesce(vuln_sq.c.cnt, 0),
            )
            .outerjoin(latest_sq, Asset.id == latest_sq.c.asset_id)
            .outerjoin(Scan, Scan.id == latest_sq.c.max_id)
            .outerjoin(vuln_sq, vuln_sq.c.scan_id == Scan.id)
        )
        q = q.where(Asset.is_deleted == False)  # noqa: E712
        if asset_filter is not None:
            q = q.where(Asset.id == asset_filter)
        return q.order_by(Asset.id)

    async def get_all_with_meta(
        self,
        q: str | None = None,
        label: str | None = None,
        allowed_ids: set[int] | None = None,
    ) -> list[tuple[Asset, object, object, int]]:
        base = self._meta_query()
        if q:
            base = base.where(Asset.subnet.ilike(f"%{q}%"))
        if label:
            base = base.where(Asset.label.ilike(f"%{label}%"))
        if allowed_ids is not None:
            base = base.where(Asset.id.in_(allowed_ids))
        rows = await self._db.execute(base)
        return [(row[0], row[1], row[2], int(row[3])) for row in rows.all()]

    async def get_by_id_with_meta(
        self, asset_id: int
    ) -> tuple[Asset, object, object, int] | None:
        result = await self._db.execute(self._meta_query(asset_filter=asset_id))
        row = result.one_or_none()
        if row is None:
            return None
        return (row[0], row[1], row[2], int(row[3]))


class ScanRepository:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def create(self, asset_id: int, target_ip: str) -> Scan:
        scan = Scan(asset_id=asset_id, target_ip=target_ip)
        self._db.add(scan)
        await self._db.commit()
        await self._db.refresh(scan)
        return scan

    async def get_all(
        self,
        limit: int = 50,
        cursor: int | None = None,
        status: str | None = None,
        target_ip: str | None = None,
    ) -> tuple[list[Scan], int | None]:
        stmt = select(Scan).order_by(Scan.id.desc())
        if cursor is not None:
            stmt = stmt.where(Scan.id < cursor)
        if status:
            try:
                status_enum = ScanStatus[status.upper()]
            except KeyError as exc:
                raise ValueError(
                    f"Invalid status {status!r}. Use one of: "
                    "pending, running, done, failed"
                ) from exc
            stmt = stmt.where(Scan.status == status_enum)
        if target_ip:
            stmt = stmt.where(Scan.target_ip.ilike(f"%{target_ip}%"))
        stmt = stmt.limit(limit + 1)
        result = await self._db.execute(stmt)
        scans = list(result.scalars().all())
        next_cursor = scans[limit].id if len(scans) > limit else None
        return scans[:limit], next_cursor

    async def get_by_asset(self, asset_id: int, limit: int = 100) -> list[Scan]:
        result = await self._db.execute(
            select(Scan)
            .where(Scan.asset_id == asset_id)
            .order_by(Scan.id.desc())
            .limit(limit)
        )
        return list(result.scalars().all())

    async def get_by_id(self, scan_id: int) -> Scan | None:
        result = await self._db.execute(
            select(Scan)
            .options(
                selectinload(Scan.asset),
                selectinload(Scan.ports).selectinload(PortResult.vulnerabilities),
            )
            .where(Scan.id == scan_id)
        )
        return result.scalar_one_or_none()

    async def cancel_atomic(self, scan_id: int) -> str | None:
        """SELECT FOR UPDATE: check cancellable, mark FAILED. Returns task_id or None."""
        result = await self._db.execute(
            select(Scan).where(Scan.id == scan_id).with_for_update()
        )
        scan = result.scalar_one_or_none()
        if scan is None or scan.status not in (ScanStatus.PENDING, ScanStatus.RUNNING):
            return None
        task_id = scan.celery_task_id
        scan.status = ScanStatus.FAILED
        scan.finished_at = datetime.now(timezone.utc)
        await self._db.commit()
        return task_id or ""

    async def update_status(self, scan_id: int, status: ScanStatus) -> None:
        scan = await self._db.get(Scan, scan_id)
        if scan:
            scan.status = status
            await self._db.commit()

    async def attach_task_and_mark_pending(
        self, scan_id: int, task_id: str
    ) -> None:
        """Atomic update: set celery_task_id + status=PENDING in single transaction."""
        scan = await self._db.get(Scan, scan_id)
        if scan:
            scan.celery_task_id = task_id
            scan.status = ScanStatus.PENDING
            await self._db.commit()

    async def update_status_and_task_id(
        self, scan_id: int, status: ScanStatus, task_id: str
    ) -> None:
        """Atomic update: set status + celery_task_id in single transaction."""
        scan = await self._db.get(Scan, scan_id)
        if scan:
            scan.status = status
            scan.celery_task_id = task_id
            await self._db.commit()

    async def save_results(
        self,
        scan_id: int,
        raw_json: str,
        ports: list[dict[str, Any]],
        duration_ms: int,
    ) -> None:
        scan = await self._db.get(Scan, scan_id)
        if not scan:
            return
        scan.raw_json    = raw_json
        scan.duration_ms = duration_ms
        scan.status      = ScanStatus.DONE

        # Idempotent: a retried task must replace, not duplicate, prior rows.
        old_ports = select(PortResult.id).where(PortResult.scan_id == scan_id)
        await self._db.execute(
            delete(Vulnerability).where(Vulnerability.port_result_id.in_(old_ports))
        )
        await self._db.execute(delete(PortResult).where(PortResult.scan_id == scan_id))

        for p in ports:
            port_result = PortResult(
                scan_id = scan_id,
                port    = p["port"],
                state   = p["state"],
                service = p.get("service", ""),
                version = p.get("version", ""),
                banner  = p.get("banner", ""),
            )
            self._db.add(port_result)
            await self._db.flush()  # obtain port_result.id before inserting children

            for vuln_data in p.get("vulnerabilities", []):
                sev = vuln_data.get("severity")
                if isinstance(sev, Severity):
                    severity = sev
                elif isinstance(sev, str):
                    try:
                        severity = Severity(sev.upper())
                    except ValueError:
                        severity = Severity.NONE
                else:
                    severity = Severity.NONE
                self._db.add(Vulnerability(
                    port_result_id = port_result.id,
                    cve_id         = vuln_data.get("cve_id", ""),
                    description    = vuln_data.get("description", ""),
                    severity       = severity,
                    cvss_score     = vuln_data.get("cvss_score", 0.0),
                    published_date = vuln_data.get("published_date", ""),
                    epss_score     = vuln_data.get("epss_score"),
                    is_kev         = bool(vuln_data.get("is_kev", False)),
                    matched_by     = vuln_data.get("matched_by", "keyword"),
                    confidence     = float(vuln_data.get("confidence", 0.5)),
                    priority       = int(vuln_data.get("priority", 0)),
                ))

        await self._db.commit()

    async def get_scan_pair(
        self, scan_id_a: int, scan_id_b: int
    ) -> tuple[Scan | None, Scan | None]:
        return (
            await self.get_by_id(scan_id_a),
            await self.get_by_id(scan_id_b),
        )

    async def get_previous_critical_cve_ids(
        self, asset_id: int, exclude_scan_id: int
    ) -> set[str]:
        prev_id = (
            await self._db.execute(
                select(Scan.id)
                .where(
                    Scan.asset_id == asset_id,
                    Scan.id != exclude_scan_id,
                    Scan.status == ScanStatus.DONE,
                )
                .order_by(Scan.id.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        if prev_id is None:
            return set()
        rows = await self._db.execute(
            select(Vulnerability.cve_id)
            .join(PortResult, Vulnerability.port_result_id == PortResult.id)
            .where(
                PortResult.scan_id == prev_id,
                Vulnerability.severity == Severity.CRITICAL,
            )
        )
        return {row[0] for row in rows.all()}

    async def get_dashboard_stats(self) -> dict[str, Any]:
        from app.db.models.scan import Severity as _Sev

        counts: dict[str, int] = {}
        for status_val in ["PENDING", "RUNNING", "DONE", "FAILED"]:
            r = await self._db.execute(
                select(func.count()).where(Scan.status == ScanStatus[status_val])
            )
            counts[status_val.lower()] = r.scalar_one()

        sev_counts: dict[str, int] = {}
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            r = await self._db.execute(
                select(func.count()).where(Vulnerability.severity == _Sev[sev])
            )
            sev_counts[sev.lower()] = r.scalar_one()

        total_assets = (await self._db.execute(
            select(func.count()).select_from(Asset).where(Asset.is_deleted == False)  # noqa: E712
        )).scalar_one()

        recent_scans = (await self._db.execute(
            select(Scan).order_by(Scan.id.desc()).limit(5)
        )).scalars().all()

        return {
            "total_assets": total_assets,
            "total_scans": sum(counts.values()),
            "scans_by_status": counts,
            "vulnerabilities_by_severity": sev_counts,
            "recent_scan_ids": [s.id for s in recent_scans],
        }

    async def risk_summary(self) -> dict[str, Any]:
        from app.db.models.scan import Severity

        open_ports = (
            await self._db.execute(
                select(func.count()).where(PortResult.state == "open")
            )
        ).scalar_one()

        vuln_counts: dict[str, int] = {}
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            count = (
                await self._db.execute(
                    select(func.count()).where(
                        Vulnerability.severity == Severity[sev]
                    )
                )
            ).scalar_one()
            vuln_counts[sev.lower()] = count

        total_assets = (
            await self._db.execute(select(func.count()).select_from(Asset))
        ).scalar_one()
        total_scans = (
            await self._db.execute(select(func.count()).select_from(Scan))
        ).scalar_one()

        return {
            "total_assets": total_assets,
            "total_scans":  total_scans,
            "open_ports":   open_ports,
            **vuln_counts,
        }
