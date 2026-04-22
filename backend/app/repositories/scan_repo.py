from __future__ import annotations

from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.db.models.scan import Asset, PortResult, Scan, ScanStatus, Vulnerability


class AssetRepository:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def create(self, subnet: str, label: str = "") -> Asset:
        asset = Asset(subnet=subnet, label=label)
        self._db.add(asset)
        await self._db.commit()
        await self._db.refresh(asset)
        return asset

    async def get_all(self) -> list[Asset]:
        result = await self._db.execute(select(Asset))
        return list(result.scalars().all())

    async def get_by_id(self, asset_id: int) -> Asset | None:
        return await self._db.get(Asset, asset_id)


class ScanRepository:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def create(self, asset_id: int, target_ip: str) -> Scan:
        scan = Scan(asset_id=asset_id, target_ip=target_ip)
        self._db.add(scan)
        await self._db.commit()
        await self._db.refresh(scan)
        return scan

    async def get_all(self, limit: int = 100, offset: int = 0) -> list[Scan]:
        result = await self._db.execute(
            select(Scan).order_by(Scan.id.desc()).limit(limit).offset(offset)
        )
        return list(result.scalars().all())

    async def get_by_id(self, scan_id: int) -> Scan | None:
        result = await self._db.execute(
            select(Scan)
            .options(selectinload(Scan.ports).selectinload(PortResult.vulnerabilities))
            .where(Scan.id == scan_id)
        )
        return result.scalar_one_or_none()

    async def update_status(self, scan_id: int, status: ScanStatus) -> None:
        scan = await self._db.get(Scan, scan_id)
        if scan:
            scan.status = status
            await self._db.commit()

    async def save_results(
        self,
        scan_id: int,
        raw_json: str,
        ports: list[dict],
        duration_ms: int,
    ) -> None:
        scan = await self._db.get(Scan, scan_id)
        if not scan:
            return
        scan.raw_json    = raw_json
        scan.duration_ms = duration_ms
        scan.status      = ScanStatus.DONE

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
                if hasattr(sev, "value"):
                    sev = sev  # already Severity enum
                else:
                    from app.db.models.scan import Severity as _Sev
                    sev = _Sev(sev) if isinstance(sev, str) else _Sev.NONE
                self._db.add(Vulnerability(
                    port_result_id = port_result.id,
                    cve_id         = vuln_data.get("cve_id", ""),
                    description    = vuln_data.get("description", ""),
                    severity       = sev,
                    cvss_score     = vuln_data.get("cvss_score", 0.0),
                    published_date = vuln_data.get("published_date", ""),
                ))

        await self._db.commit()

    async def risk_summary(self) -> dict:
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
