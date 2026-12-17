from __future__ import annotations

import csv
import io
from typing import Any

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Request, UploadFile
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    AnyUser,
    CurrentUser,
    OperatorOrAdmin,
)
from app.core.limiter import limiter
from app.db.session import get_db
from app.domain.target_policy import TargetNotAllowed, validate_target
from app.repositories.audit_repo import AuditRepository
from app.repositories.scan_repo import AssetRepository
from app.repositories.tag_repo import TagRepository
from app.schemas.response import APIResponse, ResponseMeta, ok
from app.schemas.scan import (
    AssetCreate,
    AssetResponse,
    BulkImportError,
    BulkImportResult,
    DashboardStats,
    DiffVuln,
    DiscoverResult,
    RiskSummary,
    ScanCreate,
    ScanDetailResponse,
    ScanDiff,
    ScanResponse,
)
from app.services.scan_service import ScanService

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/scans", tags=["scans"])


def _svc(db: AsyncSession = Depends(get_db)) -> ScanService:
    return ScanService(db)


def _asset_repo(db: AsyncSession = Depends(get_db)) -> AssetRepository:
    return AssetRepository(db)


def _asset_row_to_response(
    row: tuple[Any, ...], tags_map: dict[int, list[str]] | None = None
) -> AssetResponse:
    a, last_scan, status, vuln_count = row
    return AssetResponse(
        id=a.id,
        subnet=a.subnet,
        label=a.label,
        created_at=a.created_at,
        last_scanned_at=last_scan,
        latest_scan_status=status.value if status else None,
        vulnerability_count=vuln_count,
        tags=tags_map.get(a.id, []) if tags_map else [],
    )


def _parse_csv_rows(content: str) -> tuple[list[dict[str, Any]], str | None]:
    reader = csv.DictReader(io.StringIO(content))
    if not reader.fieldnames or "subnet" not in reader.fieldnames:
        return [], "CSV must have a 'subnet' column header"
    rows: list[dict[str, Any]] = []
    for i, row in enumerate(reader, start=2):
        subnet = (row.get("subnet") or "").strip()
        if subnet:
            rows.append(
                {
                    "row": i,
                    "subnet": subnet,
                    "label": (row.get("label") or "").strip(),
                }
            )
    return rows, None


@router.post("/assets/bulk", response_model=APIResponse[BulkImportResult])
async def bulk_import_assets(
    file: UploadFile,
    repo: AssetRepository = Depends(_asset_repo),
    current: CurrentUser = OperatorOrAdmin,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[BulkImportResult]:
    if file.size and file.size > 1_048_576:  # 1 MB
        raise HTTPException(status_code=413, detail="CSV file too large (max 1 MB)")
    content = (await file.read()).decode("utf-8", errors="replace")
    rows, parse_error = _parse_csv_rows(content)
    if parse_error:
        raise HTTPException(status_code=422, detail=parse_error)

    created: list[AssetResponse] = []
    errors: list[BulkImportError] = []

    for item in rows:
        try:
            try:
                asset_in = AssetCreate(subnet=item["subnet"], label=item["label"] or None)
            except Exception as exc:
                errors.append(
                    BulkImportError(
                        row=item["row"],
                        subnet=item["subnet"][:50],
                        error=f"Invalid row: {exc}",
                    )
                )
                continue
            asset = await repo.create(asset_in.subnet, asset_in.label)
            await AuditRepository(db).log(
                current.username,
                "create_asset",
                "asset",
                asset.id,
                asset_in.subnet,
            )
            created.append(AssetResponse.model_validate(asset))
        except IntegrityError:
            await db.rollback()
            errors.append(
                BulkImportError(
                    row=item["row"], subnet=item["subnet"], error="Subnet already exists"
                )
            )
        except Exception:
            await db.rollback()
            logger.exception("bulk_import_row_failed", row=item["row"])
            errors.append(
                BulkImportError(
                    row=item["row"],
                    subnet=item["subnet"],
                    error="Could not create asset",
                )
            )

    return ok(BulkImportResult(created=created, errors=errors, total_rows=len(rows)))


@router.post("/assets", response_model=APIResponse[AssetResponse], status_code=201)
async def create_asset(
    body: AssetCreate,
    repo: AssetRepository = Depends(_asset_repo),
    current: CurrentUser = OperatorOrAdmin,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[AssetResponse]:
    try:
        asset = await repo.create(body.subnet, body.label)
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=409, detail="Asset subnet already exists")
    await AuditRepository(db).log(
        current.username, "create_asset", "asset", asset.id, body.subnet
    )
    return ok(AssetResponse.model_validate(asset))


@router.post("/assets/discover", response_model=APIResponse[DiscoverResult])
async def discover_assets(
    network: str = Query(min_length=1, max_length=50),
    repo: AssetRepository = Depends(_asset_repo),
    current: CurrentUser = OperatorOrAdmin,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[DiscoverResult]:
    from app.services.discover_service import discover_hosts

    try:
        live_ips = await discover_hosts(network)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    created: list[AssetResponse] = []
    existing: list[AssetResponse] = []

    for ip in live_ips:
        ex = await repo.get_by_subnet(ip)
        if ex:
            existing.append(AssetResponse.model_validate(ex))
        else:
            asset = await repo.create(subnet=ip, label="")
            await AuditRepository(db).log(
                current.username, "discover_asset", "asset", asset.id, ip
            )
            created.append(AssetResponse.model_validate(asset))

    return ok(
        DiscoverResult(created=created, existing=existing, total_discovered=len(live_ips))
    )


@router.get("/assets", response_model=APIResponse[list[AssetResponse]])
async def list_assets(
    q: str | None = Query(default=None, max_length=50),
    label: str | None = Query(default=None, max_length=128),
    tags: str | None = Query(default=None, max_length=500),
    repo: AssetRepository = Depends(_asset_repo),
    _: CurrentUser = AnyUser,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[list[AssetResponse]]:
    tag_list = [t.strip() for t in tags.split(",") if t.strip()] if tags else None
    tag_repo = TagRepository(db)
    allowed_ids: set[int] | None = None
    if tag_list:
        allowed_ids = await tag_repo.get_asset_ids_by_tags(tag_list)
    rows = await repo.get_all_with_meta(q=q, label=label, allowed_ids=allowed_ids)
    asset_ids = [r[0].id for r in rows]
    tags_map = await tag_repo.get_tags_by_assets(asset_ids)
    return ok([_asset_row_to_response(r, tags_map) for r in rows])


@router.get("", response_model=APIResponse[list[ScanResponse]])
async def list_scans(
    limit: int = Query(default=50, ge=1, le=200),
    cursor: int | None = Query(default=None, ge=1),
    status: str | None = Query(default=None, max_length=16),
    target_ip: str | None = Query(default=None, max_length=50),
    svc: ScanService = Depends(_svc),
    _: CurrentUser = AnyUser,
) -> APIResponse[list[ScanResponse]]:
    try:
        scans, next_cursor = await svc.list_scans(
            limit=limit, cursor=cursor, status=status, target_ip=target_ip
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return APIResponse(
        data=[ScanResponse.model_validate(s) for s in scans],
        meta=ResponseMeta(next_cursor=next_cursor),
    )


@router.post(
    "/assets/{asset_id}/scan",
    response_model=APIResponse[ScanResponse],
    status_code=202,
)
@limiter.limit("10/minute")
async def trigger_scan(
    request: Request,
    asset_id: int,
    body: ScanCreate,
    svc: ScanService = Depends(_svc),
    repo: AssetRepository = Depends(_asset_repo),
    current: CurrentUser = OperatorOrAdmin,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[ScanResponse]:
    asset = await repo.get_by_id(asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    try:
        target = validate_target(asset.subnet, str(body.target_ip))
    except TargetNotAllowed as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    scan_id = await svc.trigger_scan(
        asset_id=asset_id,
        target_ip=str(target),
        port_start=body.port_start,
        port_end=body.port_end,
        banner_grab=body.banner_grab,
        udp=False,
    )
    scan = await svc.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=500, detail="Scan not created")
    await AuditRepository(db).log(
        current.username, "trigger_scan", "scan", scan_id, str(target)
    )
    return ok(ScanResponse.model_validate(scan))


@router.get("/{scan_id_a}/diff/{scan_id_b}", response_model=APIResponse[ScanDiff])
async def scan_diff(
    scan_id_a: int,
    scan_id_b: int,
    _: CurrentUser = AnyUser,
    db: AsyncSession = Depends(get_db),
) -> APIResponse[ScanDiff]:
    from app.repositories.scan_repo import ScanRepository

    scan_repo = ScanRepository(db)
    scan_a, scan_b = await scan_repo.get_scan_pair(scan_id_a, scan_id_b)
    if not scan_a or not scan_b:
        raise HTTPException(status_code=404, detail="One or both scans not found")
    if scan_a.status != "done" or scan_b.status != "done":
        raise HTTPException(status_code=409, detail="Both scans must be done")

    def _vuln_map(scan: Any) -> dict[str, tuple[str, float, int, str]]:
        m: dict[str, tuple[str, float, int, str]] = {}
        for port in scan.ports:
            for v in port.vulnerabilities:
                m[v.cve_id] = (v.severity.value, v.cvss_score, port.port, port.service)
        return m

    map_a, map_b = _vuln_map(scan_a), _vuln_map(scan_b)
    ids_a, ids_b = set(map_a), set(map_b)

    new_vulns = [
        DiffVuln(
            cve_id=cid,
            severity=map_b[cid][0],
            cvss_score=map_b[cid][1],
            port=map_b[cid][2],
            service=map_b[cid][3],
        )
        for cid in sorted(ids_b - ids_a)
    ]
    resolved = [
        DiffVuln(
            cve_id=cid,
            severity=map_a[cid][0],
            cvss_score=map_a[cid][1],
            port=map_a[cid][2],
            service=map_a[cid][3],
        )
        for cid in sorted(ids_a - ids_b)
    ]
    ports_a = {p.port for p in scan_a.ports if p.state == "open"}
    ports_b = {p.port for p in scan_b.ports if p.state == "open"}

    return ok(
        ScanDiff(
            scan_id_a=scan_id_a,
            scan_id_b=scan_id_b,
            new_vulnerabilities=new_vulns,
            resolved_vulnerabilities=resolved,
            new_open_ports=sorted(ports_b - ports_a),
            closed_ports=sorted(ports_a - ports_b),
        )
    )


@router.get("/dashboard/stats", response_model=APIResponse[DashboardStats])
async def dashboard_stats(
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = AnyUser,
) -> APIResponse[DashboardStats]:
    from app.repositories.scan_repo import ScanRepository

    data = await ScanRepository(db).get_dashboard_stats()
    return ok(
        DashboardStats(
            total_assets=data["total_assets"],
            total_scans=data["total_scans"],
            scans_by_status=data["scans_by_status"],
            vulnerabilities_by_severity=data["vulnerabilities_by_severity"],
            recent_scan_ids=data["recent_scan_ids"],
        )
    )


@router.get("/dashboard/risk", response_model=APIResponse[RiskSummary])
async def risk_summary(
    svc: ScanService = Depends(_svc),
    _: CurrentUser = AnyUser,
) -> APIResponse[RiskSummary]:
    data = await svc.get_risk_summary()
    return ok(RiskSummary(**data))


@router.get("/{scan_id}", response_model=APIResponse[ScanDetailResponse])
async def get_scan(
    scan_id: int,
    svc: ScanService = Depends(_svc),
    _: CurrentUser = AnyUser,
) -> APIResponse[ScanDetailResponse]:
    scan = await svc.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return ok(ScanDetailResponse.model_validate(scan))


@router.delete("/{scan_id}", status_code=204)
async def cancel_scan(
    scan_id: int,
    svc: ScanService = Depends(_svc),
    _: CurrentUser = OperatorOrAdmin,
) -> None:
    scan = await svc.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    cancelled = await svc.cancel_scan(scan_id)
    if not cancelled:
        raise HTTPException(status_code=409, detail="Scan is not in a cancellable state")


@router.get("/assets/{asset_id}", response_model=APIResponse[AssetResponse])
async def get_asset(
    asset_id: int,
    repo: AssetRepository = Depends(_asset_repo),
    _: CurrentUser = AnyUser,
) -> APIResponse[AssetResponse]:
    row = await repo.get_by_id_with_meta(asset_id)
    if not row:
        raise HTTPException(status_code=404, detail="Asset not found")
    return ok(_asset_row_to_response(row))


@router.delete("/assets/{asset_id}", status_code=204)
async def delete_asset(
    asset_id: int,
    repo: AssetRepository = Depends(_asset_repo),
    _: CurrentUser = OperatorOrAdmin,
) -> None:
    deleted = await repo.soft_delete(asset_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Asset not found")


@router.get("/assets/{asset_id}/scans", response_model=APIResponse[list[ScanResponse]])
async def list_asset_scans(
    asset_id: int,
    svc: ScanService = Depends(_svc),
    repo: AssetRepository = Depends(_asset_repo),
    _: CurrentUser = AnyUser,
) -> APIResponse[list[ScanResponse]]:
    asset = await repo.get_by_id(asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    scans = await svc.list_scans_by_asset(asset_id)
    return ok([ScanResponse.model_validate(s) for s in scans])
