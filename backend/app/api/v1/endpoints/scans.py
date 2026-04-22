from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.limiter import limiter
from app.core.security import verify_token
from app.db.session import get_db
from app.repositories.scan_repo import AssetRepository
from app.schemas.scan import (
    AssetCreate,
    AssetResponse,
    RiskSummary,
    ScanCreate,
    ScanDetailResponse,
    ScanResponse,
)
from app.services.scan_service import ScanService

router = APIRouter(prefix="/scans", tags=["scans"])


def _svc(db: AsyncSession = Depends(get_db)) -> ScanService:
    return ScanService(db)


def _asset_repo(db: AsyncSession = Depends(get_db)) -> AssetRepository:
    return AssetRepository(db)


@router.post("/assets", response_model=AssetResponse, status_code=201)
async def create_asset(
    body: AssetCreate,
    repo: AssetRepository = Depends(_asset_repo),
    _: str = Depends(verify_token),
) -> AssetResponse:
    asset = await repo.create(body.subnet, body.label)
    return AssetResponse.model_validate(asset)


@router.get("/assets", response_model=list[AssetResponse])
async def list_assets(
    repo: AssetRepository = Depends(_asset_repo),
    _: str = Depends(verify_token),
) -> list[AssetResponse]:
    assets = await repo.get_all()
    return [AssetResponse.model_validate(a) for a in assets]


@router.get("", response_model=list[ScanResponse])
async def list_scans(
    limit: int = 100,
    offset: int = 0,
    svc: ScanService = Depends(_svc),
    _: str = Depends(verify_token),
) -> list[ScanResponse]:
    scans = await svc.list_scans(limit=limit, offset=offset)
    return [ScanResponse.model_validate(s) for s in scans]


@router.post("/assets/{asset_id}/scan", response_model=ScanResponse, status_code=202)
@limiter.limit("10/minute")
async def trigger_scan(
    request: Request,
    asset_id: int,
    body: ScanCreate,
    svc: ScanService = Depends(_svc),
    _: str = Depends(verify_token),
) -> ScanResponse:
    scan_id = await svc.trigger_scan(
        asset_id=asset_id,
        target_ip=str(body.target_ip),
        port_start=body.port_start,
        port_end=body.port_end,
        banner_grab=body.banner_grab,
        udp=body.udp,
    )
    scan = await svc.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=500, detail="Scan not created")
    return ScanResponse.model_validate(scan)


@router.get("/dashboard/risk", response_model=RiskSummary)
async def risk_summary(
    svc: ScanService = Depends(_svc),
    _: str = Depends(verify_token),
) -> RiskSummary:
    data = await svc.get_risk_summary()
    return RiskSummary(**data)


@router.get("/{scan_id}", response_model=ScanDetailResponse)
async def get_scan(
    scan_id: int,
    svc: ScanService = Depends(_svc),
    _: str = Depends(verify_token),
) -> ScanDetailResponse:
    scan = await svc.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return ScanDetailResponse.model_validate(scan)
