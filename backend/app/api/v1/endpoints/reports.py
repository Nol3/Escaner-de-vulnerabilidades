from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AnyUser, CurrentUser
from app.db.models.scan import Scan
from app.db.session import get_db
from app.repositories.scan_repo import ScanRepository
from app.services.report_service import generate_csv, generate_pdf

router = APIRouter(prefix="/reports", tags=["reports"])


async def _get_done_scan(scan_id: int, db: AsyncSession) -> Scan:
    scan = await ScanRepository(db).get_by_id(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.status.value != "done":
        raise HTTPException(status_code=409, detail="Scan not finished yet")
    return scan


@router.get("/{scan_id}/pdf")
async def download_pdf_report(
    scan_id: int,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = AnyUser,
) -> Response:
    scan = await _get_done_scan(scan_id, db)
    pdf = await asyncio.to_thread(generate_pdf, scan)
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="scan-{scan_id}.pdf"'},
    )


@router.get("/{scan_id}/csv")
async def download_csv_report(
    scan_id: int,
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = AnyUser,
) -> Response:
    scan = await _get_done_scan(scan_id, db)
    return Response(
        content=generate_csv(scan),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="scan-{scan_id}.csv"'},
    )


@router.get("/{scan_id}")
async def download_report(
    scan_id: int,
    format: str = "pdf",
    db: AsyncSession = Depends(get_db),
    _: CurrentUser = AnyUser,
) -> Response:
    if format not in ("pdf", "csv"):
        raise HTTPException(status_code=400, detail="format must be 'pdf' or 'csv'")
    scan = await _get_done_scan(scan_id, db)
    if format == "csv":
        return Response(
            content=generate_csv(scan),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="scan-{scan_id}.csv"'},
        )
    pdf = await asyncio.to_thread(generate_pdf, scan)
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="scan-{scan_id}.pdf"'},
    )
