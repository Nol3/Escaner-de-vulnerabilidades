from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import verify_token
from app.db.session import get_db
from app.repositories.scan_repo import ScanRepository
from app.services.report_service import generate_pdf

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("/{scan_id}/pdf")
async def download_report(
    scan_id: int,
    db: AsyncSession = Depends(get_db),
    _: str = Depends(verify_token),
) -> Response:
    repo = ScanRepository(db)
    scan = await repo.get_by_id(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.status.value != "done":
        raise HTTPException(status_code=409, detail="Scan not finished yet")

    pdf_bytes = generate_pdf(scan)

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="scan-{scan_id}.pdf"'
        },
    )
