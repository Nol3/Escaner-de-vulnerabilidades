from fastapi import APIRouter
from app.api.v1.endpoints import scans, reports

router = APIRouter(prefix="/v1")
router.include_router(scans.router)
router.include_router(reports.router)
