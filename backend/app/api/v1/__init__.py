from fastapi import APIRouter
from app.api.v1.endpoints import apikeys, audit, auth, reports, scans, schedules, tags, users

router = APIRouter(prefix="/v1")
router.include_router(auth.router)
router.include_router(users.router)
router.include_router(apikeys.router)
router.include_router(scans.router)
router.include_router(tags.router)
router.include_router(schedules.router)
router.include_router(reports.router)
router.include_router(audit.router)
