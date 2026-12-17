from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AdminOnly, CurrentUser
from app.db.session import get_db
from app.repositories.audit_repo import AuditRepository
from app.schemas.response import APIResponse, ok

router = APIRouter(prefix="/audit", tags=["audit"])


class AuditLogResponse(BaseModel):
    id: int
    user: str
    action: str
    resource: str
    resource_id: str | None
    detail: str
    created_at: datetime

    model_config = {"from_attributes": True}


def _repo(db: AsyncSession = Depends(get_db)) -> AuditRepository:
    return AuditRepository(db)


@router.get("", response_model=APIResponse[list[AuditLogResponse]])
async def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    repo: AuditRepository = Depends(_repo),
    _: CurrentUser = AdminOnly,
) -> APIResponse[list[AuditLogResponse]]:
    logs = await repo.get_recent(limit=limit)
    return ok([AuditLogResponse.model_validate(e) for e in logs])


@router.get(
    "/{resource}/{resource_id}",
    response_model=APIResponse[list[AuditLogResponse]],
)
async def list_audit_by_resource(
    resource: str,
    resource_id: str,
    limit: int = Query(default=50, ge=1, le=500),
    repo: AuditRepository = Depends(_repo),
    _: CurrentUser = AdminOnly,
) -> APIResponse[list[AuditLogResponse]]:
    logs = await repo.get_by_resource(resource, resource_id, limit=limit)
    return ok([AuditLogResponse.model_validate(e) for e in logs])
