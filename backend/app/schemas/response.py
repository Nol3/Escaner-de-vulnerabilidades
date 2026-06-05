from __future__ import annotations

from datetime import datetime, timezone
from typing import Generic, TypeVar

from pydantic import BaseModel, Field

T = TypeVar("T")


class ResponseMeta(BaseModel):
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    next_cursor: int | None = None


class APIResponse(BaseModel, Generic[T]):
    data: T
    error: str | None = None
    meta: ResponseMeta = Field(default_factory=ResponseMeta)


def ok(data: T) -> APIResponse[T]:
    return APIResponse(data=data)
