from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field, field_validator


class ScheduleCreate(BaseModel):
    asset_id: int
    target_ip: str
    interval_hours: int = Field(ge=1, le=8760)  # 1h to 1 year
    port_start: int = Field(default=1, ge=1, le=65535)
    port_end: int = Field(default=1024, ge=1, le=65535)
    banner_grab: bool = True
    udp: bool = False
    first_run_at: datetime | None = None

    @field_validator("target_ip")
    @classmethod
    def target_ip_not_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("target_ip cannot be empty")
        return v.strip()


class ScheduleResponse(BaseModel):
    id: int
    asset_id: int
    target_ip: str
    interval_hours: int
    port_start: int
    port_end: int
    banner_grab: bool
    udp: bool
    next_run_at: datetime
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}
