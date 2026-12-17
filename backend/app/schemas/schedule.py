from __future__ import annotations

from datetime import datetime
from ipaddress import ip_address

from pydantic import BaseModel, Field, field_validator, model_validator

from app.schemas.scan import ScanCreate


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
    def target_ip_valid(cls, v: str) -> str:
        try:
            parsed = ip_address(v.strip())
        except ValueError as exc:
            raise ValueError("target_ip must be a valid IP address") from exc
        ScanCreate.validate_target_shape(parsed)
        return str(parsed)

    @field_validator("first_run_at")
    @classmethod
    def first_run_tz_aware(cls, v: datetime | None) -> datetime | None:
        if v is not None and v.tzinfo is None:
            raise ValueError("first_run_at must include a timezone")
        return v

    @model_validator(mode="after")
    def validate_options(self) -> "ScheduleCreate":
        if self.port_start > self.port_end:
            raise ValueError("port_start must be <= port_end")
        if self.udp:
            raise ValueError("UDP scanning is not supported")
        return self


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
