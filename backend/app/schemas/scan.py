from __future__ import annotations

from datetime import datetime
from pydantic import BaseModel, IPvAnyAddress


class AssetCreate(BaseModel):
    subnet: str
    label: str = ""


class AssetResponse(BaseModel):
    id: int
    subnet: str
    label: str
    created_at: datetime

    model_config = {"from_attributes": True}


class ScanCreate(BaseModel):
    target_ip: IPvAnyAddress
    port_start: int = 1
    port_end: int = 1024
    banner_grab: bool = True
    udp: bool = False


class ScanResponse(BaseModel):
    id: int
    asset_id: int
    target_ip: str
    status: str
    started_at: datetime | None
    finished_at: datetime | None
    duration_ms: int
    celery_task_id: str

    model_config = {"from_attributes": True}


class VulnerabilityResponse(BaseModel):
    id: int
    cve_id: str
    description: str
    severity: str
    cvss_score: float
    published_date: str

    model_config = {"from_attributes": True}


class PortResultResponse(BaseModel):
    id: int
    port: int
    state: str
    service: str
    version: str
    banner: str
    vulnerabilities: list[VulnerabilityResponse] = []

    model_config = {"from_attributes": True}


class ScanDetailResponse(ScanResponse):
    ports: list[PortResultResponse] = []


class RiskSummary(BaseModel):
    total_assets: int
    total_scans: int
    open_ports: int
    critical: int
    high: int
    medium: int
    low: int
