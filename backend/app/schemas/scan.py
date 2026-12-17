from __future__ import annotations

from datetime import datetime
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network

from pydantic import (
    BaseModel,
    Field,
    IPvAnyAddress,
    computed_field,
    field_validator,
    model_validator,
)

from app.domain.priority import describe_priority


class AssetCreate(BaseModel):
    subnet: str = Field(min_length=1, max_length=50)
    label: str | None = Field(default=None, max_length=128)

    @field_validator("subnet")
    @classmethod
    def validate_subnet(cls, v: str) -> str:
        v = v.strip()
        try:
            ip_network(v, strict=False)
        except ValueError as exc:
            raise ValueError("subnet must be a valid IP or CIDR") from exc
        return v


class AssetResponse(BaseModel):
    id: int
    subnet: str
    label: str
    created_at: datetime
    last_scanned_at: datetime | None = None
    latest_scan_status: str | None = None
    vulnerability_count: int = 0
    tags: list[str] = []

    model_config = {"from_attributes": True}


class ScanCreate(BaseModel):
    target_ip: IPvAnyAddress
    port_start: int = Field(default=1, ge=1, le=65535)
    port_end: int = Field(default=1024, ge=1, le=65535)
    banner_grab: bool = True
    udp: bool = False

    @staticmethod
    def validate_target_shape(addr: IPv4Address | IPv6Address) -> None:
        """Block special ranges; private ranges are governed by TargetPolicy."""
        if (
            addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_unspecified
            or addr.is_reserved
        ):
            raise ValueError("Target IP not allowed (loopback/link-local/multicast/reserved)")

    @field_validator("target_ip")
    @classmethod
    def forbid_internal_targets(cls, v: IPvAnyAddress) -> IPvAnyAddress:
        cls.validate_target_shape(ip_address(str(v)))
        return v

    @model_validator(mode="after")
    def validate_scan_options(self) -> "ScanCreate":
        if self.port_start > self.port_end:
            raise ValueError("port_start must be <= port_end")
        if self.udp:
            raise ValueError("UDP scanning is not supported")
        return self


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
    epss_score: float | None = None
    is_kev: bool = False
    matched_by: str = "keyword"
    confidence: float = 0.5
    priority: int = 0

    @computed_field  # type: ignore[prop-decorator]
    @property
    def priority_reason(self) -> str:
        return describe_priority(
            self.cvss_score,
            self.epss_score,
            self.is_kev,
            self.matched_by,
            self.confidence,
        )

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


class DiffVuln(BaseModel):
    cve_id: str
    severity: str
    cvss_score: float
    port: int
    service: str


class ScanDiff(BaseModel):
    scan_id_a: int
    scan_id_b: int
    new_vulnerabilities: list[DiffVuln]
    resolved_vulnerabilities: list[DiffVuln]
    new_open_ports: list[int]
    closed_ports: list[int]


class BulkImportError(BaseModel):
    row: int
    subnet: str
    error: str


class BulkImportResult(BaseModel):
    created: list[AssetResponse]
    errors: list[BulkImportError]
    total_rows: int


class ScansbyStatus(BaseModel):
    pending: int
    running: int
    done: int
    failed: int


class VulnsBySeverity(BaseModel):
    critical: int
    high: int
    medium: int
    low: int


class DashboardStats(BaseModel):
    total_assets: int
    total_scans: int
    scans_by_status: ScansbyStatus
    vulnerabilities_by_severity: VulnsBySeverity
    recent_scan_ids: list[int]


class RiskSummary(BaseModel):
    total_assets: int
    total_scans: int
    open_ports: int
    critical: int
    high: int
    medium: int
    low: int


class DiscoverResult(BaseModel):
    created: list[AssetResponse]
    existing: list[AssetResponse]
    total_discovered: int
