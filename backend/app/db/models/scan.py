from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum

from sqlalchemy import (
    Boolean,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base


class ScanStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    NONE     = "NONE"


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (
        Index(
            "uq_assets_subnet_active",
            "subnet",
            unique=True,
            postgresql_where=text("is_deleted = false"),
        ),
    )

    id: Mapped[int]            = mapped_column(Integer, primary_key=True)
    subnet: Mapped[str]        = mapped_column(String(50), nullable=False)
    label: Mapped[str]         = mapped_column(String(128), default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    is_deleted: Mapped[bool]         = mapped_column(Boolean, default=False, server_default="false")
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    scans: Mapped[list[Scan]]        = relationship("Scan", back_populates="asset")


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int]              = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int]        = mapped_column(ForeignKey("assets.id"))
    target_ip: Mapped[str]       = mapped_column(String(50))
    status: Mapped[ScanStatus]   = mapped_column(Enum(ScanStatus), default=ScanStatus.PENDING)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int]     = mapped_column(Integer, default=0)
    raw_json: Mapped[str]        = mapped_column(Text, default="")
    celery_task_id: Mapped[str]  = mapped_column(String(128), default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )

    asset: Mapped[Asset]         = relationship("Asset", back_populates="scans")
    ports: Mapped[list[PortResult]] = relationship("PortResult", back_populates="scan")


class PortResult(Base):
    __tablename__ = "port_results"

    id: Mapped[int]          = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int]     = mapped_column(ForeignKey("scans.id"))
    port: Mapped[int]        = mapped_column(Integer)
    state: Mapped[str]       = mapped_column(String(16))
    service: Mapped[str]     = mapped_column(String(64), default="")
    version: Mapped[str]     = mapped_column(String(128), default="")
    banner: Mapped[str]      = mapped_column(Text, default="")

    scan: Mapped[Scan]       = relationship("Scan", back_populates="ports")
    vulnerabilities: Mapped[list[Vulnerability]] = relationship(
        "Vulnerability", back_populates="port_result"
    )


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[int]              = mapped_column(Integer, primary_key=True)
    port_result_id: Mapped[int]  = mapped_column(ForeignKey("port_results.id"))
    cve_id: Mapped[str]          = mapped_column(String(32))
    description: Mapped[str]     = mapped_column(Text, default="")
    severity: Mapped[Severity]   = mapped_column(Enum(Severity), default=Severity.NONE)
    cvss_score: Mapped[float]    = mapped_column(Float, default=0.0)
    published_date: Mapped[str]      = mapped_column(String(32), default="")
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_kev: Mapped[bool]             = mapped_column(Boolean, default=False, server_default="false")
    matched_by: Mapped[str]          = mapped_column(
        String(24), default="keyword", server_default="keyword", nullable=False
    )
    confidence: Mapped[float]        = mapped_column(
        Float, default=0.5, server_default="0.5", nullable=False
    )
    priority: Mapped[int]            = mapped_column(
        Integer, default=0, server_default="0", nullable=False
    )

    port_result: Mapped[PortResult] = relationship("PortResult", back_populates="vulnerabilities")


class Tag(Base):
    __tablename__ = "tags"

    id: Mapped[int]              = mapped_column(Integer, primary_key=True)
    name: Mapped[str]            = mapped_column(String(64), unique=True, nullable=False)
    color: Mapped[str]           = mapped_column(String(7), default="#6366f1", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class UserRole(StrEnum):
    ADMIN = "admin"
    OPERATOR = "operator"
    VIEWER = "viewer"


class User(Base):
    __tablename__ = "users"

    id: Mapped[int]              = mapped_column(Integer, primary_key=True)
    username: Mapped[str]        = mapped_column(String(64), unique=True, nullable=False)
    password_hash: Mapped[str]   = mapped_column(String(256), nullable=False)
    role: Mapped[UserRole]       = mapped_column(
        Enum(
            UserRole,
            name="userrole",
            values_callable=lambda enum_cls: [member.value for member in enum_cls],
        ),
        default=UserRole.OPERATOR,
        nullable=False,
    )
    is_active: Mapped[bool]      = mapped_column(Boolean, default=True, server_default="true", nullable=False)
    totp_secret: Mapped[str | None]  = mapped_column(String(64), nullable=True)
    totp_enabled: Mapped[bool]       = mapped_column(Boolean, default=False, server_default="false", nullable=False)
    token_version: Mapped[int]       = mapped_column(
        Integer, default=0, server_default="0", nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[int]               = mapped_column(Integer, primary_key=True)
    name: Mapped[str]             = mapped_column(String(128), nullable=False)
    key_hash: Mapped[str]         = mapped_column(String(256), unique=True, nullable=False)
    username: Mapped[str]         = mapped_column(String(64), nullable=False)
    is_active: Mapped[bool]       = mapped_column(Boolean, default=True, server_default="true")
    created_at: Mapped[datetime]  = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None]   = mapped_column(DateTime(timezone=True), nullable=True)

    @property
    def is_valid(self) -> bool:
        if not self.is_active:
            return False
        if self.expires_at and self.expires_at < datetime.now(timezone.utc):
            return False
        return True


class ScanSchedule(Base):
    __tablename__ = "scan_schedules"

    id: Mapped[int]              = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int]        = mapped_column(ForeignKey("assets.id"), nullable=False)
    target_ip: Mapped[str]       = mapped_column(String(50), nullable=False)
    port_start: Mapped[int]      = mapped_column(Integer, default=1)
    port_end: Mapped[int]        = mapped_column(Integer, default=1024)
    banner_grab: Mapped[bool]    = mapped_column(Boolean, default=True)
    udp: Mapped[bool]            = mapped_column(Boolean, default=False)
    interval_hours: Mapped[int]  = mapped_column(Integer, nullable=False)
    next_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_active: Mapped[bool]      = mapped_column(Boolean, default=True, server_default="true")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )

    asset: Mapped["Asset"] = relationship("Asset")


class TotpBackupCode(Base):
    __tablename__ = "totp_backup_codes"
    __table_args__ = (
        Index("ix_totp_backup_codes_user_used", "user_id", "used"),
    )

    id: Mapped[int]              = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int]         = mapped_column(ForeignKey("users.id"), nullable=False)
    code: Mapped[str]            = mapped_column(String(64), nullable=False)
    used: Mapped[bool]           = mapped_column(Boolean, default=False, server_default="false", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int]              = mapped_column(Integer, primary_key=True)
    user: Mapped[str]            = mapped_column(String(128), nullable=False)
    action: Mapped[str]          = mapped_column(String(64), nullable=False)
    resource: Mapped[str]        = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    detail: Mapped[str]          = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
