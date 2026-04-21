from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum as PyEnum

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, Enum, Float
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base


class ScanStatus(PyEnum):
    PENDING  = "pending"
    RUNNING  = "running"
    DONE     = "done"
    FAILED   = "failed"


class Severity(PyEnum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    NONE     = "NONE"


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[int]            = mapped_column(Integer, primary_key=True)
    subnet: Mapped[str]        = mapped_column(String(50), unique=True, nullable=False)
    label: Mapped[str]         = mapped_column(String(128), default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    scans: Mapped[list[Scan]]  = relationship("Scan", back_populates="asset")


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
    published_date: Mapped[str]  = mapped_column(String(32), default="")

    port_result: Mapped[PortResult] = relationship("PortResult", back_populates="vulnerabilities")
