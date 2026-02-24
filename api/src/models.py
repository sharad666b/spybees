from datetime import datetime
from typing import Optional, List
from uuid import UUID

from sqlalchemy import (
    String,
    Text,
    Integer,
    DateTime,
    ForeignKey,
    JSON,
    Index,
)
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    mapped_column,
    relationship,
)
from sqlalchemy.dialects.postgresql import UUID as PGUUID


class Base(DeclarativeBase):
    pass


class ScanModel(Base):
    __tablename__ = "scans"

    scan_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        primary_key=True,
    )
    name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    scan_type: Mapped[str] = mapped_column(String(50), nullable=False)
    status: Mapped[str] = mapped_column(String(50), nullable=False, default="pending")
    targets: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    started_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    jobs: Mapped[List["JobModel"]] = relationship(
        "JobModel",
        back_populates="scan",
        cascade="all, delete-orphan",
    )
    credentials: Mapped[List["CredentialModel"]] = relationship(
        "CredentialModel",
        secondary="scan_credentials",
        back_populates="scans",
    )

    __table_args__ = (
        Index("ix_scans_status", "status"),
        Index("ix_scans_created_at", "created_at"),
    )


class JobModel(Base):
    __tablename__ = "jobs"

    job_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        primary_key=True,
    )
    scan_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("scans.scan_id", ondelete="CASCADE"),
        nullable=False,
    )
    tool: Mapped[str] = mapped_column(String(50), nullable=False)
    target: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(50), nullable=False, default="queued")
    worker_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    queued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    started_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    scan: Mapped["ScanModel"] = relationship("ScanModel", back_populates="jobs")
    findings: Mapped[List["FindingModel"]] = relationship(
        "FindingModel",
        back_populates="job",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        Index("ix_jobs_scan_id", "scan_id"),
        Index("ix_jobs_status", "status"),
        Index("ix_jobs_tool_status", "tool", "status"),
    )


class FindingModel(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("jobs.job_id", ondelete="CASCADE"),
        nullable=False,
    )
    tool: Mapped[str] = mapped_column(String(50), nullable=False)
    severity: Mapped[str] = mapped_column(String(50), nullable=False, default="info")
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    raw_output_path: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    job: Mapped["JobModel"] = relationship("JobModel", back_populates="findings")

    __table_args__ = (
        Index("ix_findings_job_id", "job_id"),
        Index("ix_findings_severity", "severity"),
        Index("ix_findings_tool", "tool"),
    )


class CredentialModel(Base):
    __tablename__ = "credentials"

    credential_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        primary_key=True,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    type: Mapped[str] = mapped_column(String(50), nullable=False)
    username: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    secret_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    scope: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    scans: Mapped[List["ScanModel"]] = relationship(
        "ScanModel",
        secondary="scan_credentials",
        back_populates="credentials",
    )

    __table_args__ = (
        Index("ix_credentials_type", "type"),
        Index("ix_credentials_scope", "scope"),
    )


class ScanCredentialModel(Base):
    __tablename__ = "scan_credentials"

    scan_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("scans.scan_id", ondelete="CASCADE"),
        primary_key=True,
    )
    credential_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("credentials.credential_id", ondelete="CASCADE"),
        primary_key=True,
    )
