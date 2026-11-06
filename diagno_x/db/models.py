"""
SQLAlchemy models for DiagnoX database.

Defines the schema for scans, findings, and trace logs.
"""

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import DeclarativeBase, relationship


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy models."""
    pass


class Scan(Base):
    """Represents a security scan against a target.

    Attributes:
        id: Unique scan identifier (UUID string).
        target_url: The URL being scanned.
        source_code_path: Optional path to source code for static analysis.
        status: Current scan status (pending, running, completed, failed, cancelled).
        config_json: JSON string of scan configuration.
        created_at: Timestamp when the scan was created.
        completed_at: Timestamp when the scan completed.
        findings: Relationship to associated findings.
        trace_logs: Relationship to associated trace logs.
    """

    __tablename__ = "scans"

    id = Column(String(36), primary_key=True)
    target_url = Column(String(2048), nullable=False)
    source_code_path = Column(String(1024), nullable=True)
    status = Column(
        String(20),
        nullable=False,
        default="pending",
    )
    config_json = Column(Text, nullable=True, default="{}")
    created_at = Column(
        DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    completed_at = Column(DateTime, nullable=True)

    # Relationships
    findings = relationship(
        "Finding",
        back_populates="scan",
        cascade="all, delete-orphan",
    )
    trace_logs = relationship(
        "TraceLog",
        back_populates="scan",
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:
        return f"<Scan(id={self.id!r}, target={self.target_url!r}, status={self.status!r})>"


class Finding(Base):
    """Represents a security finding/vulnerability discovered during a scan.

    Attributes:
        id: Unique finding identifier (UUID string).
        scan_id: Foreign key to the parent scan.
        category: Vulnerability category (e.g., sql_injection, broken_access_control).
        severity: Severity level (critical, high, medium, low, informational).
        title: Short title for the finding.
        description: Detailed description of the vulnerability.
        evidence_json: JSON string containing evidence data (requests, responses, etc.).
        reproduction_steps: Step-by-step reproduction instructions.
        remediation: Recommended fix/remediation.
        verified: Whether the finding has been verified through re-testing.
        is_false_positive: Whether the finding was marked as a false positive.
        created_at: Timestamp when the finding was created.
    """

    __tablename__ = "findings"

    id = Column(String(36), primary_key=True)
    scan_id = Column(
        String(36),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    category = Column(String(100), nullable=False)
    severity = Column(String(20), nullable=False)
    title = Column(String(500), nullable=False)
    description = Column(Text, nullable=True)
    evidence_json = Column(Text, nullable=True, default="{}")
    reproduction_steps = Column(Text, nullable=True)
    remediation = Column(Text, nullable=True)
    verified = Column(Boolean, nullable=False, default=False)
    is_false_positive = Column(Boolean, nullable=False, default=False)
    created_at = Column(
        DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    # Relationships
    scan = relationship("Scan", back_populates="findings")

    def __repr__(self) -> str:
        return (
            f"<Finding(id={self.id!r}, category={self.category!r}, "
            f"severity={self.severity!r}, title={self.title!r})>"
        )


class TraceLog(Base):
    """Records agent execution trace for observability and debugging.

    Attributes:
        id: Auto-incrementing primary key.
        scan_id: Foreign key to the parent scan.
        node_name: Name of the LangGraph node or component.
        action: Action type (node_execution, tool_call, decision, etc.).
        input_data: JSON string of input data.
        output_data: JSON string of output data.
        decision: Decision description (for decision trace points).
        timestamp: Timestamp of the trace event.
    """

    __tablename__ = "trace_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(
        String(36),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    node_name = Column(String(200), nullable=False)
    action = Column(String(100), nullable=False)
    input_data = Column(Text, nullable=True)
    output_data = Column(Text, nullable=True)
    decision = Column(Text, nullable=True)
    timestamp = Column(
        DateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    # Relationships
    scan = relationship("Scan", back_populates="trace_logs")

    def __repr__(self) -> str:
        return (
            f"<TraceLog(id={self.id}, scan_id={self.scan_id!r}, "
            f"node={self.node_name!r}, action={self.action!r})>"
        )
