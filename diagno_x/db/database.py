"""
Database access layer for DiagnoX.

Provides a Database class that wraps SQLAlchemy operations for
scans, findings, and trace logs with proper session management.
"""

import json
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator, Optional

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from diagno_x.db.models import Base, Finding, Scan, TraceLog


def _parse_dt(val: Any) -> datetime:
    """Safely convert string or datetime to Python datetime object for SQLite."""
    if isinstance(val, datetime):
        return val
    if isinstance(val, str):
        try:
            return datetime.fromisoformat(val.replace("Z", "+00:00"))
        except Exception:
            pass
    return datetime.now(timezone.utc)


class Database:
    """Database access layer for DiagnoX using SQLAlchemy with SQLite.

    Manages all CRUD operations for scans, findings, and trace logs.
    Uses context managers for proper session lifecycle management.

    Args:
        db_path: Path to the SQLite database file. Parent directories
                 are created automatically.

    Example:
        >>> db = Database("data/diagnox.db")
        >>> db.init_db()
        >>> scan_id = db.save_scan({"target_url": "http://example.com"})
    """

    def __init__(self, db_path: str) -> None:
        """Initialize the database connection.

        Args:
            db_path: Path to the SQLite database file.
        """
        path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        self._engine = create_engine(
            f"sqlite:///{path}",
            echo=False,
            connect_args={"check_same_thread": False},
        )
        self._session_factory = sessionmaker(
            bind=self._engine,
            expire_on_commit=False,
        )

    @contextmanager
    def _session(self) -> Generator[Session, None, None]:
        """Provide a transactional session scope.

        Yields:
            A SQLAlchemy Session that auto-commits on success
            and rolls back on exception.
        """
        session = self._session_factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def init_db(self) -> None:
        """Create all database tables if they don't exist."""
        Base.metadata.create_all(self._engine)

    # ------------------------------------------------------------------ #
    #  Scan Operations
    # ------------------------------------------------------------------ #

    def save_scan(self, scan_data: dict[str, Any]) -> str:
        """Create a new scan record.

        Args:
            scan_data: Dictionary with scan fields. Must include 'target_url'.
                       Optional: 'id', 'source_code_path', 'status', 'config'.

        Returns:
            The scan ID (generated UUID if not provided).
        """
        scan_id = scan_data.get("id", str(uuid.uuid4()))
        config = scan_data.get("config", scan_data.get("config_json", {}))
        config_json = json.dumps(config) if isinstance(config, dict) else str(config)

        scan = Scan(
            id=scan_id,
            target_url=scan_data["target_url"],
            source_code_path=scan_data.get("source_code_path"),
            status=scan_data.get("status", "pending"),
            config_json=config_json,
            created_at=_parse_dt(scan_data.get("created_at")),
        )

        with self._session() as session:
            session.add(scan)

        return scan_id

    def update_scan(self, scan_id: str, **kwargs: Any) -> None:
        """Update fields on an existing scan.

        Args:
            scan_id: The scan ID to update.
            **kwargs: Fields to update (e.g., status="completed").

        Raises:
            ValueError: If the scan is not found.
        """
        with self._session() as session:
            scan = session.query(Scan).filter(Scan.id == scan_id).first()
            if scan is None:
                raise ValueError(f"Scan not found: {scan_id}")

            for key, value in kwargs.items():
                if key == "config" or key == "config_json":
                    if isinstance(value, dict):
                        value = json.dumps(value)
                    setattr(scan, "config_json", value)
                elif key in ("completed_at", "created_at") and value is not None:
                    setattr(scan, key, _parse_dt(value))
                elif hasattr(scan, key):
                    setattr(scan, key, value)

    def get_scan(self, scan_id: str) -> Optional[dict[str, Any]]:
        """Retrieve a scan by its ID.

        Args:
            scan_id: The scan ID to look up.

        Returns:
            Dictionary with scan fields, or None if not found.
        """
        with self._session() as session:
            scan = session.query(Scan).filter(Scan.id == scan_id).first()
            if scan is None:
                return None
            return self._scan_to_dict(scan)

    def get_all_scans(self) -> list[dict[str, Any]]:
        """Retrieve all scans ordered by creation time (newest first).

        Returns:
            List of scan dictionaries.
        """
        with self._session() as session:
            scans = (
                session.query(Scan)
                .order_by(Scan.created_at.desc())
                .all()
            )
            return [self._scan_to_dict(s) for s in scans]

    @staticmethod
    def _scan_to_dict(scan: Scan) -> dict[str, Any]:
        """Convert a Scan ORM object to a dictionary.

        Args:
            scan: Scan model instance.

        Returns:
            Dictionary representation of the scan.
        """
        config_json = scan.config_json or "{}"
        try:
            config = json.loads(config_json)
        except (json.JSONDecodeError, TypeError):
            config = {}

        return {
            "id": scan.id,
            "target_url": scan.target_url,
            "source_code_path": scan.source_code_path,
            "status": scan.status,
            "config": config,
            "created_at": scan.created_at.isoformat() if scan.created_at else None,
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        }

    # ------------------------------------------------------------------ #
    #  Finding Operations
    # ------------------------------------------------------------------ #

    def save_finding(self, finding_data: dict[str, Any]) -> str:
        """Create a new finding record.

        Args:
            finding_data: Dictionary with finding fields. Must include
                          'scan_id', 'category', 'severity', 'title'.

        Returns:
            The finding ID (generated UUID if not provided).
        """
        finding_id = finding_data.get("id", str(uuid.uuid4()))
        evidence = finding_data.get("evidence", finding_data.get("evidence_json", {}))
        evidence_json = json.dumps(evidence) if isinstance(evidence, (dict, list)) else str(evidence)

        finding = Finding(
            id=finding_id,
            scan_id=finding_data["scan_id"],
            category=finding_data["category"],
            severity=finding_data["severity"],
            title=finding_data["title"],
            description=finding_data.get("description", ""),
            evidence_json=evidence_json,
            reproduction_steps=finding_data.get("reproduction_steps", ""),
            remediation=finding_data.get("remediation", ""),
            verified=finding_data.get("verified", False),
            is_false_positive=finding_data.get("is_false_positive", False),
            created_at=_parse_dt(finding_data.get("created_at")),
        )

        with self._session() as session:
            session.add(finding)

        return finding_id

    def get_findings(self, scan_id: str) -> list[dict[str, Any]]:
        """Retrieve all findings for a given scan.

        Args:
            scan_id: The scan ID to retrieve findings for.

        Returns:
            List of finding dictionaries, ordered by severity.
        """
        severity_order = {
            "critical": 0,
            "high": 1,
            "medium": 2,
            "low": 3,
            "informational": 4,
        }

        with self._session() as session:
            findings = (
                session.query(Finding)
                .filter(Finding.scan_id == scan_id)
                .all()
            )

            result = [self._finding_to_dict(f) for f in findings]
            result.sort(key=lambda f: severity_order.get(f["severity"], 5))
            return result

    @staticmethod
    def _finding_to_dict(finding: Finding) -> dict[str, Any]:
        """Convert a Finding ORM object to a dictionary.

        Args:
            finding: Finding model instance.

        Returns:
            Dictionary representation of the finding.
        """
        evidence_json = finding.evidence_json or "{}"
        try:
            evidence = json.loads(evidence_json)
        except (json.JSONDecodeError, TypeError):
            evidence = {}

        return {
            "id": finding.id,
            "scan_id": finding.scan_id,
            "category": finding.category,
            "severity": finding.severity,
            "title": finding.title,
            "description": finding.description,
            "evidence": evidence,
            "reproduction_steps": finding.reproduction_steps,
            "remediation": finding.remediation,
            "verified": finding.verified,
            "is_false_positive": finding.is_false_positive,
            "created_at": finding.created_at.isoformat() if finding.created_at else None,
        }

    # ------------------------------------------------------------------ #
    #  Trace Log Operations
    # ------------------------------------------------------------------ #

    def save_trace_log(self, trace_data: dict[str, Any]) -> None:
        """Save a trace log entry.

        Args:
            trace_data: Dictionary with trace log fields. Must include
                        'scan_id', 'node_name', 'action'.
        """
        input_data = trace_data.get("input_data", trace_data.get("input", ""))
        output_data = trace_data.get("output_data", trace_data.get("output", ""))

        if isinstance(input_data, (dict, list)):
            input_data = json.dumps(input_data, default=str)
        if isinstance(output_data, (dict, list)):
            output_data = json.dumps(output_data, default=str)

        trace_log = TraceLog(
            scan_id=trace_data["scan_id"],
            node_name=trace_data["node_name"],
            action=trace_data["action"],
            input_data=str(input_data) if input_data else None,
            output_data=str(output_data) if output_data else None,
            decision=trace_data.get("decision"),
            timestamp=_parse_dt(trace_data.get("timestamp")),
        )

        with self._session() as session:
            session.add(trace_log)

    def get_trace_logs(self, scan_id: str) -> list[dict[str, Any]]:
        """Retrieve all trace logs for a given scan.

        Args:
            scan_id: The scan ID to retrieve trace logs for.

        Returns:
            List of trace log dictionaries, ordered by timestamp.
        """
        with self._session() as session:
            logs = (
                session.query(TraceLog)
                .filter(TraceLog.scan_id == scan_id)
                .order_by(TraceLog.timestamp.asc())
                .all()
            )
            return [self._trace_to_dict(log) for log in logs]

    @staticmethod
    def _trace_to_dict(trace_log: TraceLog) -> dict[str, Any]:
        """Convert a TraceLog ORM object to a dictionary.

        Args:
            trace_log: TraceLog model instance.

        Returns:
            Dictionary representation of the trace log.
        """
        input_data = trace_log.input_data
        output_data = trace_log.output_data

        # Attempt to parse JSON strings back to dicts
        for field_name in ("input_data", "output_data"):
            val = locals()[field_name]
            if val and isinstance(val, str):
                try:
                    locals()[field_name] = json.loads(val)
                except (json.JSONDecodeError, TypeError):
                    pass

        return {
            "id": trace_log.id,
            "scan_id": trace_log.scan_id,
            "node_name": trace_log.node_name,
            "action": trace_log.action,
            "input_data": input_data,
            "output_data": output_data,
            "decision": trace_log.decision,
            "timestamp": trace_log.timestamp.isoformat() if trace_log.timestamp else None,
        }
