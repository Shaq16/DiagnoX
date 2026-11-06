"""
Pydantic schemas for the DiagnoX REST API.
"""

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class ScanRequest(BaseModel):
    target_url: str = Field(..., description="Target web application URL to assess")
    source_code_path: Optional[str] = Field(None, description="Optional path to source code repository")
    scan_config: Optional[dict[str, Any]] = Field(default_factory=dict, description="Scan preferences")


class ScanResponse(BaseModel):
    scan_id: str
    status: ScanStatus
    message: str


class FindingResponse(BaseModel):
    id: Optional[str] = None
    scan_id: str
    category: str
    severity: str
    title: str
    description: str
    evidence: Any = ""
    reproduction_steps: str = ""
    remediation: str = ""
    verified: bool = True
    created_at: Optional[str] = None


class ScanResult(BaseModel):
    scan_id: str
    target_url: str
    status: str
    findings_count: int
    critical: int
    high: int
    medium: int
    low: int
    created_at: str
    completed_at: Optional[str] = None


class TraceEntry(BaseModel):
    timestamp: str = ""
    node: str = ""
    action: str = ""
    input_summary: Any = ""
    output_summary: Any = ""
    decision: str = ""


class EvaluationMetrics(BaseModel):
    metrics: dict[str, Any]
    breakdown: list = Field(default_factory=list)
    avg_runtime: Optional[str] = None


class ApprovalRequest(BaseModel):
    scan_id: str
    approved: bool
    comments: Optional[str] = None

