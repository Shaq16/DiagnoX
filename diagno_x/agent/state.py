"""
LangGraph Agent State for DiagnoX.

Defines the TypedDict-based state that flows through the LangGraph
security assessment pipeline. Each node reads from and writes to
this shared state, enabling the agent to track its progress across
reconnaissance, planning, testing, verification, and reporting phases.
"""

import uuid
from datetime import datetime, timezone
from typing import Optional, TypedDict


class AgentState(TypedDict):
    """Typed state for the DiagnoX LangGraph security assessment agent.

    This state is passed through every node in the graph. Nodes read
    relevant fields, perform their work, and return a partial dict
    of updated fields.

    Sections:
        Target info: What we're scanning.
        Reconnaissance: What we discovered about the target.
        Attack surface: Mapped entry points and risk areas.
        Planning: The current and historical test plans.
        Testing: Raw results from executed security tests.
        Verification: Confirmed vulnerabilities and dismissed false positives.
        Report: The final structured report.
        Control flow: Iteration tracking and phase management.
        Observability: Execution trace and error log.
        RAG: Knowledge base queries and results.
        Human approval: Gating for high-risk actions.
    """

    # --- Target info ---
    scan_id: str
    target_url: str
    source_code_path: Optional[str]
    scan_config: dict

    # --- Reconnaissance results ---
    discovered_pages: list  # [{url, status, title, forms, links}]
    discovered_apis: list   # [{endpoint, method, params, status}]
    discovered_forms: list  # [{url, action, method, fields}]
    tech_stack: dict        # {server, framework, language, headers}

    # --- Attack surface mapping ---
    attack_surface: list    # [{target, type, risk_level, details, category}]

    # --- Planning ---
    current_plan: list      # [{test_id, category, target, method, priority, status}]
    plan_history: list      # Previous plans for reference

    # --- Testing results ---
    test_results: list      # [{test_id, category, target, payload, response_summary, finding, severity}]

    # --- Verification ---
    verified_vulnerabilities: list  # [{vuln_id, category, severity, title, description, evidence, reproduction_steps, remediation}]
    false_positives: list           # [{test_id, reason}]

    # --- Report ---
    report: Optional[dict]

    # --- Control flow ---
    iteration: int
    max_iterations: int
    current_phase: str      # "recon" | "mapping" | "planning" | "testing" | "verifying" | "reporting"
    should_continue: bool

    # --- Observability ---
    trace: list    # [{timestamp, node, action, input_summary, output_summary, decision}]
    errors: list   # [str]

    # --- RAG ---
    rag_queries: list   # [str]
    rag_results: list   # [{query, results}]

    # --- Human approval ---
    pending_approval: Optional[dict]    # {action, description, risk_level}
    approval_response: Optional[str]    # "approved" | "denied"


def create_initial_state(
    scan_id: str,
    target_url: str,
    source_code_path: Optional[str] = None,
    scan_config: Optional[dict] = None,
    max_iterations: int = 10,
) -> AgentState:
    """Create an initial AgentState with all fields set to safe defaults.

    Args:
        scan_id: Unique identifier for this scan.
        target_url: The target URL to scan.
        source_code_path: Optional path to source code for static analysis.
        scan_config: Optional scan configuration overrides.
        max_iterations: Maximum number of plan→test→verify iterations.

    Returns:
        A fully initialised AgentState ready for graph execution.
    """
    return AgentState(
        # Target info
        scan_id=scan_id,
        target_url=target_url,
        source_code_path=source_code_path,
        scan_config=scan_config or {},

        # Reconnaissance
        discovered_pages=[],
        discovered_apis=[],
        discovered_forms=[],
        tech_stack={},

        # Attack surface
        attack_surface=[],

        # Planning
        current_plan=[],
        plan_history=[],

        # Testing
        test_results=[],

        # Verification
        verified_vulnerabilities=[],
        false_positives=[],

        # Report
        report=None,

        # Control flow
        iteration=0,
        max_iterations=max_iterations,
        current_phase="recon",
        should_continue=True,

        # Observability
        trace=[],
        errors=[],

        # RAG
        rag_queries=[],
        rag_results=[],

        # Human approval
        pending_approval=None,
        approval_response=None,
    )
