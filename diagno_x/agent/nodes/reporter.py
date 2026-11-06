"""
Reporter Node for DiagnoX LangGraph agent.

Compiles final technical and executive security assessment reports,
computes risk metrics, archives findings in SQLite, and writes reports to disk.

Review 3 Enhancement: When a live Gemini LLM is available, uses REPORT_GENERATION_PROMPT
to produce a richer, context-aware executive summary.  The report dict gains a
`generation_method` field ("llm_enhanced" or "heuristic").
"""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from diagno_x.agent.llm_client import llm_client
from diagno_x.agent.prompts.templates import REPORT_GENERATION_PROMPT
from diagno_x.agent.state import AgentState
from diagno_x.config import settings
from diagno_x.db.database import Database

logger = logging.getLogger("diagno_x.agent.nodes.reporter")


async def reporter_node(state: AgentState) -> dict[str, Any]:
    """Compile vulnerability report, calculate risk score, and save to database.

    When the Gemini LLM is available, the executive summary section is generated
    by the LLM for richer contextual commentary.  All other report sections
    (findings table, detailed findings, recommendations) are always rendered by
    the deterministic Markdown builder to guarantee completeness.
    """
    scan_id = state["scan_id"]
    target_url = state["target_url"]
    tech_stack = state.get("tech_stack", {})
    verified = state.get("verified_vulnerabilities", [])
    false_positives = state.get("false_positives", [])
    test_results = state.get("test_results", [])
    trace = list(state.get("trace", []))

    logger.info(f"[{scan_id}] Compiling Final Assessment Report ({len(verified)} vulnerabilities)...")

    # Severity metrics
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for v in verified:
        sev = v.get("severity", "medium").lower()
        if sev in counts:
            counts[sev] += 1
        else:
            counts["medium"] += 1

    # Simple heuristic CVSS-equivalent Risk Score (0-10)
    risk_score = min(10.0, counts["critical"] * 3.5 + counts["high"] * 2.0 + counts["medium"] * 0.8 + counts["low"] * 0.2)
    risk_score = round(risk_score, 1)

    # --- LLM-enhanced Executive Summary (Review 3) ---
    generation_method = "heuristic"
    llm_executive_summary: str | None = None

    if llm_client.is_live_llm_available() and verified:
        verified_findings_summary = json.dumps(
            [
                {
                    "title": v.get("title"),
                    "severity": v.get("severity"),
                    "category": v.get("category"),
                    "target": v.get("target"),
                    "description": v.get("description", "")[:200],
                    "verification_method": v.get("verification_method", "heuristic_verified"),
                }
                for v in verified
            ],
            indent=2,
        )
        false_positives_summary = json.dumps(
            [fp.get("category", "unknown") for fp in false_positives]
        )
        report_prompt = REPORT_GENERATION_PROMPT.format(
            target_url=target_url,
            tech_stack=json.dumps(tech_stack),
            pages_count=len(state.get("discovered_pages", [])),
            apis_count=len(state.get("discovered_apis", [])),
            verified_count=len(verified),
            fp_count=len(false_positives),
            verified_findings=verified_findings_summary,
            false_positives=false_positives_summary,
        )
        llm_data = await llm_client.ainvoke_json(report_prompt, fallback_data=None)

        if isinstance(llm_data, dict) and llm_data.get("summary"):
            llm_executive_summary = llm_data["summary"]
            generation_method = "llm_enhanced"
            logger.info(f"[{scan_id}] LLM-enhanced executive summary generated successfully.")
        else:
            logger.info(f"[{scan_id}] LLM report generation returned no usable data; using heuristic summary.")

    # --- Build Markdown Report ---
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    report_lines = [
        f"# DiagnoX Autonomous Security Assessment Report",
        f"",
        f"**Target Application:** `{target_url}`  ",
        f"**Scan ID:** `{scan_id}`  ",
        f"**Date:** {now_str}  ",
        f"**Overall Risk Score:** **{risk_score} / 10.0**  ",
        f"**Report Generation:** `{generation_method}`  ",
        f"",
        f"---",
        f"",
        f"## 1. Executive Summary",
        f"",
    ]

    if llm_executive_summary:
        # Prepend the LLM-generated paragraph before the structured stats
        report_lines.append(llm_executive_summary)
        report_lines.append("")
        report_lines.append("---")
        report_lines.append("")
        report_lines.append("### Assessment Statistics")
        report_lines.append("")
    else:
        report_lines.append(
            f"DiagnoX executed an autonomous end-to-end security assessment against `{target_url}`. "
            f"The agent completed reconnaissance, mapped the exposed attack surface, iteratively formulated test hypotheses "
            f"grounded in cybersecurity domain knowledge (Agentic RAG), executed non-destructive verification tests, "
            f"and corroborated all findings with concrete evidence."
        )
        report_lines.append("")

    report_lines.extend([
        f"- **Total Tests Executed:** {len(test_results)}",
        f"- **Verified Vulnerabilities:** {len(verified)}",
        f"- **Critical Severity:** {counts['critical']}",
        f"- **High Severity:** {counts['high']}",
        f"- **Medium Severity:** {counts['medium']}",
        f"- **Low / Informational:** {counts['low'] + counts['informational']}",
        f"",
        f"---",
        f"",
        f"## 2. Technology Stack & Attack Surface Analysis",
        f"",
        f"- **Detected Web Server / Runtime:** {tech_stack.get('server', 'Standard HTTP Server')}",
        f"- **Framework:** {tech_stack.get('framework', 'Generic Web Application')}",
        f"- **Discovered Pages:** {len(state.get('discovered_pages', []))}",
        f"- **Discovered API Routes:** {len(state.get('discovered_apis', []))}",
        f"",
        f"---",
        f"",
        f"## 3. Prioritized Vulnerability Findings",
        f"",
        f"| ID | Severity | Category | Title | Target | Verification |",
        f"|---|---|---|---|---|---|",
    ])

    for v in verified:
        method_label = "🤖 LLM" if v.get("verification_method") == "llm_verified" else "🔧 Heuristic"
        report_lines.append(
            f"| `{v.get('vuln_id')}` | **{v.get('severity', '').upper()}** | "
            f"{v.get('category')} | {v.get('title')} | `{v.get('target', '')}` | {method_label} |"
        )

    report_lines.extend([
        f"",
        f"---",
        f"",
        f"## 4. Detailed Technical Findings & Remediation",
        f"",
    ])

    for i, v in enumerate(verified, 1):
        confidence_line = ""
        if v.get("llm_confidence") is not None:
            confidence_line = f"- **LLM Confidence:** {v['llm_confidence']}\n"
        report_lines.extend([
            f"### 4.{i} [{v.get('severity', '').upper()}] {v.get('title')}",
            f"",
            f"- **Vulnerability ID:** `{v.get('vuln_id')}`",
            f"- **Category:** {v.get('category')}",
            f"- **Target Endpoint:** `{v.get('target')}`",
            f"- **Verification Method:** `{v.get('verification_method', 'heuristic_verified')}`",
        ])
        if confidence_line:
            report_lines.append(confidence_line.strip())
        report_lines.extend([
            f"",
            f"#### Description",
            f"{v.get('description')}",
            f"",
            f"#### Verifiable Evidence",
            f"```text",
            f"{v.get('evidence')}",
            f"```",
            f"",
            f"#### Reproduction Steps",
            f"{v.get('reproduction_steps')}",
            f"",
            f"#### Remediation Recommendation",
            f"{v.get('remediation')}",
            f"",
            f"---",
            f"",
        ])

    report_lines.extend([
        f"## 5. False Positive Elimination Log",
        f"",
        f"DiagnoX employs autonomous verification checks to filter out transient anomalies and non-exploitable signatures.",
        f"Total false positives eliminated: **{len(false_positives)}**",
        f"",
        f"---",
        f"",
        f"## 6. Strategic Security Recommendations",
        f"",
        f"1. **Enforce Principle of Least Privilege:** Enforce session-grounded access control filters across all API routes to eliminate IDOR and unauthorized admin route access.",
        f"2. **Implement Parameterized Queries Everywhere:** Transition all direct SQL string formatting to bound prepared statements.",
        f"3. **Harden Server Configuration:** Apply standard HTTP defense headers (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`) and disable debug diagnostics in production.",
        f"4. **Adopt Continuous Security Testing:** Integrate autonomous verification checks into CI/CD deployment pipelines.",
        f"",
        f"*Generated automatically by DiagnoX Autonomous Security Agent ({generation_method}).*",
    ])

    markdown_report = "\n".join(report_lines)

    # Save to reports directory
    reports_dir = Path(settings.report_full_path)
    reports_dir.mkdir(parents=True, exist_ok=True)
    report_file = reports_dir / f"scan_{scan_id}.md"
    report_file.write_text(markdown_report, encoding="utf-8")
    logger.info(f"Report written to {report_file}")

    # Save findings into SQLite database
    try:
        db = Database(str(settings.db_full_path))
        for v in verified:
            # Ensure evidence stored is always a string
            evidence_val = v.get("evidence", "")
            if isinstance(evidence_val, dict):
                evidence_val = json.dumps(evidence_val, indent=2)
            elif not isinstance(evidence_val, str):
                evidence_val = str(evidence_val)
            db.save_finding({
                "scan_id": scan_id,
                "category": v.get("category"),
                "severity": v.get("severity"),
                "title": v.get("title"),
                "description": v.get("description"),
                "evidence": evidence_val,
                "reproduction_steps": v.get("reproduction_steps"),
                "remediation": v.get("remediation"),
                "verified": True,
                "is_false_positive": False,
            })
        db.update_scan(
            scan_id,
            status="completed",
            completed_at=datetime.now(timezone.utc).isoformat(),
        )
    except Exception as e:
        logger.warning(f"Could not persist scan to database: {e}")

    report_data = {
        "scan_id": scan_id,
        "target_url": target_url,
        "risk_score": risk_score,
        "counts": counts,
        "report_path": str(report_file),
        "markdown": markdown_report,
        "generation_method": generation_method,
    }

    trace.append({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "node": "reporter",
        "action": "generate_report",
        "input_summary": f"{len(verified)} verified findings",
        "output_summary": (
            f"Generated {generation_method} report with Risk Score {risk_score}/10.0 "
            f"and saved to {report_file.name}"
        ),
        "decision": "Scan execution completed successfully.",
    })

    return {
        "report": report_data,
        "current_phase": "completed",
        "trace": trace,
    }
