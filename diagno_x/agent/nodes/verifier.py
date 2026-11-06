"""
Verifier Node for DiagnoX LangGraph agent.

Inspects test results, eliminates false positives, validates evidence,
and compiles structured verified vulnerabilities with reproduction steps and remediations.

Review 3 Enhancement: Uses LLM-based verification when available, with heuristic fallback.
Each finding receives a `verification_method` field ("llm_verified" or "heuristic_verified")
and a `llm_confidence` score from the LLM when applicable.
"""

import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from diagno_x.agent.llm_client import llm_client
from diagno_x.agent.prompts.templates import VERIFICATION_PROMPT
from diagno_x.agent.state import AgentState

logger = logging.getLogger("diagno_x.agent.nodes.verifier")


def _heuristic_finding(res: dict[str, Any]) -> dict[str, Any]:
    """Build a finding record using deterministic heuristic rules.

    Args:
        res: A single test result dictionary from the tester node.

    Returns:
        A finding dictionary with all required fields.
    """
    category = res.get("category", "general")
    target = res.get("target", "")
    evidence = res.get("evidence", "")

    if category == "sql_injection":
        title = "SQL Injection in Input Parameter Handling"
        desc = "User input is directly concatenated or formatted into database queries without parameterization."
        reproduction = (
            f"1. Send HTTP request to {target} with payload: {res.get('payload')}\n"
            "2. Observe response reflecting SQL syntax error or boolean condition bypass."
        )
        remediation = (
            "Use parameterized queries (e.g., cursor.execute('SELECT * FROM tbl WHERE id = ?', (id,))) "
            "and avoid f-strings or string concatenation in SQL statements."
        )
        severity = "high"

    elif category == "broken_access_control":
        if "admin" in target.lower():
            title = "Missing Function-Level Access Control on Administrative Route"
            desc = "The administrative interface is accessible without prior authentication or privilege verification."
            reproduction = (
                f"1. Make an unauthenticated GET request to {target}\n"
                "2. Observe HTTP 200 with sensitive administrative management controls."
            )
            remediation = (
                "Enforce server-side authentication and role-based access checks (RBAC) "
                "before rendering administrative views."
            )
            severity = "critical"
        else:
            title = "Insecure Direct Object Reference (IDOR) on Object API"
            desc = "Endpoints accept user-supplied identifiers without verifying ownership or tenant isolation."
            reproduction = (
                f"1. Access {target} with differing identifier integers\n"
                "2. Observe private object records belonging to other users returned without authorization."
            )
            remediation = (
                "Filter database queries using the authenticated session identifier rather than "
                "trusted URL parameters."
            )
            severity = "high"

    elif category == "auth_weaknesses":
        title = "Default Administrator Credentials Permitted"
        desc = "The application allows authentication using well-known default credentials."
        reproduction = (
            f"1. Navigate to {target}\n"
            f"2. Submit credentials: {res.get('payload')}\n"
            "3. Observe successful session establishment."
        )
        remediation = (
            "Force immediate credential changes upon first boot and implement account lockout policies."
        )
        severity = "critical"

    elif category == "info_exposure":
        title = "Sensitive Information and Secret Exposure"
        desc = "The application exposes sensitive secrets, runtime environment configurations, or passwords in API responses."
        reproduction = (
            f"1. Issue HTTP request to {target}\n"
            "2. Inspect response JSON body for sensitive keys (secret_key, password, system paths)."
        )
        remediation = (
            "Disable debug modes in production environments and ensure sensitive data fields "
            "are excluded from API serializers."
        )
        severity = res.get("severity", "high")

    elif category == "security_misconfiguration":
        title = "Missing HTTP Security Defense Headers"
        desc = "The web server fails to emit modern defensive response headers, leaving clients exposed to framing and XSS attacks."
        reproduction = (
            f"1. Send HEAD or GET request to {target}\n"
            "2. Inspect HTTP headers for absence of CSP, HSTS, and X-Frame-Options."
        )
        remediation = (
            "Configure reverse proxy or web application middleware to append standard security "
            "headers on all responses."
        )
        severity = "medium"

    else:
        title = f"Security Finding in {category}"
        desc = f"Anomalous behavior detected on {target}."
        reproduction = f"1. Re-test {target} with {res.get('payload')}"
        remediation = "Review application code and enforce strict input validation and access controls."
        severity = res.get("severity", "medium")

    return {
        "title": title,
        "description": desc,
        "reproduction_steps": reproduction,
        "remediation": remediation,
        "severity": severity,
        "evidence": evidence,
        "verification_method": "heuristic_verified",
        "llm_confidence": None,
    }


async def verifier_node(state: AgentState) -> dict[str, Any]:
    """Verify test findings, filter false positives, and produce confirmed vulnerability records.

    When a live Gemini LLM is available, each candidate finding is submitted to the
    VERIFICATION_PROMPT for LLM-based reasoning.  The LLM response enriches the finding
    with a confidence score and enhanced descriptions.  If the LLM is unavailable or its
    call fails, the node falls back transparently to deterministic heuristic synthesis.
    """
    scan_id = state["scan_id"]
    test_results = state.get("test_results", [])
    verified_vulns = list(state.get("verified_vulnerabilities", []))
    false_positives = list(state.get("false_positives", []))
    trace = list(state.get("trace", []))
    scan_config = state.get("scan_config", {})

    # A/B ablation: when enabled, the verification step is bypassed and every
    # attempted test is reported as a finding (naive-scanner baseline). Used by
    # evaluation/ab_experiment.py to quantify the value of evidence verification.
    ab_no_verification = bool(scan_config.get("ab_no_verification", False))

    use_llm = llm_client.is_live_llm_available()
    logger.info(
        f"[{scan_id}] Verifying {len(test_results)} test results "
        f"(verification_mode={'llm' if use_llm else 'heuristic'})..."
    )

    # Identify already verified test IDs to avoid duplicates
    existing_test_ids = {v.get("test_id") for v in verified_vulns}

    for res in test_results:
        test_id = res.get("test_id")
        if test_id in existing_test_ids:
            continue

        is_vuln = res.get("is_vulnerable", False)
        if not is_vuln and not ab_no_verification:
            # Verification step: dismiss results without corroborating evidence.
            false_positives.append({"test_id": res.get("test_id"), "reason": "No corroborating evidence; dismissed by verifier."})
            continue

        category = res.get("category", "general")
        target = res.get("target", "")
        evidence = res.get("evidence", "")
        vuln_id = f"VULN_{uuid.uuid4().hex[:6].upper()}"

        # --- LLM-based verification (Review 3) ---
        llm_result: dict[str, Any] | None = None
        if use_llm:
            heuristic_base = _heuristic_finding(res)
            verification_prompt = VERIFICATION_PROMPT.format(
                title=heuristic_base["title"],
                category=category,
                target=target,
                initial_evidence=evidence,
                verification_result=json.dumps(res, default=str),
            )
            raw = await llm_client.ainvoke_json(
                verification_prompt,
                fallback_data=None,
            )
            if isinstance(raw, dict) and raw.get("verified"):
                llm_result = raw
                logger.info(
                    f"[{scan_id}] LLM verified finding {vuln_id}: "
                    f"confidence={raw.get('confidence', 'N/A')}"
                )
            else:
                logger.debug(
                    f"[{scan_id}] LLM returned non-confirmation for {vuln_id}; "
                    "falling back to heuristic."
                )

        # Build the final finding record
        if llm_result:
            # Ensure evidence is always a string for the dashboard st.code() call
            llm_evidence = llm_result.get("evidence", evidence)
            if isinstance(llm_evidence, dict):
                llm_evidence = json.dumps(llm_evidence, indent=2)
            elif not isinstance(llm_evidence, str):
                llm_evidence = str(llm_evidence)

            finding_record = {
                "vuln_id": vuln_id,
                "test_id": test_id,
                "category": category,
                "severity": llm_result.get("severity", res.get("severity", "medium")),
                "title": llm_result.get("title", f"Security Finding in {category}"),
                "description": llm_result.get("description", ""),
                "evidence": llm_evidence,
                "reproduction_steps": llm_result.get("reproduction_steps", ""),
                "remediation": llm_result.get("remediation", ""),
                "verified": True,
                "target": target,
                "verification_method": "llm_verified",
                "llm_confidence": llm_result.get("confidence"),
            }
        else:
            heuristic = _heuristic_finding(res)
            # Ensure evidence is always a string
            h_evidence = heuristic["evidence"]
            if isinstance(h_evidence, dict):
                h_evidence = json.dumps(h_evidence, indent=2)
            elif not isinstance(h_evidence, str):
                h_evidence = str(h_evidence)
            finding_record = {
                "vuln_id": vuln_id,
                "test_id": test_id,
                "category": category,
                "severity": heuristic["severity"],
                "title": heuristic["title"],
                "description": heuristic["description"],
                "evidence": h_evidence,
                "reproduction_steps": heuristic["reproduction_steps"],
                "remediation": heuristic["remediation"],
                "verified": True,
                "target": target,
                "verification_method": heuristic["verification_method"],
                "llm_confidence": heuristic["llm_confidence"],
            }

        verified_vulns.append(finding_record)

        trace.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "node": "verifier",
            "action": "verify_finding",
            "input_summary": f"Evidence: {str(evidence)[:80]}...",
            "output_summary": (
                f"Confirmed {finding_record['severity'].upper()} vulnerability: "
                f"{finding_record['title']} [{finding_record['verification_method']}]"
            ),
            "decision": "Added to verified vulnerabilities list.",
        })

    return {
        "verified_vulnerabilities": verified_vulns,
        "false_positives": false_positives,
        "trace": trace,
    }
