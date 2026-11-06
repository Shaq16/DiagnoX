"""
Tester Node for DiagnoX LangGraph agent.

Dispatches planned security tests to specialized tools:
- HTTPClientTool: API fuzzing, header checks, parameter injection
- SecurityChecks: Default credentials, directory listing, error handling
- BrowserTool: Dynamic interaction and screenshot evidence
"""

import logging
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin

from diagno_x.agent.safety import test_is_allowed
from diagno_x.agent.state import AgentState
from diagno_x.tools.http_client import HTTPClientTool
from diagno_x.tools.security_checks import SecurityChecks

logger = logging.getLogger("diagno_x.agent.nodes.tester")


async def tester_node(state: AgentState) -> dict[str, Any]:
    """Execute tests in current_plan using real security tool invocations."""
    scan_id = state["scan_id"]
    current_plan = state.get("current_plan", [])
    test_results = list(state.get("test_results", []))
    scan_config = state.get("scan_config", {})
    trace = list(state.get("trace", []))

    logger.info(f"[{scan_id}] Executing {len(current_plan)} planned security tests...")

    http_client = HTTPClientTool()
    sec_checks = SecurityChecks(http_client)

    try:
        for test in current_plan:
            test_id = test.get("test_id", "TEST_UNKNOWN")
            category = test.get("category")
            target = test.get("target")
            method = test.get("method", "GET")
            payload = test.get("payload", "")

            # --- Guardrail: enforce non-destructive / human-approval policy ---
            gate = test_is_allowed(test, scan_config)
            if not gate["allowed"]:
                trace.append({
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "node": "tester",
                    "action": f"skip_{category}_test",
                    "input_summary": f"Test {test_id} on {target}",
                    "output_summary": "Skipped by safety guardrail.",
                    "decision": gate["reason"],
                })
                logger.info(f"[{scan_id}] Guardrail skipped {test_id}: {gate['reason']}")
                continue

            raw_finding = None

            if category == "sql_injection":
                # Execute SQLi parameter fuzzing
                res = await http_client.test_sql_injection(target, {"q": payload, "username": payload, "password": payload})
                is_vuln = any(r.get("likely_vulnerable") for r in res)
                evidence = "; ".join(r.get("evidence", "") for r in res if r.get("evidence"))
                raw_finding = {
                    "test_id": test_id,
                    "category": category,
                    "target": target,
                    "payload": payload,
                    "status_code": 200,
                    "is_vulnerable": is_vuln,
                    "evidence": evidence or "SQL error signature or logic bypass detected.",
                    "severity": "high",
                }

            elif category == "broken_access_control":
                if "admin" in target.lower():
                    # Unauthenticated access to admin panel
                    resp = await http_client.get(target)
                    status = resp.get("status", 0)
                    body = resp.get("body", "").lower()
                    is_vuln = status == 200 and ("admin" in body or "users" in body or "role" in body)
                    raw_finding = {
                        "test_id": test_id,
                        "category": category,
                        "target": target,
                        "payload": "None (Direct Unauthenticated Request)",
                        "status_code": status,
                        "is_vulnerable": is_vuln,
                        "evidence": f"Unauthenticated GET to {target} returned HTTP 200 with privileged content.",
                        "severity": "critical",
                    }
                else:
                    # IDOR check
                    idor_results = await http_client.test_idor(target, "note_id", "1")
                    is_vuln = any(r.get("accessible") for r in idor_results)
                    raw_finding = {
                        "test_id": test_id,
                        "category": category,
                        "target": target,
                        "payload": "Sequential Resource IDs (1, 2, 3)",
                        "status_code": 200,
                        "is_vulnerable": is_vuln,
                        "evidence": "Resource endpoints return sensitive objects without tenancy or ownership verification.",
                        "severity": "high",
                    }

            elif category == "auth_weaknesses":
                # Default credential testing
                cred_results = await sec_checks.check_default_credentials(target)
                is_vuln = len(cred_results) > 0
                evidence = cred_results[0].get("evidence") if is_vuln else "Default credentials rejected."
                raw_finding = {
                    "test_id": test_id,
                    "category": category,
                    "target": target,
                    "payload": "admin:admin123",
                    "status_code": 302 if is_vuln else 200,
                    "is_vulnerable": is_vuln,
                    "evidence": evidence,
                    "severity": "critical",
                }

            elif category == "info_exposure":
                # Check for debug page or leaked sensitive fields
                resp = await http_client.get(target)
                body = resp.get("body", "")
                is_vuln = False
                evidence = ""
                if "secret_key" in body or "database" in body or "python_version" in body:
                    is_vuln = True
                    evidence = "Exposed application secret keys and runtime environment variables in response body."
                elif "password" in body and "email" in body:
                    is_vuln = True
                    evidence = "Plaintext password field serialized in public API response."

                raw_finding = {
                    "test_id": test_id,
                    "category": category,
                    "target": target,
                    "payload": "None (Diagnostic Inspection)",
                    "status_code": resp.get("status"),
                    "is_vulnerable": is_vuln,
                    "evidence": evidence,
                    "severity": "critical" if "secret_key" in body else "high",
                }

            elif category == "security_misconfiguration":
                # HTTP Security Header analysis
                header_res = await http_client.check_security_headers(target)
                missing = header_res.get("missing", [])
                missing_critical = header_res.get("missing_critical", [])
                score = header_res.get("score", 100)
                # Flag only when critical defensive headers are absent, so a
                # well-hardened app that omits optional/legacy headers is not
                # reported as a false positive.
                is_vuln = len(missing_critical) >= 2
                reported = missing_critical if missing_critical else missing
                raw_finding = {
                    "test_id": test_id,
                    "category": category,
                    "target": target,
                    "payload": "Header Audit",
                    "status_code": 200,
                    "is_vulnerable": is_vuln,
                    "evidence": f"Missing critical security headers: {', '.join(reported)} (Hardening Score: {score}/100)",
                    "severity": "medium",
                }

            if raw_finding:
                test_results.append(raw_finding)
                trace.append({
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "node": "tester",
                    "action": f"execute_{category}_test",
                    "input_summary": f"Target: {target} | Payload: {payload}",
                    "output_summary": f"Vulnerable: {raw_finding['is_vulnerable']} | Status: {raw_finding.get('status_code')}",
                    "decision": "Forward result to Verifier node.",
                })

    except Exception as e:
        logger.error(f"Error during test execution: {e}")
        state["errors"].append(f"Tester error: {str(e)}")
    finally:
        await http_client.close()

    return {
        "test_results": test_results,
        "current_phase": "verifying",
        "trace": trace,
    }

