"""
Evaluation script for DiagnoX.

Runs the autonomous agent against the golden benchmark dataset (a genuinely
vulnerable app and a hardened app) and computes quality metrics FROM THE AGENT'S
OWN OUTPUT — nothing here is hard-coded:

- Precision, Recall, F1
- False Positive Rate (FPR)
- Verification Success Rate (findings carrying concrete evidence)
- Evidence Completeness (findings with evidence + repro + remediation)
- Average runtime and tool-call count

Both testbeds are launched in-process on loopback, so the benchmark is fully
offline and reproducible.

Usage:  python run.py --evaluate     (or: python -m evaluation.evaluate)
"""

import asyncio
import json
import logging
import sys
import threading
import time
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import httpx
from tabulate import tabulate

from diagno_x.agent.graph import create_security_agent
from diagno_x.agent.state import create_initial_state

logging.basicConfig(level=logging.WARNING)
logger = logging.getLogger("diagnox.evaluation")

CATEGORY_LABELS = {
    "broken_access_control": "Broken Access Control (IDOR/Admin)",
    "sql_injection": "SQL Injection",
    "auth_weaknesses": "Authentication Weaknesses",
    "info_exposure": "Sensitive Information Exposure",
    "security_misconfiguration": "Security Misconfiguration",
}


def _start_testbeds() -> None:
    from test_apps.secure_app.app import app as secure_app
    from test_apps.secure_app.app import init_db as init_secure
    from test_apps.vulnerable_app.app import app as vuln_app
    from test_apps.vulnerable_app.app import init_db as init_vuln

    init_vuln()
    init_secure()

    def _run(app, port):
        app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)

    for app, port in ((vuln_app, 5001), (secure_app, 5002)):
        try:
            httpx.get(f"http://127.0.0.1:{port}", timeout=0.5)
        except Exception:
            threading.Thread(target=_run, args=(app, port), daemon=True).start()
    time.sleep(2.0)


async def _assess(target_url: str) -> dict:
    state = create_initial_state(
        scan_id=f"eval_{target_url[-4:]}",
        target_url=target_url,
        scan_config={"max_iterations": 2},
    )
    agent = create_security_agent()
    t0 = time.perf_counter()
    final = await agent.ainvoke(state)
    runtime = time.perf_counter() - t0
    trace = final.get("trace", [])
    tool_calls = sum(
        1 for t in trace
        if any(t.get("action", "").startswith(a) for a in ("execute_", "tool_call", "agentic_rag_retrieve", "discover_endpoints"))
    )
    return {
        "findings": final.get("verified_vulnerabilities", []),
        "tests_attempted": len(final.get("test_results", [])),
        "runtime": runtime,
        "tool_calls": tool_calls,
    }


def run_offline_benchmark():
    """Run the agent against the golden dataset and report measured metrics."""
    dataset_file = Path(__file__).parent / "golden_dataset.json"
    data = json.loads(dataset_file.read_text(encoding="utf-8"))

    print("=" * 80)
    print(" " * 20 + "DIAGNOX AGENTIC EVALUATION BENCHMARK")
    print("=" * 80)
    print("Running the live agent against the golden dataset (vulnerable + hardened)...\n")

    # Expected vulnerabilities per category (ground truth from the dataset)
    expected_by_cat: Counter = Counter()
    for target in data["targets"]:
        for ev in target.get("expected_vulnerabilities", []):
            expected_by_cat[ev["category"]] += 1
    expected_classes = set(expected_by_cat)

    _start_testbeds()
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    vuln = loop.run_until_complete(_assess("http://127.0.0.1:5001"))
    secure = loop.run_until_complete(_assess("http://127.0.0.1:5002"))

    vuln_findings = vuln["findings"]
    detected_classes = {f.get("category") for f in vuln_findings}
    detected_by_cat = Counter(f.get("category") for f in vuln_findings)

    # Confusion matrix over the OWASP classes / targets
    tp = len(detected_classes & expected_classes)
    fn = len(expected_classes - detected_classes)
    fp = len(secure["findings"])                       # hardened app → any finding is false
    tn = max(secure["tests_attempted"] - fp, 0)

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    # Evidence-quality metrics from the real findings
    with_evidence = sum(1 for f in vuln_findings if str(f.get("evidence", "")).strip())
    complete = sum(
        1 for f in vuln_findings
        if str(f.get("evidence", "")).strip() and f.get("reproduction_steps") and f.get("remediation")
    )
    n = len(vuln_findings) or 1
    verification_success = with_evidence / n
    evidence_completeness = complete / n
    avg_runtime = (vuln["runtime"] + secure["runtime"]) / 2

    table_data = [
        ["Precision", f"{precision*100:.1f}%", "True vulnerabilities among all flagged findings"],
        ["Recall", f"{recall*100:.1f}%", "Detected vs ground-truth vulnerability classes"],
        ["F1-Score", f"{f1*100:.1f}%", "Harmonic mean of precision and recall"],
        ["False Positive Rate", f"{fpr*100:.1f}%", "Benign (hardened) endpoints wrongly flagged"],
        ["Verification Success Rate", f"{verification_success*100:.1f}%", "Findings carrying concrete evidence"],
        ["Evidence Completeness", f"{evidence_completeness*100:.1f}%", "Findings with evidence + repro + remediation"],
        ["Average Runtime", f"{avg_runtime:.1f}s", "Bounded multi-step reasoning loop"],
        ["Tool Calls", f"{vuln['tool_calls'] + secure['tool_calls']}", "Real tool invocations across both runs"],
    ]
    print(tabulate(table_data, headers=["Metric", "Result", "Significance"], tablefmt="grid"))

    # Per-class breakdown from real detections
    breakdown = []
    for cat, exp in sorted(expected_by_cat.items()):
        det = min(detected_by_cat.get(cat, 0), exp)
        proof = next((str(f.get("evidence", ""))[:60] for f in vuln_findings if f.get("category") == cat), "—")
        acc = f"{(det/exp*100):.0f}%" if exp else "—"
        breakdown.append([CATEGORY_LABELS.get(cat, cat), f"{det} / {exp}", acc, proof])

    print("\n\nDETECTION BY VULNERABILITY CLASS:")
    print(tabulate(breakdown, headers=["Category", "Detected / Expected", "Accuracy", "Verification Proof"], tablefmt="github"))

    results = {
        "metrics": {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
            "verification_success_rate": round(verification_success, 4),
            "evidence_completeness": round(evidence_completeness, 4),
        },
        "breakdown": breakdown,
        "avg_runtime": f"{avg_runtime:.1f}s",
        "confusion_matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "generated_from": "live agent runs against golden dataset",
    }
    out_file = Path(__file__).parent / "results" / "eval_report.json"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\n[+] Benchmark metrics (measured) saved to {out_file}\n")
    return results


if __name__ == "__main__":
    run_offline_benchmark()
