"""
DiagnoX Unified CLI and Runner Script.

Allows starting services, executing standalone demo scans, and running evaluations.

Usage:
    python run.py --web            # Start the backend + interactive web console (Port 8000)
    python run.py --demo           # Execute standalone end-to-end security assessment demo
    python run.py --app            # Start vulnerable testbed application (Port 5001)
    python run.py --secure-app     # Start hardened secure test application (Port 5002)
    python run.py --api            # Alias of --web (FastAPI backend + console, Port 8000)
    python run.py --evaluate       # Run evaluation benchmarks against golden dataset
"""

import argparse
import asyncio
import io
import os
import subprocess
import sys
from pathlib import Path

# Force UTF-8 on Windows stdout
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def run_demo_scan():
    """Execute a complete end-to-end autonomous security assessment scan."""
    print("=" * 75)
    print(" " * 18 + "[DIAGNOX] AUTONOMOUS SECURITY SCAN DEMO")
    print("=" * 75)

    from diagno_x.agent.graph import create_security_agent
    from diagno_x.agent.state import create_initial_state
    from diagno_x.config import settings
    from diagno_x.db.database import Database
    from test_apps.vulnerable_app.app import init_db as init_target_db

    # Initialize databases
    print("\n[1/5] Initializing Databases & TargetCorp Testbed...")
    init_target_db()
    db = Database(str(settings.db_full_path))
    db.init_db()

    import uuid
    target_url = "http://127.0.0.1:5001"
    scan_id = f"scan_demo_{uuid.uuid4().hex[:6]}"
    print(f"[+] Target application: {target_url}")
    print(f"[+] Scan ID: {scan_id}")

    # Launch background test application thread if not already running
    import threading
    import time
    import httpx
    try:
        resp = httpx.get(target_url, timeout=1.0)
    except Exception:
        print("[+] Starting in-process TargetCorp vulnerable app on http://127.0.0.1:5001...")
        from test_apps.vulnerable_app.app import app as target_app
        t = threading.Thread(target=lambda: target_app.run(host="127.0.0.1", port=5001, debug=False, use_reloader=False), daemon=True)
        t.start()
        time.sleep(1.5)

    # Seed ChromaDB knowledge base
    print("\n[2/5] Initializing ChromaDB Agentic RAG Knowledge Base...")
    try:
        from diagno_x.rag.knowledge_base import SecurityKnowledgeBase
        kb = SecurityKnowledgeBase()
        count = kb.initialize()
        print(f"[+] ChromaDB ready with {count} security knowledge chunks.")
    except Exception as e:
        print(f"[!] Notice: ChromaDB init: {e}")

    # Create initial state
    initial_state = create_initial_state(
        scan_id=scan_id,
        target_url=target_url,
        scan_config={"max_iterations": 3},
    )

    db.save_scan({
        "id": scan_id,
        "target_url": target_url,
        "status": "running",
        "created_at": "2026-10-30T18:30:00Z",
    })

    # Execute LangGraph workflow
    print("\n[3/5] Starting LangGraph Autonomous Agent (Plan -> Test -> Observe -> Verify)...")
    agent_app = create_security_agent()
    
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    final_state = loop.run_until_complete(agent_app.ainvoke(initial_state))

    verified = final_state.get("verified_vulnerabilities", [])
    traces = final_state.get("trace", [])

    print("\n[4/5] Agent Execution Traces (Observability):")
    for i, t in enumerate(traces, 1):
        print(f"  [{i}] Node: {t.get('node'):<15} | Action: {t.get('action'):<25} | Decision: {t.get('decision')}")

    print("\n[5/5] Assessment Complete! Verified Vulnerabilities Found:")
    print("-" * 75)
    print(f"{'ID':<14} | {'SEVERITY':<10} | {'CATEGORY':<25} | {'TITLE'}")
    print("-" * 75)
    for v in verified:
        print(f"{v.get('vuln_id'):<14} | {v.get('severity').upper():<10} | {v.get('category'):<25} | {v.get('title')}")
    print("-" * 75)

    report = final_state.get("report", {})
    if report:
        print(f"\n[+] Generated Report: {report.get('report_path')}")
        print(f"[+] Calculated Risk Score: {report.get('risk_score')}/10.0")

    print("\n[SUCCESS] End-to-End Demo Finished Successfully!\n")


def main():
    parser = argparse.ArgumentParser(description="DiagnoX Command Line Interface")
    parser.add_argument("--demo", action="store_true", help="Run end-to-end assessment demo")
    parser.add_argument("--app", action="store_true", help="Launch vulnerable testbed application (Port 5001)")
    parser.add_argument("--secure-app", action="store_true", help="Launch secure testbed application (Port 5002)")
    parser.add_argument("--web", action="store_true", help="Launch backend + interactive web console (Port 8000)")
    parser.add_argument("--api", action="store_true", help="Alias of --web (FastAPI backend + console, Port 8000)")
    parser.add_argument("--evaluate", action="store_true", help="Run benchmark evaluation against golden dataset")
    parser.add_argument("--ab", action="store_true", help="Run the A/B experiment (verification on vs off)")
    parser.add_argument("--port", type=int, default=8000, help="Port for the web console (default 8000)")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open the browser with --web")

    args = parser.parse_args()

    if args.demo:
        run_demo_scan()
    elif args.app:
        from test_apps.vulnerable_app.app import app, init_db
        init_db()
        print("[+] Starting Vulnerable Application on http://127.0.0.1:5001...")
        app.run(host="127.0.0.1", port=5001, debug=True)
    elif args.secure_app:
        from test_apps.secure_app.app import app, init_db
        init_db()
        print("[+] Starting Secure Application on http://127.0.0.1:5002...")
        app.run(host="127.0.0.1", port=5002, debug=False)
    elif args.web or args.api:
        import uvicorn
        port = args.port
        url = f"http://127.0.0.1:{port}"
        print("=" * 60)
        print("  DiagnoX Interactive Web Console")
        print("=" * 60)
        print(f"  Console:  {url}")
        print(f"  API docs: {url}/docs")
        print("  Tip: start a testbed too -> python run.py --app")
        print("=" * 60)
        if not args.no_browser:
            import threading
            import webbrowser
            threading.Timer(1.5, lambda: webbrowser.open(url)).start()
        uvicorn.run("api.main:app", host="127.0.0.1", port=port, reload=False)
    elif args.evaluate:
        from evaluation.evaluate import run_offline_benchmark
        run_offline_benchmark()
    elif args.ab:
        from evaluation.ab_experiment import run_ab_experiment
        run_ab_experiment()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
