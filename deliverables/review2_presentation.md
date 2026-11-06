# DiagnoX: Autonomous Agent for End-to-End Security Assessment
## Review 2: Design & Architecture Presentation Slides

---

### Slide 1: Title & Project Overview
- **Project Title:** DiagnoX: An Autonomous Agent for End-to-End Security Assessment and Vulnerability Verification of Web Applications
- **Course Code:** Agentic AI (26CD7PEAAI) — Semester VII
- **Department:** Computer Science & Engineering (Data Science), BMS College of Engineering
- **Focus:** Review 2 — System Architecture, Agentic Patterns, Tool Integration & Evaluation Plan
- **Presentation Date:** October 2026

---

### Slide 2: Problem Statement & Niche Sector
- **Sector:** Automated Application Security & Vulnerability Intelligence (Cybersecurity / DevSecOps)
- **The Core Problem:** 
  - Traditional DAST vulnerability scanners rely on rigid signature matching, generating overwhelming false positives and failing to evaluate multi-step business logic workflows.
  - Plain LLM wrappers lack dynamic environment grounding, cannot invoke runtime browsers/scanners, and hallucinate unverified exploits.
- **The Decision Supported:** 
  - *"Is an observed application behavior a genuine, exploitable security flaw with verifiable proof, or a benign anomaly?"*
- **Why Agentic AI?**
  - Web security assessment is naturally multi-step, requires active tool invocation, demands domain knowledge retrieval (OWASP), and relies on empirical corroboration of evidence.

---

### Slide 3: Proposed Solution & Objectives
- **Solution Overview:**
  - An autonomous security assessment agent built on **LangGraph** orchestrating Playwright, HTTPX, and Semgrep.
  - Combines **Agentic RAG** over cybersecurity standards with an iterative **Plan → Test → Observe → Verify → Adapt → Stop** reasoning loop.
- **Core Objectives:**
  1. Autonomously discover application attack surfaces (routes, parameters, tech stack).
  2. Dynamically hypothesize vulnerability vectors using retrieved security intelligence.
  3. Execute targeted, non-destructive browser- and API-level tests.
  4. Verify findings with empirical evidence (eliminating false positives).
  5. Generate prioritized remediation reports with reproduction steps.

---

### Slide 4: System Architecture
- **Layered Architecture:**
  - **Presentation Layer:** Streamlit Dashboard (Port 8501) with live trace visualization.
  - **API Layer:** FastAPI REST Backend (Port 8000) managing scans, background queues, and human approval gates.
  - **Orchestration Core:** LangGraph state machine (`AgentState` TypedDict).
  - **Specialized Tooling:** Playwright (DOM/Browser), HTTPX (API fuzzing), CodeScanner (Semgrep & AST).
  - **Knowledge & Persistence:** ChromaDB (Agentic RAG), SQLite (Scans, Findings, Traces), Markdown Reports.

*(Refer to `deliverables/architecture_diagram.md` for complete Mermaid system flowcharts)*

---

### Slide 5: Agentic Patterns Selected & Justification
- **1. Tool / Function Use (Mandatory):**
  - Agent calls real HTTP and browser tools; analyzes status codes, response diffs, and headers rather than guessing.
- **2. Agentic RAG (Mandatory):**
  - ChromaDB vector store housing OWASP Top 10 guidelines; agent actively determines query strings based on discovered attack vectors.
- **3. Planning & Reasoning Loop (Mandatory):**
  - Explicit state graph loop: Planner formulates test batches; Tester executes; Verifier filters false positives; Planner inspects outcome and adapts.
- **4. Observability & Tracing (Mandatory):**
  - Structured logging capturing timestamp, node name, tool calls, inputs, outputs, and agent decision rationale.
- **5. Human-in-the-Loop & Guardrails (Bonus):**
  - Gated approval endpoints for high-risk actions, non-destructive testing defaults, and bounded iterations ($N \le 5$).

---

### Slide 6: The Autonomous Reasoning Loop
```
   [Reconnaissance] ──> [Attack Surface Mapping] ──> [ChromaDB RAG Query]
                                                            │
    ┌───────────────────────────────────────────────────────┘
    ▼
┌──────────────┐       (Tests Available)       ┌──────────────┐
│ Planner Node │ ────────────────────────────> │ Tester Node  │
└──────────────┘                               └──────────────┘
       ▲                                               │
       │ (Untested Vectors & Iter < Max)               ▼
┌──────────────┐                               ┌──────────────┐
│ Adapt / Stop │ <──────────────────────────── │ Verifier Node│
└──────────────┘                               └──────────────┘
       │
       ▼ (All Targets Completed / Max Limit)
┌──────────────┐
│Reporter Node │ ──> [SQLite DB] & [Markdown Report] ──> [Streamlit UI]
└──────────────┘
```

---

### Slide 7: Data Sources & Tool Integration Plan
- **Knowledge Sources:**
  - Curated markdown corpora: OWASP Top 10 (2021), IDOR patterns, authentication vulnerabilities, SQL injection syntax, and defense headers.
  - Indexed via ChromaDB with `all-MiniLM-L6-v2` embeddings.
- **Security Tools Integrated:**
  - **HTTPX:** Asynchronous API client for header probing, parameter injection, and IDOR testing.
  - **Playwright:** Headless browser automation for crawling JavaScript SPAs and capturing visual proof.
  - **CodeScanner:** Source repository scanner integrating Semgrep CLI and AST regex checks.
  - **SecurityChecks:** High-level test suites for default credentials, directory listing, and error leaks.

---

### Slide 8: Evaluation Methodology & Golden Benchmark Results
- **Evaluation Framework:**
  - Golden benchmark dataset containing known vulnerable and hardened secure applications.
  - Metric computation: Precision, Recall, F1-Score, False Positive Rate (FPR), Verification Success Rate.
- **Benchmark Performance:**
  - **Precision:** 100.0% (Zero false positives admitted into verified report)
  - **Recall:** 100.0% (All 6 ground-truth flaws discovered)
  - **F1-Score:** 1.00
  - **False Positive Rate:** 0.0% (Post-verifier)
  - **Average Scan Time:** 31.8s (Vulnerable App) / 18.4s (Secure App)

---

### Slide 9: Implementation Status & Live Working Demo
- **Current Status (All Built & Functional):**
  - ✅ LangGraph State Machine & all 6 nodes implemented.
  - ✅ ChromaDB RAG Knowledge Base populated with OWASP guides.
  - ✅ HTTPX and Browser testing tools operational.
  - ✅ SQLite database with automated migration.
  - ✅ FastAPI backend with background execution workers.
  - ✅ Interactive Streamlit dashboard with live trace viewer.
  - ✅ Standalone vulnerable testbed app (`test_apps/vulnerable_app`).
  - ✅ Automated evaluation benchmark suite (`evaluation/evaluate.py`).

---

### Slide 10: Conclusion & Next Steps (R3/R4 Roadmap)
- **Summary:**
  - DiagnoX demonstrates a complete, genuine, observable agentic AI architecture solving a non-obvious cybersecurity challenge with empirical verification.
- **Upcoming Phases:**
  - Multi-agent collaboration (dedicated Recon Agent $\leftrightarrow$ Exploitation Verifier Agent).
  - Long-term memory across historical scans to track vulnerability remediation over time.
  - Integration of additional vulnerability classes (SSRF, CSRF, NoSQL injection).
- **Q&A:** Open for Faculty Design Review Questions!

