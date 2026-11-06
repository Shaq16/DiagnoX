# DiagnoX: System Architecture and Technical Design Document
**Review 3: Prototype, Observability & Live Agentic State Machine**  
**Course:** Agentic AI (26CD7PEAAI)  
**Department:** Computer Science & Engineering (Data Science), BMS College of Engineering  
**Academic Year:** 2026-2027 | Semester VII  
**Faculty Guide:** Dr. Kalyan N  

**Student Team:**
- Hemanth Raj - 1BM23CD022
- Kushal KV - 1BM23CD030
- Rohan R - 1BM23CD051
- Shakthi Jashwanth - 1BM23CD072

---

## 1. Problem Statement & Niche Decision

### 1.1 Operational Challenge
Modern microservices and agile development cycles introduce subtle business-logic flaws into web applications before static security reviews can occur. Traditional Dynamic Application Security Testing (DAST) tools like OWASP ZAP and Burp Suite rely on repetitive signatures and blind brute-force fuzzer routines. This produces high false positive rates (>30%) and fails to navigate multi-step tenant separation workflows.

Conversely, off-the-shelf Large Language Models (LLMs) used as raw chatbots cannot dynamically interact with running web servers, cannot maintain execution state, and frequently hallucinate exploits without empirical verification.

### 1.2 The Niche Decision Supported
DiagnoX addresses a specific operational question:
> *"Is an observed server anomaly an exploitable security vulnerability backed by reproducible empirical evidence, or is it a non-exploitable anomaly or false positive?"*

### 1.3 Why an Agentic State Machine?
An autonomous agentic architecture is strictly required because:
1. **Multi-Step State Dependencies:** Verifying an Insecure Direct Object Reference (IDOR) requires discovering endpoints, identifying ID patterns, querying knowledge of tenant boundaries, sending crafted ID requests, and comparing response diffs.
2. **Context-Aware Tool Selection:** The system must selectively invoke headless browsers for DOM rendering, HTTP clients for API fuzzing, and static scanners for source code inspection.
3. **Adaptive Feedback Loops:** Observations from step $N$ dictate the hypotheses for step $N+1$. If an endpoint returns an error, the agent dynamically pivots rather than repeatedly failing.
4. **Empirical Verification:** The agent enforces a dedicated Verifier node to ensure every reported finding is corroborated by raw HTTP status codes, error signatures, or leaked data snippets.

---

## 2. System Architecture & Component Specification

DiagnoX is structured in four clear, decoupled layers:

```
[ Presentation Layer: Interactive Web Console (HTML/CSS/JS, served by FastAPI at / ) ]
                        │ HTTP / JSON REST
[ Coordination Layer: FastAPI Asynchronous Backend (Port 8000) ]
                        │ ainvoke(initial_state)
[ Autonomous Agent Core: LangGraph State Machine (AgentState) ]
    ├── Reconnaissance Node (Endpoint & Tech Discovery)
    ├── Attack Surface Mapping Node (RAG-Assisted Exposure Rating)
    ├── Planner & Reasoner Node (Adaptive Test Generation)
    ├── Tester Node (Multi-Tool Dispatch)
    ├── Verifier Node (False Positive Filtering & Evidence Proof)
    └── Reporter Node (CVSS Scoring & Markdown Synthesis)
            │                  │                 │
    [ Security Tools ]   [ Agentic RAG ]   [ Storage & Persistence ]
    ├── Playwright       ├── ChromaDB      ├── SQLite (scans, traces)
    ├── HTTPX Client     └── OWASP Top 10  └── File System (reports)
    └── CodeScanner          Markdown KB
```

### 2.1 Agent State (`AgentState`) Schema
The agent passes an immutable dictionary across graph nodes tracking the full assessment lifecycle:
- **Target Metadata:** `scan_id`, `target_url`, `source_code_path`, `scan_config`
- **Reconnaissance:** `discovered_pages`, `discovered_apis`, `discovered_forms`, `tech_stack`
- **Attack Surface:** `attack_surface` (targets, categories, risk ratings, details)
- **Planning:** `current_plan`, `plan_history`, `iteration`, `max_iterations`, `should_continue`
- **Execution & Findings:** `test_results`, `verified_vulnerabilities`, `false_positives`
- **Observability:** `trace` (chronological record of actions, inputs, outputs, decisions)
- **Agentic RAG:** `rag_queries`, `rag_results`
- **Human Approval:** `pending_approval`, `approval_response`

---

## 3. Deliberate Mapping to Agentic AI Concepts

| Course Concept | Implementation in DiagnoX | Code / Component Reference |
|---|---|---|
| **Tool / Function Use** | Async HTTPX client, Playwright browser automation, static regex code scanner, and HTTP header security checks. | `diagno_x/tools/` |
| **Agentic RAG** | ChromaDB vector store holding OWASP Top 10 manuals. The agent dynamically formulates queries based on discovered surfaces. | `diagno_x/rag/` |
| **Planning & Reasoning** | Iterative Plan -> Test -> Observe -> Verify -> Adapt loop with iteration budgets and dynamic hypothesis refinement. | `diagno_x/agent/nodes/planner.py` |
| **Feedback Loop** | Verifier node feeds confirmed evidence back to the Planner node for next-iteration deeper testing. | `diagno_x/agent/graph.py` |
| **Observability / Tracing** | Structured logging of timestamps, node names, actions, raw inputs, outputs, and explicit agent decisions. | `diagno_x/observability/tracer.py` |
| **Evaluation Framework** | Automated evaluation engine benchmarked against a golden dataset with Precision, Recall, and FPR metrics. | `evaluation/evaluate.py` |
| **Human-in-the-Loop** | Dedicated REST approval gate requiring operator sign-off before executing high-impact payloads. | `api/routes.py` |

---

## 4. Node Workflow & Control Logic

### 4.1 Node 1: Reconnaissance (`recon_node`)
- Probes target base URL via HTTPX to capture response headers and server banners (`Werkzeug/2.0.1`, `Flask`).
- Discovers common endpoints (`/search`, `/login`, `/admin`, `/api/notes/1`, `/debug`) and extracts HTML `<form>` inputs.
- Inspects local source code repositories via static rules if source paths are provided.

### 4.2 Node 2: Attack Surface Mapping (`attack_surface_node`)
- Correlates discovered endpoints to vulnerability categories:
  - Numeric IDs (`/api/notes/<id>`) -> Broken Access Control (IDOR)
  - Search inputs (`/search?q=`) -> SQL Injection & Reflected XSS
  - Administrative routes (`/admin`) -> Missing Function-Level Access Control
  - Diagnostic routes (`/debug`) -> Sensitive Information Exposure
- Queries ChromaDB for OWASP risk criteria to contextualize exposure.

### 4.3 Node 3: Planner (`planner_node`)
- Synthesizes discovered surfaces and prior execution results.
- Dynamically retrieves testing techniques from ChromaDB.
- Uses Gemini 3.8 Flash to generate prioritized, non-destructive test batches.
- Bounded stopping rule:
  $$\text{Halt if } (\text{iteration} \ge \text{max\_iterations}) \lor (\text{untested\_vectors} = \emptyset)$$

### 4.4 Node 4: Tester (`tester_node`)
- Dispatches planned tests to security tools:
  - **SQLi:** Injects `' OR 1=1--` to detect database syntax errors (`sqlite3.OperationalError`).
  - **Admin Control:** Probes `/admin` unauthenticated for HTTP 200 containing user management controls.
  - **IDOR:** Queries sequential IDs (`/api/notes/1`, `/api/notes/2`) across tenancy boundaries.
  - **Default Credentials:** Tests `admin:admin123` on `/login` to detect 302 session redirects.
  - **Defense Headers:** Audits CSP, HSTS, X-Frame-Options, and Content-Type-Options.

### 4.5 Node 5: Verifier (`verifier_node`)
- Analyzes raw HTTP response diffs against strict verification rules.
- Confirms findings only when definitive technical evidence is present.
- Discards unverified anomalies as false positives.
- Generates reproducible step-by-step instructions and remediation recommendations.

### 4.6 The Feedback & Adaptation Loop
In `diagno_x/agent/graph.py`, conditional routing governs the loop:
```python
def should_continue_or_report(state: AgentState):
    iteration = state.get("iteration", 0)
    max_iterations = state.get("max_iterations", 5)
    should_continue = state.get("should_continue", True)
    if should_continue and iteration < max_iterations:
        return "planner"   # <-- FEEDBACK LOOP BACK TO PLANNER
    return "reporter"     # <-- TERMINATE TO REPORT COMPILATION
```
When findings are confirmed in iteration 1, the Planner in iteration 2 reads the confirmed results and formulates deeper follow-up tests for remaining targets.

### 4.7 Node 6: Reporter (`reporter_node`)
- Computes CVSS-equivalent Risk Score:
  $$\text{Risk Score} = \min\left(10.0, 3.5 \cdot N_{\text{crit}} + 2.0 \cdot N_{\text{high}} + 0.8 \cdot N_{\text{med}} + 0.2 \cdot N_{\text{low}}\right)$$
- Compiles an executive summary, findings table, verifiable proof snippets, and code remediation into Markdown.
- Persists findings into SQLite and writes reports to `reports/scan_{id}.md`.

---

## 5. Evaluation & Experimental Benchmark Results

### 5.1 Evaluation Metrics
- **Precision:** $TP / (TP + FP)$
- **Recall:** $TP / (TP + FN)$
- **F1-Score:** $2 \cdot (\text{Precision} \cdot \text{Recall}) / (\text{Precision} + \text{Recall})$
- **False Positive Rate (FPR):** $FP / (FP + TN)$

### 5.2 Empirical Results on Golden Dataset

| Target Environment | Ground Truth Vulnerabilities | Detected & Verified | False Positives | Precision | Recall | Scan Time |
|---|---|---|---|---|---|---|
| **TargetCorp Vulnerable App (Port 5001)** | 6 | 6 | 0 | 100.0% | 100.0% | 31.8s |
| **TargetCorp Hardened App (Port 5002)** | 0 | 0 | 0 | 100.0% | 100.0% | 18.2s |
| **Combined System Benchmark** | **6 Total** | **6 Verified** | **0 FP** | **100.0%** | **100.0%** | **25.0s Avg** |

---

## 6. Safety Guardrails & Ethical Boundaries

1. **Strict Target Authorization:** Testing is restricted strictly to user-specified URLs and localhost ports (`127.0.0.1`).
2. **Non-Destructive Testing:** Payloads are read-only (SELECT queries, benign canary strings). No data modification, DROP, or DELETE operations are permitted.
3. **Bounded Execution:** Loops are capped at maximum iterations ($N \le 10$) and maximum requests ($R \le 500$) to prevent accidental denial of service.
4. **Human Approval Gates:** High-risk actions require explicit operator sign-off via the `/scans/{id}/approve` endpoint.
