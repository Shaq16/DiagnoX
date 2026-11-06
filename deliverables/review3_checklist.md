# DiagnoX: Review 3 Compliance Checklist

**Course:** Agentic AI (26CD7PEAAI) — Review 3: Prototype & Observability  
**Department:** CSE (Data Science), BMS College of Engineering  
**Guide:** Dr. Kalyan N | **Date:** 30 October 2026  
**Academic Year:** 2026-27, Semester VII

**Team:**
| USN | Name | Role |
|---|---|---|
| 1BM23CD022 | Hemanth Raj | Agent Pipeline & LLM Integration |
| 1BM23CD030 | Kushal KV | RAG & Knowledge Base |
| 1BM23CD051 | Rohan R | Security Tools & Testing |
| 1BM23CD072 | Shakthi Jashwanth | Dashboard & Evaluation |

---

## Review 3 Rubric — Prototype & Observability

| Criterion | Requirement | Implementation | File Reference | Status |
|---|---|---|---|---|
| **Prototype** | Working agent with tool use, RAG, planning | Full 6-node LangGraph agent with HTTPX, ChromaDB, Gemini LLM | `diagno_x/agent/` | DONE |
| **Tool Use** | Agent must invoke at least 2 external tools | HTTPX (`http_client.py`), SecurityChecks (`security_checks.py`), Playwright (`browser.py`), CodeScanner (`code_scanner.py`) | `diagno_x/tools/` | DONE |
| **RAG** | Retrieval-augmented generation integrated into agent | ChromaDB with OWASP Top 10 knowledge base, dynamic query formulation per attack category | `diagno_x/rag/` | DONE |
| **Planning** | Agent plans and adapts its actions | Planner node formulates test hypotheses from attack surface and RAG context, adapts per iteration | `diagno_x/agent/nodes/planner.py` | DONE |
| **Feedback Loop** | At least one observable feedback/adaptation loop | Verifier results feed back into Planner for next iteration adaptive re-testing | `diagno_x/agent/graph.py` L100-108 | DONE |
| **Observability** | Traces, logs, or screenshots of agent behavior | Full structured trace log: timestamp, node, action, input, output, decision. Streamlit Agent Trace page. | `dashboard/app.py`, `diagno_x/observability/tracer.py` | DONE |
| **README** | Repo has README with run instructions | Comprehensive README with 3-terminal setup and single-command demo | `README.md` | DONE |

---

## What to Show in the Demo

### Step 1: Launch the Stack (2 minutes)
```bash
# Terminal 1
python run.py --app        # TargetCorp vulnerable app on :5001

# Terminal 2
python run.py --api        # DiagnoX FastAPI backend on :8001

# Terminal 3
python run.py --dashboard  # Streamlit dashboard on :8501
```

### Step 2: Explain the Dashboard — Overview Page
- Show the metrics (total scans, vulnerabilities, etc.)
- Explain the architecture briefly

### Step 3: Launch a Scan (3 minutes)
- Navigate to "Launch Scan" 
- Enter `http://127.0.0.1:5001` as target
- Click "Start Autonomous Assessment"
- Point out: "The agent is now running its Plan → Test → Verify loop"

### Step 4: Show the Feedback Loop (key requirement)
- Navigate to "Agent Trace"
- Show: Recon → Attack Surface → Planner (iteration 1) → Tester → Verifier → **Planner (iteration 2)** 
- This is the feedback loop: verified findings from iteration 1 feed into iteration 2 planning

### Step 5: Show RAG in Action
- In the trace, point to the Attack Surface node: "Here, the agent queried ChromaDB for OWASP SQL injection testing criteria"
- Point to Planner node: "Here, it used the retrieved knowledge to formulate the test hypothesis"

### Step 6: Show Tool Use
- In the trace, point to Tester node: "This called HTTPClientTool which made real HTTP requests"
- Show the evidence in the findings page (actual HTTP response snippets)

### Step 7: Show Scan Results (2 minutes)
- Navigate to "Scan Results"
- Show the 6 verified vulnerabilities with severity badges
- Open one finding to show the evidence and reproduction steps

### Step 8: Show the Report
- Navigate to "Security Report"
- Show the generated Markdown report with risk score

### Step 9: Run Evaluation (optional, 1 minute)
```bash
python run.py --evaluate
```
- Shows Precision/Recall/FPR metrics

---

## Talking Points for Key Concepts

### Tool Use
> "The Tester node dispatches real HTTP payloads using our HTTPX client. For example, for SQL injection, it sends `' OR 1=1--` to the search endpoint and observes if the response contains a database syntax error. This is real empirical testing, not static analysis."

### RAG
> "Before formulating any test, the Planner queries our ChromaDB knowledge base. If it finds a search endpoint, it dynamically generates the query: 'vulnerability testing techniques for SQL injection' and retrieves OWASP-grounded testing procedures. The retrieved context then shapes the test hypothesis."

### Planning
> "The Planner node is where the agent reasons. It looks at what attack surfaces were discovered, what's been tested so far, and what the RAG knowledge says about testing those surfaces. It then generates a batch of up to 5 prioritized tests. This runs iteratively up to 10 times."

### Feedback Loop
> "This is the adaptive loop. After the Verifier confirms a vulnerability, the Planner is called again with the new context — it knows what was already tested and can formulate deeper follow-up tests. The graph edge from Verifier back to Planner is what makes this an agentic system rather than a simple script."

### Observability
> "Every single decision the agent makes is logged. You can see the timestamp, which node ran, what action it took, what the input was, what the output was, and what the agent decided to do next. This is full observability of the agentic reasoning chain."

---

## Key Files to Have Open During Demo

1. `diagno_x/agent/graph.py` — Show the feedback loop edge: `verifier → planner`
2. `diagno_x/agent/nodes/planner.py` — Show RAG query and test formulation
3. `diagno_x/agent/nodes/tester.py` — Show actual tool invocations
4. `diagno_x/rag/knowledge_base.py` — Show ChromaDB query
5. `dashboard/app.py` — Already open in browser

---

## Quick Answers to Likely Questions

**Q: What happens if the Gemini API key is unavailable?**  
A: The system falls back to deterministic heuristic reasoning. The agent still runs and detects vulnerabilities using pre-programmed patterns. The LLM is used to enrich and refine, not as a hard dependency.

**Q: How does the RAG actually improve test quality?**  
A: Without RAG, the Planner only knows generic patterns. With RAG, it retrieves specific OWASP testing criteria — for example, it learns to test for SQL injection not just with single quotes, but also with boolean-based payloads and time-based injection patterns.

**Q: What is the stopping condition?**  
A: Two conditions: either all attack surface vectors have been tested (no more untested targets), or the iteration limit is reached (default: 10 iterations). Both conditions route to the Reporter node.

**Q: How do you ensure non-destructive testing?**  
A: All payloads are read-only. SQL injection uses SELECT-based queries. IDOR testing reads existing records. We never execute DROP, DELETE, or UPDATE. The config enforces `destructive_testing: false`.

**Q: What's the false positive elimination mechanism?**  
A: The Verifier node checks whether the test result contains definitive evidence signatures. For SQL injection, it checks for actual database error strings. For IDOR, it checks whether a different user's private data was returned. Findings that don't meet the evidence threshold are discarded as false positives.

