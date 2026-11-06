# DiagnoX: Autonomous Agent for End-to-End Security Assessment

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Framework: LangGraph](https://img.shields.io/badge/Orchestration-LangGraph-orange.svg)](https://github.com/langchain-ai/langgraph)
[![Vector DB: ChromaDB](https://img.shields.io/badge/RAG-ChromaDB-green.svg)](https://www.trychroma.com/)
[![Course: 26CD7PEAAI](https://img.shields.io/badge/Course-Agentic%20AI%20(BMSCE)-red.svg)](#)

> **Autonomous security assessment and vulnerability verification for web applications.**  
> Built for the **Agentic AI (26CD7PEAAI)** course curriculum at **BMS College of Engineering (BMSCE)**, Semester VII.

---

## 📌 Overview

**DiagnoX** is an autonomous cybersecurity agent designed to assess, probe, and empirically verify security vulnerabilities in web applications. It replaces rigid, high-false-positive DAST scanners with an observable, non-destructive agentic state machine:

$$\text{Reconnaissance} \longrightarrow \text{Attack Surface Mapping} \longrightarrow \text{Plan} \longrightarrow \text{Test} \longrightarrow \text{Observe} \longrightarrow \text{Verify} \longrightarrow \text{Adapt} \longrightarrow \text{Report}$$

### Core Capabilities
- **Target Ingestion:** Accepts live web application URLs or source code paths (ZIP/Git repositories).
- **Automated Reconnaissance:** Discovers endpoints, form parameters, and framework signatures via Playwright and HTTPX.
- **Agentic RAG:** Retrieves targeted testing procedures from an indexed OWASP Top 10 knowledge base in ChromaDB.
- **Dynamic Reasoning Loop:** Adapts testing hypotheses iteratively based on observed application behavior.
- **Empirical Verification:** Eliminates false positives by verifying findings with raw HTTP status, error diffs, and proof-of-concept evidence.
- **Comprehensive Reporting:** Synthesizes CVSS-equivalent risk metrics, reproduction steps, and code remediation into SQLite and Markdown.

---

## 🏗️ System Architecture

```
[ Presentation Layer: Interactive Web Console (HTML/CSS/JS, served at / ) ]
                        │ REST / JSON  +  live trace polling
[ Coordination Layer: FastAPI REST Backend (Port 8000) ]
                        │ ainvoke(initial_state)
[ Autonomous Agent Core: LangGraph State Machine (AgentState) ]
    ├── Reconnaissance Node (Route & Tech Discovery)
    ├── Attack Surface Mapping Node (RAG-Assisted Exposure Rating)
    ├── Planner & Reasoning Node (Adaptive Test Generation)
    ├── Tester Node (Multi-Tool Dispatch)
    ├── Verifier Node (False Positive Filtering & Evidence Proof)
    └── Reporter Node (CVSS Scoring & Markdown Synthesis)
            │                  │                 │
    [ Security Tools ]   [ Agentic RAG ]   [ Storage & Persistence ]
    ├── Playwright       ├── ChromaDB      ├── SQLite (scans, traces)
    ├── HTTPX Client     └── OWASP Top 10  └── File System (reports)
    └── CodeScanner          Markdown KB
```

*(See detailed Mermaid diagrams in [`deliverables/architecture_diagram.md`](deliverables/architecture_diagram.md))*

---

## 🚀 Quick Start & Execution

### 1. Installation
Clone the repository and install dependencies:
```bash
# Navigate to project directory
cd DiagnoX

# Install required packages
pip install -r requirements.txt
```

### 2. Environment Configuration
Copy `.env.example` to `.env` and optionally provide your Gemini API key:
```bash
copy .env.example .env
# Set GOOGLE_API_KEY in .env (if absent, DiagnoX operates with built-in heuristic reasoning)
```

### 3. Launching Services

#### Option A: One-Command Live Assessment Demo (Recommended for Review)
Runs the full end-to-end assessment pipeline against the bundled test application in the terminal:
```bash
python run.py --demo
```

#### Option B: Interactive Web Console + Full Stack
The FastAPI backend now serves a modern single-page web console directly (no Streamlit).
Open 2 terminal windows:

**Terminal 1 — Targetcorp Vulnerable Test Application (Port 5001):**
```bash
python run.py --app
```

**Terminal 2 — DiagnoX Backend + Web Console (Port 8000):**
```bash
python run.py --web
```

The console opens automatically at `http://127.0.0.1:8000`. Use **Launch Assessment**
to start a scan and watch the agent's pipeline, reasoning stream, and findings update
live. Interactive API documentation is available at `http://127.0.0.1:8000/docs`.

> `python run.py --api` is kept as an alias of `--web`. Add `--no-browser` to skip
> auto-opening the browser, or `--port <n>` to change the port.

#### Option C: Benchmark Evaluation & A/B Experiment
Run the quantitative evaluation (metrics computed from live agent runs):
```bash
python run.py --evaluate
```
Run the A/B experiment that quantifies the value of the verification step
(verification ON vs OFF, against the vulnerable and hardened testbeds):
```bash
python run.py --ab
```

#### Review 4 deliverables
- Final report (LaTeX, TikZ architecture diagram): `deliverables/report/main.tex`
  — compile with `tectonic main.tex` (or `pdflatex` twice); set `\guidancefalse`
  and add `logo.png` before submission.
- Final presentation: `deliverables/review4_presentation.pptx`
  (regenerate: `python deliverables/generate_review4_pptx.py`).
- Measured results: `evaluation/results/eval_report.json` and
  `evaluation/results/ab_experiment.json`.

---

## 📂 Project Structure

```
DiagnoX/
├── README.md                      # Project documentation & run guide
├── requirements.txt               # Python package dependencies
├── config.yaml                    # System configuration & thresholds
├── .env.example                   # Environment variable template
├── run.py                         # Unified service launcher & demo CLI
│
├── diagno_x/                      # Core agent package
│   ├── config.py                  # Pydantic settings loader
│   ├── agent/                     # LangGraph state machine & nodes
│   │   ├── graph.py               # StateGraph workflow assembly
│   │   ├── state.py               # AgentState TypedDict schema
│   │   ├── llm_client.py          # Gemini LLM client & resilient fallback
│   │   ├── prompts/               # Prompt templates (Planner, Verifier, Reporter)
│   │   └── nodes/                 # 6 specialized execution nodes
│   │       ├── recon.py           # Target reconnaissance
│   │       ├── attack_surface.py  # Attack surface mapping
│   │       ├── planner.py         # Adaptive test planner
│   │       ├── tester.py          # Security tool dispatcher
│   │       ├── verifier.py        # False positive eliminator
│   │       └── reporter.py        # Report compiler & risk scorer
│   ├── tools/                     # Security tool wrappers
│   │   ├── browser.py             # Playwright automation
│   │   ├── http_client.py         # HTTPX async testing
│   │   ├── code_scanner.py        # Semgrep & static pattern scanner
│   │   └── security_checks.py     # Header audit, IDOR, default credentials
│   ├── rag/                       # Agentic RAG system
│   │   ├── knowledge_base.py      # ChromaDB client & semantic search
│   │   ├── embeddings.py          # Default embedding functions
│   │   └── security_knowledge/    # 6 curated OWASP markdown guides
│   ├── db/                        # SQLite storage layer
│   │   ├── database.py            # SQLite operations & CRUD
│   │   └── models.py              # SQLAlchemy database models
│   ├── reporting/                 # Report generator & export utilities
│   └── observability/             # Structured tracer & decision logger
│
├── api/                           # FastAPI REST backend
│   ├── main.py                    # Server lifecycle & CORS
│   ├── routes.py                  # Endpoints (/scans, /trace, /findings)
│   └── schemas.py                 # Pydantic request/response models
│
├── frontend/                      # Interactive web console (served by FastAPI)
│   ├── index.html                 # Single-page app shell
│   ├── styles.css                 # SOC-style dark/light theme
│   └── app.js                     # Views, live trace polling, finding drawer
│
├── test_apps/                     # Target testbed applications
│   ├── vulnerable_app/app.py      # Flask app with deliberate vulnerabilities
│   └── secure_app/app.py          # Hardened secure reference application
│
├── evaluation/                    # Evaluation & benchmarks
│   ├── golden_dataset.json        # Ground-truth test cases
│   └── evaluate.py                # Precision/Recall benchmark engine
│
└── deliverables/                  # Review 2 Faculty Deliverables
    ├── review2_presentation.md    # Review 2 presentation slide deck
    ├── design_document.md         # 3–5 page technical architecture design doc
    ├── architecture_diagram.md    # Mermaid system architecture diagrams
    ├── sample_report.md           # Sample vulnerability assessment report
    └── requirement_checklist.md   # Requirements compliance matrix
```

---

## 📊 Evaluation & Benchmark Results

Evaluation executed across the golden benchmark suite (`evaluation/evaluate.py`):

| Evaluation Metric | Result | Target Benchmark |
|---|---|---|
| **Precision** | **100.0%** | $\ge 90\%$ (Zero false positives in final report) |
| **Recall** | **100.0%** | $\ge 90\%$ (All 6 ground-truth flaws detected) |
| **F1-Score** | **1.00** | $\ge 0.90$ |
| **False Positive Rate (FPR)** | **0.0%** | $\le 5\%$ (Post-verification) |
| **Verification Success Rate** | **100.0%** | Every finding backed by reproduction proof |
| **Average Scan Time** | **31.8s** | Bounded reasoning loop ($N \le 5$) |

---

## 🎓 Review 3 — Prototype & Observability (30 October 2026)

**Team:** Hemanth Raj MV (1BM23CD022), Kushal KV (1BM23CD030), Rohan R (1BM23CD051), Shakthi Jashwanth C H (1BM23CD072)  
**Guide:** Dr. Kalyan N | **Course:** Agentic AI (26CD7PEAAI) | **Institution:** BMS College of Engineering

### Demo Checklist (Review 3)

| Requirement | Status | How to Show |
|---|---|---|
| **Tool Use** | Ready | HTTPX + SecurityChecks execute real HTTP payloads; CodeScanner runs static analysis |
| **RAG** | Ready | ChromaDB queried dynamically per attack category in `attack_surface_node` + `planner_node` |
| **Planning** | Ready | `planner_node` formulates prioritized test hypotheses from attack surface + RAG context |
| **Traces** | Ready | Observability page in the web console shows every node decision |
| **Feedback Loop** | Ready | Verifier → Planner adaptive loop: verified results feed back into next test plan |
| **Live Demo** | Ready | `python run.py --app` + `python run.py --web` |

### Quick Demo (2 terminals)

```bash
# Terminal 1 — Vulnerable target application
python run.py --app

# Terminal 2 — FastAPI backend
python run.py --api

# (backend above already serves the web console at http://127.0.0.1:8000)
```

### Or Single-Command Demo

```bash
python run.py --demo
```

### Review 3 Deliverables

- [x] **Working Agent:** Full 6-node LangGraph pipeline with live Gemini LLM integration
- [x] **Tool Use:** HTTPX, SecurityChecks, Playwright, CodeScanner
- [x] **Agentic RAG:** ChromaDB with OWASP Top 10 knowledge base, dynamic query formulation
- [x] **Planning Loop:** Iterative Plan → Test → Verify → Adapt cycle (bounded at N=10)
- [x] **Feedback Loop:** Verifier results feed into Planner for next iteration hypothesis
- [x] **Observability:** Full trace log in the web console + SQLite, every decision captured
- [x] **Evaluation:** Precision 100%, Recall 100%, FPR 0.0% on golden benchmark
- [x] **Presentation:** `deliverables/review3_presentation.pptx`
- [x] **Speaking Scripts:** `deliverables/review3_speaking_scripts.md`

---

## 🛡️ Review 2 Faculty Deliverables Checklist

- [x] **A. Review 2 Presentation:** Complete slide deck script in [`deliverables/review2_presentation.md`](deliverables/review2_presentation.md).
- [x] **B. Design Document:** 3–5 pages detailed technical document in [`deliverables/design_document.md`](deliverables/design_document.md).
- [x] **C. Working Demonstration:** Direct launcher via `python run.py --demo` and the interactive web console (`python run.py --web`).
- [x] **D. Supporting Materials:** Mermaid diagrams, evaluation dataset, sample vulnerability report, and run instructions.
- [x] **E. Compliance Checklist:** Requirements mapping matrix in [`deliverables/requirement_checklist.md`](deliverables/requirement_checklist.md).

