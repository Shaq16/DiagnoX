# Problem Charter — DiagnoX

**Course:** Agentic AI (26CD7PEAAI) · **Review 1 — Problem & Area Defense**
**Institution:** BMS College of Engineering · CSE (Data Science), Semester VII
**Guide:** Dr. Kalyan N · **HOD:** Dr. Shyamala G

> One-line statement: *DiagnoX is an autonomous agent that assesses a web application end to end — it plans security tests, runs them with real tools, verifies each finding with evidence, and decides whether a vulnerability is real before reporting it.*

---

## 1. Niche area and why it matters

**Sector:** Pre-deployment security verification for **resource-constrained software teams** — student capstone teams, early-stage startups, and SME in-house developers who ship web apps without access to a dedicated security team or a commercial pentest budget.

Conventional DAST scanners (ZAP, Burp, Nikto) flood these teams with **unverified, high-false-positive** alerts and no reasoning about *why* something is exploitable. The teams that most need help are the least equipped to triage that noise. The gap is not "find more issues" — it is **"confirm which issues are real, with evidence, and explain the fix."** That verification-and-reasoning step is exactly where an agent, rather than a static scanner, makes a difference.

## 2. The specific problem and the one decision the agent supports

**Problem:** Given a web application (URL and/or source) a team is about to deploy, decide which security weaknesses are *genuinely exploitable* and must be fixed before release.

**The one decision:** *"Is this candidate weakness a verified vulnerability — and if so, how severe and how is it fixed?"* DiagnoX supports this by producing a prioritized, evidence-backed verdict per finding (not a raw alert list). The output is **advisory**; a human owns the release decision.

**Scope (achievable):** five vulnerability classes — Broken Access Control / IDOR, Authentication & session weaknesses, SQL injection / unsafe input, Security misconfiguration, and Sensitive information exposure.

## 3. Why this is genuinely agentic (concept mapping)

| Required concept | How DiagnoX exercises it |
|---|---|
| **Tool use** | Real execution via HTTPX (API probes, IDOR, SQLi), a headless **Playwright** render pass in recon, SecurityChecks (headers, default creds), and a Semgrep/regex **CodeScanner** for source. |
| **Agentic RAG** | The agent forms its *own* ChromaDB queries from what recon discovered, **grades the retrieved context by distance, and re-queries with a broader formulation when it is weak** before using it to plan. |
| **Planning & reasoning** | An explicit, observable **Plan → Test → Observe → Verify → Adapt → Stop** loop (LangGraph) that skips already-tested surface, feeds verified results back into the next plan, and is bounded by an iteration cap. |
| **Observability** | Every node decision, tool call, RAG grade, verification result, and stop decision is traced to SQLite and shown live in the web console. |
| **Evaluation** | A golden dataset of a vulnerable and a hardened app; precision, recall, FPR, verification-success, evidence-completeness, and runtime are computed. |
| **Guardrails (safety)** | Enforced authorization gate (only loopback/allow-listed/acknowledged targets), non-destructive-by-default testing, and a human-approval gate for any destructive action. |

A single LLM prompt cannot do this: the task is multi-step, needs tools and retrieval, and only has value if findings are *grounded and verified*.

## 4. Feasibility plan

- **Data / tools:** Python, FastAPI, LangGraph, ChromaDB (OWASP knowledge base), HTTPX, Playwright, Semgrep, SQLite; Google Gemini for reasoning with a deterministic heuristic fallback so the system runs offline and costs stay bounded. Two bundled Flask testbeds (vulnerable + hardened) provide a safe, isolated target.
- **Scope control:** five vulnerability classes, bounded reasoning loop, non-destructive payloads only — deliberately small enough for a 4-member team to complete and demonstrate.
- **Risks & mitigations:** LLM cost/availability → heuristic fallback + bounded loops; false positives → explicit verification node + evidence requirement; safety → enforced authorization and non-destructive defaults.

## 5. Team

| USN | Name |
|---|---|
| 1BM23CD022 | Hemanth Raj MV |
| 1BM23CD030 | Kushal KV |
| 1BM23CD051 | Rohan R |
| 1BM23CD072 | Shakthi Jashwanth C H |

**Contribution split (balanced, 25% each):**
- Hemanth Raj MV (1BM23CD022) — LangGraph orchestration, recon & attack-surface nodes, architecture design
- Kushal KV (1BM23CD030) — tools layer (HTTPX, Playwright, Semgrep, security checks) & tester node
- Rohan R (1BM23CD051) — agentic RAG (grading/re-query), planner & verifier nodes, safety guardrails
- Shakthi Jashwanth C H (1BM23CD072) — FastAPI + web console, SQLite/observability, evaluation & A/B experiment

---

*Backup idea (kept ready per Review 1 guidance): narrow the same agent to a single niche sector — e.g. an evidence-linked compliance verifier for a regulated workflow — if the primary area needs revision at the alignment gate.*
