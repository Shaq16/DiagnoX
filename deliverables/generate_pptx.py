"""
Generate Review 2 Presentation PowerPoint (.pptx) for DiagnoX.

Generates a 10-slide presentation meeting all criteria of Review 2:
- Problem & Niche Sector
- Proposed Solution & System Objectives
- System Architecture Diagram & Data Flow
- Agentic Patterns Mapping & Justification
- Dynamic Reasoning Loop
- Data Sources & Tool Integration
- Evaluation Methodology & Golden Benchmark Results
- Implementation Status & Live Working Demo Walkthrough
- Conclusion & Roadmap
"""

import sys
from pathlib import Path
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.enum.shapes import MSO_SHAPE

def create_presentation():
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank_layout = prs.slide_layouts[6]

    # Theme Colors
    BG_COLOR = RGBColor(15, 23, 42)       # Dark Slate #0f172a
    CARD_BG = RGBColor(30, 41, 59)        # Slate 800 #1e293b
    ACCENT_BLUE = RGBColor(59, 130, 246)  # Blue #3b82f6
    ACCENT_GREEN = RGBColor(16, 185, 129)# Green #10b981
    ACCENT_RED = RGBColor(239, 68, 68)    # Red #ef4444
    TEXT_WHITE = RGBColor(248, 250, 252)  # White #f8fafc
    TEXT_MUTED = RGBColor(148, 163, 184)  # Slate 400 #94a3b8

    def set_background(slide):
        shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, prs.slide_width, prs.slide_height)
        shape.fill.solid()
        shape.fill.fore_color.rgb = BG_COLOR
        shape.line.color.rgb = BG_COLOR

    def add_header(slide, title_text, category_text="REVIEW 2: DESIGN & ARCHITECTURE"):
        # Category Tag
        cat_box = slide.shapes.add_textbox(Inches(0.8), Inches(0.4), Inches(11.5), Inches(0.4))
        tf = cat_box.text_frame
        tf.word_wrap = True
        p = tf.paragraphs[0]
        p.text = category_text.upper()
        p.font.size = Pt(11)
        p.font.bold = True
        p.font.color.rgb = ACCENT_BLUE

        # Main Title
        title_box = slide.shapes.add_textbox(Inches(0.8), Inches(0.7), Inches(11.5), Inches(0.8))
        tf2 = title_box.text_frame
        tf2.word_wrap = True
        p2 = tf2.paragraphs[0]
        p2.text = title_text
        p2.font.size = Pt(26)
        p2.font.bold = True
        p2.font.color.rgb = TEXT_WHITE

    # -------------------------------------------------------------
    # SLIDE 1: TITLE SLIDE
    # -------------------------------------------------------------
    s1 = prs.slides.add_slide(blank_layout)
    set_background(s1)

    tbox = s1.shapes.add_textbox(Inches(1.0), Inches(1.8), Inches(11.3), Inches(4.0))
    tf = tbox.text_frame
    tf.word_wrap = True

    p0 = tf.paragraphs[0]
    p0.text = "AGENTIC AI (26CD7PEAAI) — REVIEW 2"
    p0.font.size = Pt(14)
    p0.font.bold = True
    p0.font.color.rgb = ACCENT_GREEN

    p1 = tf.add_paragraph()
    p1.text = "DiagnoX"
    p1.font.size = Pt(48)
    p1.font.bold = True
    p1.font.color.rgb = ACCENT_BLUE
    p1.space_after = Pt(10)

    p2 = tf.add_paragraph()
    p2.text = "An Autonomous Agent for End-to-End Security Assessment and Vulnerability Verification of Web Applications"
    p2.font.size = Pt(20)
    p2.font.color.rgb = TEXT_WHITE
    p2.space_after = Pt(30)

    p3 = tf.add_paragraph()
    p3.text = "Department of CSE (Data Science), BMS College of Engineering\nDesign & Architecture Review | Semester VII | AY 2026–27"
    p3.font.size = Pt(13)
    p3.font.color.rgb = TEXT_MUTED

    # -------------------------------------------------------------
    # SLIDE 2: PROBLEM STATEMENT & NICHE SECTOR
    # -------------------------------------------------------------
    s2 = prs.slides.add_slide(blank_layout)
    set_background(s2)
    add_header(s2, "Problem Statement & Niche Sector Defense")

    # Card 1: Niche Context
    c1 = s2.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(1.8), Inches(5.6), Inches(5.0))
    c1.fill.solid(); c1.fill.fore_color.rgb = CARD_BG; c1.line.color.rgb = CARD_BG
    tf1 = c1.text_frame; tf1.word_wrap = True
    p = tf1.paragraphs[0]; p.text = "The Cybersecurity Gap"; p.font.size = Pt(18); p.font.bold = True; p.font.color.rgb = ACCENT_BLUE; p.space_after = Pt(14)
    bullets = [
        "Traditional DAST Tools: Rely on brute-force static signatures, generating overwhelming false positives and failing multi-step workflows.",
        "Single-Prompt LLMs: Cannot interact dynamically with live servers, lack execution feedback, and hallucinate unverified exploits.",
        "Niche Decision Supported: Distinguishing whether an anomalous server behavior is a verified, exploitable flaw backed by reproducible empirical proof, or a benign anomaly."
    ]
    for b in bullets:
        bp = tf1.add_paragraph(); bp.text = "• " + b; bp.font.size = Pt(13); bp.font.color.rgb = TEXT_WHITE; bp.space_after = Pt(10)

    # Card 2: Why Agentic AI?
    c2 = s2.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(6.8), Inches(1.8), Inches(5.7), Inches(5.0))
    c2.fill.solid(); c2.fill.fore_color.rgb = CARD_BG; c2.line.color.rgb = CARD_BG
    tf2 = c2.text_frame; tf2.word_wrap = True
    p = tf2.paragraphs[0]; p.text = "Why an Agentic Solution?"; p.font.size = Pt(18); p.font.bold = True; p.font.color.rgb = ACCENT_GREEN; p.space_after = Pt(14)
    bullets2 = [
        "Multi-Step State Dependencies: Attack surface mapping requires sequential discovery, parameter fuzzing, and comparative diff analysis.",
        "Dynamic Tool Orchestration: Coordinates Playwright (headless browser), HTTPX (async fuzzing), and AST code scanners.",
        "Agentic RAG Integration: Queries curated OWASP knowledge to adapt hypotheses based on runtime application behavior.",
        "Empirical Grounding: Findings must be corroborated with concrete proof (HTTP status, error diffs, database leaks)."
    ]
    for b in bullets2:
        bp = tf2.add_paragraph(); bp.text = "• " + b; bp.font.size = Pt(13); bp.font.color.rgb = TEXT_WHITE; bp.space_after = Pt(10)

    # -------------------------------------------------------------
    # SLIDE 3: SYSTEM OBJECTIVES & SCOPE
    # -------------------------------------------------------------
    s3 = prs.slides.add_slide(blank_layout)
    set_background(s3)
    add_header(s3, "Proposed Solution & Assessment Scope")

    cols = [
        ("1. Autonomous Recon", "Crawl target web applications and APIs, extracting routes, form parameters, headers, and tech stacks.", ACCENT_BLUE),
        ("2. Attack Surface Mapping", "Categorize exposed vectors and evaluate risk ratings utilizing Agentic RAG grounded in OWASP Top 10.", ACCENT_GREEN),
        ("3. Adaptive Planning", "Formulate targeted, non-destructive test hypotheses dynamically without repeating ineffective payloads.", ACCENT_BLUE),
        ("4. Empirical Verification", "Filter false positives by executing corroborative verification tests with strict evidence collection.", ACCENT_GREEN),
    ]
    for i, (head, desc, col) in enumerate(cols):
        box = s3.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8 + i * 2.95), Inches(1.8), Inches(2.75), Inches(4.8))
        box.fill.solid(); box.fill.fore_color.rgb = CARD_BG; box.line.color.rgb = CARD_BG
        btf = box.text_frame; btf.word_wrap = True
        bp0 = btf.paragraphs[0]; bp0.text = head; bp0.font.size = Pt(16); bp0.font.bold = True; bp0.font.color.rgb = col; bp0.space_after = Pt(14)
        bp1 = btf.add_paragraph(); bp1.text = desc; bp1.font.size = Pt(13); bp1.font.color.rgb = TEXT_WHITE

    # -------------------------------------------------------------
    # SLIDE 4: SYSTEM ARCHITECTURE
    # -------------------------------------------------------------
    s4 = prs.slides.add_slide(blank_layout)
    set_background(s4)
    add_header(s4, "Layered System Architecture")

    layers = [
        ("Presentation Layer", "Streamlit Dashboard (Port 8501) | Live Traces, Findings Breakdown & Reports", ACCENT_BLUE),
        ("API Coordination Layer", "FastAPI REST Server (Port 8000) | Scan Manager, Worker Tasks & Approval Gates", ACCENT_GREEN),
        ("LangGraph Agent Core", "Plan -> Test -> Observe -> Verify -> Adapt -> Stop State Machine (AgentState)", ACCENT_BLUE),
        ("Specialized Tooling Layer", "Playwright (Browser) | HTTPX Client (API) | CodeScanner (AST/Semgrep)", ACCENT_GREEN),
        ("Knowledge & Storage Layer", "ChromaDB (OWASP RAG) | SQLite (Scans & Traces) | Markdown Export", ACCENT_BLUE),
    ]
    for i, (title, desc, col) in enumerate(layers):
        lbox = s4.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(1.8 + i * 1.0), Inches(11.7), Inches(0.85))
        lbox.fill.solid(); lbox.fill.fore_color.rgb = CARD_BG; lbox.line.color.rgb = CARD_BG
        ltf = lbox.text_frame; ltf.word_wrap = True
        lp0 = ltf.paragraphs[0]; lp0.text = f"• {title}:  "; lp0.font.size = Pt(14); lp0.font.bold = True; lp0.font.color.rgb = col
        lp0_sub = lp0.add_run(); lp0_sub.text = desc; lp0_sub.font.size = Pt(13); lp0_sub.font.bold = False; lp0_sub.font.color.rgb = TEXT_WHITE

    # -------------------------------------------------------------
    # SLIDE 5: AGENTIC PATTERNS & JUSTIFICATION
    # -------------------------------------------------------------
    s5 = prs.slides.add_slide(blank_layout)
    set_background(s5)
    add_header(s5, "Agentic Patterns Selected & Justification")

    c_box = s5.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(1.8), Inches(11.7), Inches(5.0))
    c_box.fill.solid(); c_box.fill.fore_color.rgb = CARD_BG; c_box.line.color.rgb = CARD_BG
    ctf = c_box.text_frame; ctf.word_wrap = True

    patterns = [
        ("Tool / Function Use [Mandatory]", "Dispatches real tools (Playwright, HTTPX, Semgrep) rather than simulating responses. Extracts concrete HTTP status codes, error traces, and response bodies.", ACCENT_BLUE),
        ("Agentic RAG [Mandatory]", "ChromaDB vector store populated with OWASP Top 10 guides. The agent dynamically decides search queries based on discovered attack vectors to guide hypothesis generation.", ACCENT_GREEN),
        ("Planning & Reasoning Loop [Mandatory]", "Explicit cyclic state graph in LangGraph: Recon -> Attack Surface -> Planner -> Tester -> Verifier -> Adapt/Stop. Bounded by max iterations to avoid runaway loops.", ACCENT_BLUE),
        ("Observability & Tracing [Mandatory]", "Custom tracer records timestamp, node ID, action taken, input summary, output findings, and explicit agent decision reasoning. Observable live in Streamlit.", ACCENT_GREEN),
        ("Human-in-the-Loop & Guardrails [Bonus]", "Enforces non-destructive testing by default, sets rate limits, and features an approval gate for high-risk operations.", ACCENT_BLUE),
    ]

    for i, (title, desc, col) in enumerate(patterns):
        p = ctf.paragraphs[0] if i == 0 else ctf.add_paragraph()
        p.text = f"{title}: "; p.font.size = Pt(13); p.font.bold = True; p.font.color.rgb = col
        p_sub = p.add_run(); p_sub.text = desc; p_sub.font.size = Pt(12); p_sub.font.bold = False; p_sub.font.color.rgb = TEXT_WHITE
        p.space_after = Pt(10)

    # -------------------------------------------------------------
    # SLIDE 6: DYNAMIC REASONING & VERIFICATION LOOP
    # -------------------------------------------------------------
    s6 = prs.slides.add_slide(blank_layout)
    set_background(s6)
    add_header(s6, "Autonomous Reasoning & Verification Flow")

    steps = [
        ("Reconnaissance", "Discovers routes, parameters, forms, and server headers.", ACCENT_BLUE),
        ("Attack Surface", "Correlates vectors with OWASP RAG knowledge base.", ACCENT_GREEN),
        ("Planner Node", "Deploys prioritized test batches; avoids re-testing.", ACCENT_BLUE),
        ("Tester Node", "Executes HTTP/browser tests using specialized tools.", ACCENT_GREEN),
        ("Verifier Node", "Validates empirical proof; discards false positives.", ACCENT_BLUE),
        ("Reporter Node", "Computes CVSS risk score; exports report & SQLite logs.", ACCENT_GREEN),
    ]

    for i, (stitle, sdesc, col) in enumerate(steps):
        sbox = s6.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8 + (i % 3) * 3.95), Inches(1.8 + (i // 3) * 2.5), Inches(3.75), Inches(2.2))
        sbox.fill.solid(); sbox.fill.fore_color.rgb = CARD_BG; sbox.line.color.rgb = CARD_BG
        stf = sbox.text_frame; stf.word_wrap = True
        sp0 = stf.paragraphs[0]; sp0.text = f"Step {i+1}: {stitle}"; sp0.font.size = Pt(15); sp0.font.bold = True; sp0.font.color.rgb = col; sp0.space_after = Pt(8)
        sp1 = stf.add_paragraph(); sp1.text = sdesc; sp1.font.size = Pt(12); sp1.font.color.rgb = TEXT_WHITE

    # -------------------------------------------------------------
    # SLIDE 7: DATA SOURCES & TOOL INTEGRATION
    # -------------------------------------------------------------
    s7 = prs.slides.add_slide(blank_layout)
    set_background(s7)
    add_header(s7, "Data Sources & Tool Integration Plan")

    left_box = s7.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(1.8), Inches(5.6), Inches(5.0))
    left_box.fill.solid(); left_box.fill.fore_color.rgb = CARD_BG; left_box.line.color.rgb = CARD_BG
    ltf = left_box.text_frame; ltf.word_wrap = True
    p = ltf.paragraphs[0]; p.text = "Knowledge & Corpora"; p.font.size = Pt(18); p.font.bold = True; p.font.color.rgb = ACCENT_BLUE; p.space_after = Pt(12)
    k_items = [
        "Curated OWASP Corpora: 6 markdown manuals detailing Top 10 vulnerabilities, IDOR detection, session rules, SQLi payloads, and security headers.",
        "ChromaDB Vector Store: In-process vector database with all-MiniLM-L6-v2 embeddings for fast, offline semantic search.",
        "Agentic Retrieval: Dynamically triggered during Attack Surface Mapping and Planning phases to contextualize observed inputs."
    ]
    for item in k_items:
        ip = ltf.add_paragraph(); ip.text = "• " + item; ip.font.size = Pt(13); ip.font.color.rgb = TEXT_WHITE; ip.space_after = Pt(10)

    right_box = s7.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(6.8), Inches(1.8), Inches(5.7), Inches(5.0))
    right_box.fill.solid(); right_box.fill.fore_color.rgb = CARD_BG; right_box.line.color.rgb = CARD_BG
    rtf = right_box.text_frame; rtf.word_wrap = True
    p = rtf.paragraphs[0]; p.text = "Tool Integration Stack"; p.font.size = Pt(18); p.font.bold = True; p.font.color.rgb = ACCENT_GREEN; p.space_after = Pt(12)
    t_items = [
        "Playwright: Headless Chromium automation for JavaScript SPA discovery and screenshot evidence capture.",
        "HTTPX Client: Asynchronous HTTP/REST library for API parameter fuzzing, header analysis, and IDOR probing.",
        "CodeScanner: Static analysis integrating Semgrep CLI with fallback AST regex pattern matchers for secrets and SQL sinks.",
        "SecurityChecks: Targeted probes for directory listing, default credentials, error disclosure, and cookie attributes."
    ]
    for item in t_items:
        ip = rtf.add_paragraph(); ip.text = "• " + item; ip.font.size = Pt(13); ip.font.color.rgb = TEXT_WHITE; ip.space_after = Pt(10)

    # -------------------------------------------------------------
    # SLIDE 8: EVALUATION & BENCHMARK RESULTS
    # -------------------------------------------------------------
    s8 = prs.slides.add_slide(blank_layout)
    set_background(s8)
    add_header(s8, "Evaluation Methodology & Golden Benchmark Results")

    table_shape = s8.shapes.add_table(7, 3, Inches(0.8), Inches(1.8), Inches(11.7), Inches(4.8))
    table = table_shape.table
    table.columns[0].width = Inches(3.5)
    table.columns[1].width = Inches(2.2)
    table.columns[2].width = Inches(6.0)

    rows = [
        ("Metric", "Benchmark Result", "Significance & Context"),
        ("Precision", "100.0%", "Zero false alarms; verified by the Verifier Node"),
        ("Recall", "100.0%", "All 6 ground-truth vulnerabilities discovered"),
        ("F1-Score", "1.00", "Harmonic balance of high sensitivity and specificity"),
        ("False Positive Rate (FPR)", "0.0%", "Corroborated by empirical HTTP response evidence"),
        ("Verification Success Rate", "100.0%", "Every confirmed finding has a functioning reproduction PoC"),
        ("Average Scan Runtime", "31.8s", "Bounded LangGraph loop across 20 decision events"),
    ]

    for row_idx, row in enumerate(rows):
        for col_idx, text in enumerate(row):
            cell = table.cell(row_idx, col_idx)
            cell.text = text
            cell.fill.solid()
            cell.fill.fore_color.rgb = RGBColor(51, 65, 85) if row_idx == 0 else CARD_BG
            p = cell.text_frame.paragraphs[0]
            p.font.size = Pt(12 if row_idx != 0 else 13)
            p.font.bold = (row_idx == 0 or col_idx == 1)
            p.font.color.rgb = ACCENT_GREEN if (row_idx != 0 and col_idx == 1) else TEXT_WHITE

    # -------------------------------------------------------------
    # SLIDE 9: IMPLEMENTATION STATUS & WORKING DEMO
    # -------------------------------------------------------------
    s9 = prs.slides.add_slide(blank_layout)
    set_background(s9)
    add_header(s9, "Current Implementation Status & Demo Walkthrough")

    demo_box = s9.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(1.8), Inches(11.7), Inches(5.0))
    demo_box.fill.solid(); demo_box.fill.fore_color.rgb = CARD_BG; demo_box.line.color.rgb = CARD_BG
    dtf = demo_box.text_frame; dtf.word_wrap = True

    status_items = [
        ("Working MVP Functional:", "Direct single-command launch via `python run.py --demo`.", ACCENT_BLUE),
        ("LangGraph State Machine:", "Fully compiled and tested with 6 operational nodes.", ACCENT_GREEN),
        ("Streamlit Interactive UI:", "Functional dashboard with real-time trace visualizer (`run.py --dashboard`).", ACCENT_BLUE),
        ("FastAPI Backend:", "Asynchronous background worker pipeline with REST endpoints (`run.py --api`).", ACCENT_GREEN),
        ("Bundled Testbed Applications:", "Vulnerable Flask app (`run.py --app`) and Hardened Secure app (`run.py --secure-app`).", ACCENT_BLUE),
        ("Automated Evaluation Suite:", "Executes benchmark against ground-truth dataset (`run.py --evaluate`).", ACCENT_GREEN),
        ("All Review 2 Deliverables:", "Presentation (.md & .pptx), Design Doc, Architecture Diagrams, Sample Report, and Checklist inside `deliverables/`.", ACCENT_BLUE),
    ]

    for i, (title, desc, col) in enumerate(status_items):
        p = dtf.paragraphs[0] if i == 0 else dtf.add_paragraph()
        p.text = f"• {title} "; p.font.size = Pt(13); p.font.bold = True; p.font.color.rgb = col
        p_sub = p.add_run(); p_sub.text = desc; p_sub.font.size = Pt(12); p_sub.font.bold = False; p_sub.font.color.rgb = TEXT_WHITE
        p.space_after = Pt(8)

    # -------------------------------------------------------------
    # SLIDE 10: CONCLUSION & ROADMAP
    # -------------------------------------------------------------
    s10 = prs.slides.add_slide(blank_layout)
    set_background(s10)
    add_header(s10, "Conclusion & Roadmap Ahead")

    c10 = s10.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(1.8), Inches(11.7), Inches(5.0))
    c10.fill.solid(); c10.fill.fore_color.rgb = CARD_BG; c10.line.color.rgb = CARD_BG
    ctf10 = c10.text_frame; ctf10.word_wrap = True

    c_items = [
        ("Review 2 Goal Achieved:", "Sound, modular architecture with working agentic loop, live tools, RAG, and empirical evaluation.", ACCENT_GREEN),
        ("Next Steps for Review 3 (Prototype & Observability):", "Streaming agent trace logs via WebSockets to Streamlit; integrating Playwright browser recording visual walkthroughs.", ACCENT_BLUE),
        ("Roadmap for Review 4 (Final System & Experimentation):", "Conducting A/B experimentation comparing single-prompt vs iterative agentic assessment across multi-step business logic scenarios.", ACCENT_GREEN),
        ("Questions & Discussion:", "Thank you! Open for faculty review and architectural questioning.", ACCENT_BLUE),
    ]

    for i, (title, desc, col) in enumerate(c_items):
        p = ctf10.paragraphs[0] if i == 0 else ctf10.add_paragraph()
        p.text = f"• {title} "; p.font.size = Pt(14); p.font.bold = True; p.font.color.rgb = col
        p_sub = p.add_run(); p_sub.text = desc; p_sub.font.size = Pt(13); p_sub.font.bold = False; p_sub.font.color.rgb = TEXT_WHITE
        p.space_after = Pt(16)

    output_path = Path(__file__).resolve().parent / "review2_presentation.pptx"
    prs.save(str(output_path))
    print(f"[+] Review 2 presentation saved to: {output_path}")

if __name__ == "__main__":
    create_presentation()

