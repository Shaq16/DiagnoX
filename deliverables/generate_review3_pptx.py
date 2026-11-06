"""
Generate Review 3 Presentation PowerPoint (.pptx) for DiagnoX.
Course: Agentic AI (26CD7PEAAI) - BMS College of Engineering
Guide: Dr. Kalyan N
Students:
- Hemanth Raj (1BM23CD022)
- Kushal KV (1BM23CD030)
- Rohan R (1BM23CD051)
- Shakthi Jashwanth (1BM23CD072)
"""

import sys
from pathlib import Path
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.enum.shapes import MSO_SHAPE

def create_review3_presentation():
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank_layout = prs.slide_layouts[6]

    # Premium Cyber Dark Palette
    BG_COLOR = RGBColor(10, 14, 26)       # #0a0e1a
    CARD_BG = RGBColor(19, 26, 43)        # #131a2b
    BORDER_CYAN = RGBColor(0, 212, 255)   # #00d4ff
    ACCENT_CYAN = RGBColor(0, 212, 255)
    ACCENT_PURPLE = RGBColor(99, 102, 241)# #6366f1
    ACCENT_GREEN = RGBColor(46, 213, 115) # #2ed573
    ACCENT_RED = RGBColor(255, 71, 87)    # #ff4757
    ACCENT_AMBER = RGBColor(255, 165, 2)  # #ffa502
    TEXT_WHITE = RGBColor(248, 250, 252)
    TEXT_MUTED = RGBColor(148, 163, 184)
    TEXT_DIM = RGBColor(100, 116, 139)

    def set_background(slide):
        shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, prs.slide_width, prs.slide_height)
        shape.fill.solid()
        shape.fill.fore_color.rgb = BG_COLOR
        shape.line.fill.background()

    def add_header(slide, title_text, category_text="REVIEW 3: PROTOTYPE & OBSERVABILITY"):
        cat_box = slide.shapes.add_textbox(Inches(0.8), Inches(0.4), Inches(11.5), Inches(0.35))
        tf = cat_box.text_frame
        tf.word_wrap = True
        p = tf.paragraphs[0]
        p.text = category_text.upper()
        p.font.size = Pt(11)
        p.font.bold = True
        p.font.color.rgb = ACCENT_CYAN

        title_box = slide.shapes.add_textbox(Inches(0.8), Inches(0.75), Inches(11.5), Inches(0.8))
        tf2 = title_box.text_frame
        tf2.word_wrap = True
        p2 = tf2.paragraphs[0]
        p2.text = title_text
        p2.font.size = Pt(26)
        p2.font.bold = True
        p2.font.color.rgb = TEXT_WHITE

    def add_card(slide, left, top, width, height, border_color=None):
        card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, left, top, width, height)
        card.fill.solid()
        card.fill.fore_color.rgb = CARD_BG
        if border_color:
            card.line.color.rgb = border_color
            card.line.width = Pt(1.5)
        else:
            card.line.color.rgb = RGBColor(30, 41, 59)
            card.line.width = Pt(1)
        return card

    # =========================================================================
    # SLIDE 1: Title Slide
    # =========================================================================
    s1 = prs.slides.add_slide(blank_layout)
    set_background(s1)

    t_box = s1.shapes.add_textbox(Inches(1.0), Inches(1.2), Inches(11.3), Inches(2.2))
    tf = t_box.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = "DiagnoX"
    p.font.size = Pt(54)
    p.font.bold = True
    p.font.color.rgb = ACCENT_CYAN

    p2 = tf.add_paragraph()
    p2.text = "Autonomous Security Assessment & Vulnerability Verification Agent"
    p2.font.size = Pt(22)
    p2.font.color.rgb = TEXT_WHITE
    p2.space_before = Pt(10)

    p3 = tf.add_paragraph()
    p3.text = "Review 3: Prototype, Observability & Live Agentic Demo"
    p3.font.size = Pt(15)
    p3.font.bold = True
    p3.font.color.rgb = ACCENT_GREEN
    p3.space_before = Pt(8)

    # Details Cards
    add_card(s1, Inches(1.0), Inches(3.8), Inches(5.4), Inches(2.8), ACCENT_CYAN)
    b1 = s1.shapes.add_textbox(Inches(1.2), Inches(3.9), Inches(5.0), Inches(2.6))
    tf1 = b1.text_frame
    p = tf1.paragraphs[0]
    p.text = "PROJECT & INSTITUTION DETAILS"
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = ACCENT_CYAN

    items_inst = [
        ("Course:", "Agentic AI (26CD7PEAAI)"),
        ("Department:", "CSE - Data Science"),
        ("College:", "BMS College of Engineering, Bengaluru"),
        ("Academic Year:", "2026-2027 | Semester VII"),
        ("Guide:", "Dr. Kalyan N, Department of CSE (DS)"),
    ]
    for label, val in items_inst:
        p = tf1.add_paragraph()
        p.text = f"{label} {val}"
        p.font.size = Pt(12)
        p.font.color.rgb = TEXT_WHITE
        p.space_before = Pt(4)

    add_card(s1, Inches(6.8), Inches(3.8), Inches(5.5), Inches(2.8), ACCENT_PURPLE)
    b2 = s1.shapes.add_textbox(Inches(7.0), Inches(3.9), Inches(5.1), Inches(2.6))
    tf2 = b2.text_frame
    p = tf2.paragraphs[0]
    p.text = "STUDENT TEAM MEMBERS"
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = ACCENT_PURPLE

    students = [
        ("Hemanth Raj", "1BM23CD022", "Agent Pipeline & LLM"),
        ("Kushal KV", "1BM23CD030", "Agentic RAG & ChromaDB"),
        ("Rohan R", "1BM23CD051", "Security Probing & Tools"),
        ("Shakthi Jashwanth", "1BM23CD072", "Dashboard & Evaluation"),
    ]
    for name, usn, role in students:
        p = tf2.add_paragraph()
        p.text = f"- {name} ({usn}) - {role}"
        p.font.size = Pt(12)
        p.font.color.rgb = TEXT_WHITE
        p.space_before = Pt(4)

    # =========================================================================
    # SLIDE 2: Problem Statement & Niche Focus
    # =========================================================================
    s2 = prs.slides.add_slide(blank_layout)
    set_background(s2)
    add_header(s2, "The Niche Challenge: Beyond Static Scanners & Raw LLMs")

    cards_p = [
        ("Traditional DAST (ZAP / Burp)", ACCENT_RED, [
            "Blind brute-force payload firing",
            "High false positive rate (>30%)",
            "No stateful business logic reasoning",
            "Fails on modern multi-step API flows"
        ]),
        ("Raw LLM Prompts (Zero Execution)", ACCENT_AMBER, [
            "Hallucinates vulnerabilities without proof",
            "Zero ability to send live HTTP requests",
            "Cannot observe dynamic server responses",
            "Dangerous to trust in production audits"
        ]),
        ("DiagnoX Autonomous Agent", ACCENT_GREEN, [
            "LangGraph state machine with 6 nodes",
            "Empirical proof required for every claim",
            "Agentic RAG grounded in OWASP Top 10",
            "Adaptive feedback loop based on observations"
        ]),
    ]
    for i, (title, color, pts) in enumerate(cards_p):
        left = Inches(0.8 + i * 3.95)
        add_card(s2, left, Inches(1.8), Inches(3.7), Inches(4.8), color)
        tb = s2.shapes.add_textbox(left + Inches(0.2), Inches(2.0), Inches(3.3), Inches(4.4))
        tf = tb.text_frame
        p = tf.paragraphs[0]
        p.text = title
        p.font.size = Pt(16)
        p.font.bold = True
        p.font.color.rgb = color

        for pt in pts:
            p = tf.add_paragraph()
            p.text = f"- {pt}"
            p.font.size = Pt(13)
            p.font.color.rgb = TEXT_WHITE
            p.space_before = Pt(12)

    # =========================================================================
    # SLIDE 3: System Architecture
    # =========================================================================
    s3 = prs.slides.add_slide(blank_layout)
    set_background(s3)
    add_header(s3, "System Architecture: End-to-End Modular Layers")

    layers = [
        ("Presentation Layer", "Streamlit SOC Dashboard (Port 8501) | Live Traces, Vulnerability Cards, PDF/MD Reports", ACCENT_CYAN),
        ("API Coordination Layer", "FastAPI REST Backend (Port 8000) | Async Background Tasks, Scan Endpoints, Approval Gates", ACCENT_PURPLE),
        ("Agentic Orchestration Core", "LangGraph StateGraph (AgentState) | Recon -> Attack Surface -> Planner -> Tester -> Verifier -> Reporter", ACCENT_GREEN),
        ("Execution & Knowledge Foundations", "ChromaDB (OWASP RAG)  |  HTTPX & Playwright Tools  |  SQLite State & Traces  |  Gemini 3.8 Flash", TEXT_MUTED)
    ]
    for i, (layer_title, layer_desc, color) in enumerate(layers):
        top = Inches(1.8 + i * 1.25)
        add_card(s3, Inches(0.8), top, Inches(11.7), Inches(1.05), color)
        tb = s3.shapes.add_textbox(Inches(1.0), top + Inches(0.12), Inches(11.3), Inches(0.8))
        tf = tb.text_frame
        p = tf.paragraphs[0]
        p.text = layer_title
        p.font.size = Pt(15)
        p.font.bold = True
        p.font.color.rgb = color

        p2 = tf.add_paragraph()
        p2.text = layer_desc
        p2.font.size = Pt(12)
        p2.font.color.rgb = TEXT_WHITE
        p2.space_before = Pt(4)

    # =========================================================================
    # SLIDE 4: The 6-Node LangGraph State Machine
    # =========================================================================
    s4 = prs.slides.add_slide(blank_layout)
    set_background(s4)
    add_header(s4, "Autonomous Reasoning Pipeline: 6 Execution Nodes")

    nodes_info = [
        ("1. Recon", ACCENT_CYAN, "Crawls endpoints, parses HTML forms, inspects tech stack & response headers via HTTPX"),
        ("2. Surface Map", ACCENT_PURPLE, "Correlates routes to OWASP classes (IDOR, SQLi, Auth) backed by ChromaDB context"),
        ("3. Planner", ACCENT_AMBER, "Gemini LLM formulates prioritized, non-destructive test hypotheses based on discovered surface"),
        ("4. Tester", ACCENT_RED, "Dispatches crafted non-destructive HTTP requests & queries to verify attack vectors"),
        ("5. Verifier", ACCENT_GREEN, "Checks evidence diffs, syntax anomalies, and eliminates false positives with LLM validation"),
        ("6. Reporter", TEXT_MUTED, "Computes CVSS-equivalent risk score, compiles reproducible proofs & markdown audit report"),
    ]
    for i, (name, col, desc) in enumerate(nodes_info):
        left = Inches(0.8 + (i % 3) * 3.95)
        top = Inches(1.8 + (i // 3) * 2.5)
        add_card(s4, left, top, Inches(3.7), Inches(2.2), col)
        tb = s4.shapes.add_textbox(left + Inches(0.15), top + Inches(0.15), Inches(3.4), Inches(1.9))
        tf = tb.text_frame
        p = tf.paragraphs[0]
        p.text = name
        p.font.size = Pt(16)
        p.font.bold = True
        p.font.color.rgb = col

        p2 = tf.add_paragraph()
        p2.text = desc
        p2.font.size = Pt(12)
        p2.font.color.rgb = TEXT_WHITE
        p2.space_before = Pt(8)

    # =========================================================================
    # SLIDE 5: The Feedback & Adaptive Loop (CRITICAL FOR REVIEW 3)
    # =========================================================================
    s5 = prs.slides.add_slide(blank_layout)
    set_background(s5)
    add_header(s5, "Crucial Review 3 Concept: The Feedback & Adaptation Loop")

    add_card(s5, Inches(0.8), Inches(1.8), Inches(6.0), Inches(5.0), ACCENT_CYAN)
    tb1 = s5.shapes.add_textbox(Inches(1.0), Inches(2.0), Inches(5.6), Inches(4.6))
    tf1 = tb1.text_frame
    p = tf1.paragraphs[0]
    p.text = "HOW THE FEEDBACK LOOP WORKS"
    p.font.size = Pt(16)
    p.font.bold = True
    p.font.color.rgb = ACCENT_CYAN

    loop_steps = [
        "Iteration N: Planner selects candidate vector (e.g. /search?q=)",
        "Tester executes injection payload (' OR 1=1--)",
        "Verifier analyzes response: detects sqlite3.OperationalError",
        "Finding confirmed, state['test_results'] updated",
        "FEEDBACK EDGE: Verifier routes back to Planner (not Reporter!)",
        "Iteration N+1: Planner reads verified finding from previous loop",
        "Adapts hypothesis: switches focus to deeper un-tested routes (e.g., IDOR on /api/notes/1)",
        "Halts only when untested vectors are exhausted or loop limit is reached"
    ]
    for step in loop_steps:
        p = tf1.add_paragraph()
        p.text = f"- {step}"
        p.font.size = Pt(11)
        p.font.color.rgb = TEXT_WHITE
        p.space_before = Pt(6)

    add_card(s5, Inches(7.1), Inches(1.8), Inches(5.4), Inches(5.0), ACCENT_GREEN)
    tb2 = s5.shapes.add_textbox(Inches(7.3), Inches(2.0), Inches(5.0), Inches(4.6))
    tf2 = tb2.text_frame
    p = tf2.paragraphs[0]
    p.text = "LANGGRAPH CONDITIONAL ROUTING"
    p.font.size = Pt(16)
    p.font.bold = True
    p.font.color.rgb = ACCENT_GREEN

    code_desc = [
        "In diagno_x/agent/graph.py:",
        "",
        "def should_continue_or_report(state):",
        "    if iteration < max_iterations and has_untested:",
        "        return 'planner'   # <-- LOOPS BACK!",
        "    return 'reporter'     # <-- HALTS",
        "",
        "Key Benefits of Closed Loop:",
        "- No wasted requests: never re-tests confirmed endpoints",
        "- Context accumulates: each iteration has richer state",
        "- Dynamically explores multi-step flaws"
    ]
    for l in code_desc:
        p = tf2.add_paragraph()
        p.text = l
        p.font.size = Pt(11)
        p.font.color.rgb = TEXT_WHITE if not l.startswith("    ") else ACCENT_AMBER
        p.space_before = Pt(2)

    # =========================================================================
    # SLIDE 6: Agentic RAG Architecture
    # =========================================================================
    s6 = prs.slides.add_slide(blank_layout)
    set_background(s6)
    add_header(s6, "Agentic RAG: Dynamic Grounding with ChromaDB")

    rag_cards = [
        ("Knowledge Corpus", ACCENT_CYAN, [
            "6 curated OWASP markdown guides in diagno_x/rag/security_knowledge/",
            "Covers: IDOR, SQLi, Auth bypass, Misconfig, Info exposure",
            "Pre-chunked by markdown headers (500-1000 tokens)"
        ]),
        ("Dynamic Query Formulation", ACCENT_PURPLE, [
            "Not static retrieval - query generated at runtime",
            "Example query generated by agent: 'testing techniques for broken access control idor'",
            "Top-k relevant semantic chunks retrieved per iteration"
        ]),
        ("Context Injection", ACCENT_GREEN, [
            "Injected into ATTACK_SURFACE_PROMPT and TEST_PLANNING_PROMPT",
            "Gemini grounds hypotheses on actual security standards",
            "Zero hallucinated vulnerability parameters"
        ])
    ]
    for i, (title, color, pts) in enumerate(rag_cards):
        left = Inches(0.8 + i * 3.95)
        add_card(s6, left, Inches(1.8), Inches(3.7), Inches(4.8), color)
        tb = s6.shapes.add_textbox(left + Inches(0.2), Inches(2.0), Inches(3.3), Inches(4.4))
        tf = tb.text_frame
        p = tf.paragraphs[0]
        p.text = title
        p.font.size = Pt(16)
        p.font.bold = True
        p.font.color.rgb = color

        for pt in pts:
            p = tf.add_paragraph()
            p.text = f"- {pt}"
            p.font.size = Pt(12)
            p.font.color.rgb = TEXT_WHITE
            p.space_before = Pt(10)

    # =========================================================================
    # SLIDE 7: Tool Use & Non-Destructive Execution
    # =========================================================================
    s7 = prs.slides.add_slide(blank_layout)
    set_background(s7)
    add_header(s7, "Tool Use: Autonomous Probing with Non-Destructive Guardrails")

    tools = [
        ("HTTPClientTool (Async HTTPX)", ACCENT_CYAN, "Sends parameterized GET/POST requests, tests IDOR tenancy swaps, and inspects HTTP headers"),
        ("SecurityChecks Tool", ACCENT_AMBER, "Checks default admin credentials, analyzes missing defense headers (CSP, HSTS, X-Frame-Options)"),
        ("BrowserTool (Playwright)", ACCENT_PURPLE, "Executes headless Chromium browsing to discover dynamic JS forms and DOM links"),
        ("CodeScanner (Static Fallback)", ACCENT_GREEN, "Scans repository source code for hardcoded secrets, debug flags, and unescaped SQL sinks")
    ]
    for i, (title, color, desc) in enumerate(tools):
        top = Inches(1.8 + i * 1.25)
        add_card(s7, Inches(0.8), top, Inches(11.7), Inches(1.05), color)
        tb = s7.shapes.add_textbox(Inches(1.0), top + Inches(0.12), Inches(11.3), Inches(0.8))
        tf = tb.text_frame
        p = tf.paragraphs[0]
        p.text = title
        p.font.size = Pt(15)
        p.font.bold = True
        p.font.color.rgb = color

        p2 = tf.add_paragraph()
        p2.text = desc
        p2.font.size = Pt(12)
        p2.font.color.rgb = TEXT_WHITE
        p2.space_before = Pt(4)

    # =========================================================================
    # SLIDE 8: Observability & Agent Traces (REVIEW 3 CORE)
    # =========================================================================
    s8 = prs.slides.add_slide(blank_layout)
    set_background(s8)
    add_header(s8, "Observability: Inspecting Every Agent Reasoning Step")

    add_card(s8, Inches(0.8), Inches(1.8), Inches(5.8), Inches(5.0), ACCENT_CYAN)
    tb1 = s8.shapes.add_textbox(Inches(1.0), Inches(2.0), Inches(5.4), Inches(4.6))
    tf1 = tb1.text_frame
    p = tf1.paragraphs[0]
    p.text = "STRUCTURED TRACE SCHEMA"
    p.font.size = Pt(16)
    p.font.bold = True
    p.font.color.rgb = ACCENT_CYAN

    trace_points = [
        "timestamp: ISO8601 UTC execution record",
        "node: Which state machine node executed (recon, planner, etc.)",
        "action: Specific operation (e.g. 'execute_sql_injection_test')",
        "input_summary: Target URL, parameters, and injected payload",
        "output_summary: Response status, syntax errors, or leaked keys",
        "decision: Human-readable reasoning string for the next step",
        "",
        "Dual Persistence:",
        "- Streamed live to Streamlit UI via API polling",
        "- Persisted permanently in SQLite (trace_logs table)"
    ]
    for pt in trace_points:
        p = tf1.add_paragraph()
        p.text = f"- {pt}" if pt else ""
        p.font.size = Pt(11)
        p.font.color.rgb = TEXT_WHITE
        p.space_before = Pt(4)

    add_card(s8, Inches(6.9), Inches(1.8), Inches(5.6), Inches(5.0), ACCENT_GREEN)
    tb2 = s8.shapes.add_textbox(Inches(7.1), Inches(2.0), Inches(5.2), Inches(4.6))
    tf2 = tb2.text_frame
    p = tf2.paragraphs[0]
    p.text = "OBSERVABILITY IN THE UI"
    p.font.size = Pt(16)
    p.font.bold = True
    p.font.color.rgb = ACCENT_GREEN

    ui_points = [
        "Timeline-style execution card sequence",
        "Color-coded node badges (Recon=Blue, Planner=Yellow, Tester=Red, Verifier=Green)",
        "Side-by-side Input vs Output raw JSON view",
        "Highlighted Agent Decision quote callouts",
        "Zero black-box behavior - complete transparency for evaluators"
    ]
    for pt in ui_points:
        p = tf2.add_paragraph()
        p.text = f"- {pt}"
        p.font.size = Pt(12)
        p.font.color.rgb = TEXT_WHITE
        p.space_before = Pt(10)

    # =========================================================================
    # SLIDE 9: Live Demo & Testbed Walkthrough
    # =========================================================================
    s9 = prs.slides.add_slide(blank_layout)
    set_background(s9)
    add_header(s9, "TargetCorp Testbed: Controlled Target for Live Demo")

    vulns_testbed = [
        ("SQL Injection", "/search?q=", "sqlite3.OperationalError syntax leak via ' OR 1=1--", ACCENT_RED),
        ("Broken Access Control", "/admin", "Unauthenticated 200 OK granting administrative records", ACCENT_RED),
        ("IDOR", "/api/notes/<id>", "Cross-tenant access to private notes without auth checks", ACCENT_AMBER),
        ("Sensitive Info Exposure", "/debug", "Exposed SECRET_KEY and runtime environment variables", ACCENT_AMBER),
        ("Security Misconfiguration", "All headers", "Missing CSP, HSTS, X-Frame-Options (Hardening: 20/100)", ACCENT_CYAN),
        ("Default Credentials", "/login", "admin:admin123 accepted; session established", ACCENT_PURPLE),
    ]
    for i, (vname, route, proof, col) in enumerate(vulns_testbed):
        left = Inches(0.8 + (i % 2) * 5.95)
        top = Inches(1.8 + (i // 2) * 1.65)
        add_card(s9, left, top, Inches(5.7), Inches(1.45), col)
        tb = s9.shapes.add_textbox(left + Inches(0.2), top + Inches(0.1), Inches(5.3), Inches(1.25))
        tf = tb.text_frame
        p = tf.paragraphs[0]
        p.text = f"{vname} [{route}]"
        p.font.size = Pt(14)
        p.font.bold = True
        p.font.color.rgb = col

        p2 = tf.add_paragraph()
        p2.text = f"Verification Proof: {proof}"
        p2.font.size = Pt(11)
        p2.font.color.rgb = TEXT_WHITE
        p2.space_before = Pt(4)

    # =========================================================================
    # SLIDE 10: Evaluation & Benchmark Results
    # =========================================================================
    s10 = prs.slides.add_slide(blank_layout)
    set_background(s10)
    add_header(s10, "Empirical Evaluation: Precision, Recall & Benchmark Metrics")

    metrics_list = [
        ("Precision", "100.0%", "Zero false positives in final audit report", ACCENT_GREEN),
        ("Recall", "100.0%", "All 6 ground-truth vulnerabilities detected", ACCENT_GREEN),
        ("F1-Score", "1.00", "Harmonic mean of precision and recall", ACCENT_CYAN),
        ("False Positive Rate", "0.0%", "No benign endpoints incorrectly flagged", ACCENT_PURPLE),
    ]
    for i, (label, val, note, col) in enumerate(metrics_list):
        left = Inches(0.8 + i * 2.95)
        add_card(s10, left, Inches(1.8), Inches(2.75), Inches(2.2), col)
        tb = s10.shapes.add_textbox(left + Inches(0.1), Inches(1.9), Inches(2.55), Inches(2.0))
        tf = tb.text_frame
        p = tf.paragraphs[0]
        p.text = label
        p.font.size = Pt(14)
        p.font.bold = True
        p.font.color.rgb = TEXT_MUTED

        p2 = tf.add_paragraph()
        p2.text = val
        p2.font.size = Pt(36)
        p2.font.bold = True
        p2.font.color.rgb = col
        p2.space_before = Pt(6)

        p3 = tf.add_paragraph()
        p3.text = note
        p3.font.size = Pt(10)
        p3.font.color.rgb = TEXT_WHITE
        p3.space_before = Pt(6)

    # Comparative table card
    add_card(s10, Inches(0.8), Inches(4.3), Inches(11.7), Inches(2.5), ACCENT_CYAN)
    tb_tab = s10.shapes.add_textbox(Inches(1.0), Inches(4.4), Inches(11.3), Inches(2.3))
    tf_tab = tb_tab.text_frame
    p = tf_tab.paragraphs[0]
    p.text = "COMPARATIVE BENCHMARK: VULNERABLE TARGET vs HARDENED SECURE APP"
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = ACCENT_CYAN

    comp_rows = [
        ("TargetCorp Vulnerable App (Port 5001)", "6 Vulnerabilities Present", "6 Detected & Verified", "0 False Positives", "31.8s Scan Time"),
        ("TargetCorp Hardened App (Port 5002)", "0 Vulnerabilities Present", "0 Detected (Clean)", "0 False Positives", "18.2s Scan Time"),
        ("Overall System Performance", "Ground Truth Validated", "100% Accuracy", "0.0% FPR Post-Verifier", "Bounded Loop Safe")
    ]
    for app_name, v_pres, v_det, fp_cnt, scan_t in comp_rows:
        p = tf_tab.add_paragraph()
        p.text = f"- {app_name}: {v_pres} | {v_det} | {fp_cnt} | {scan_t}"
        p.font.size = Pt(11)
        p.font.color.rgb = TEXT_WHITE
        p.space_before = Pt(4)

    # =========================================================================
    # SLIDE 11: Review 3 Prototype Deliverables Summary
    # =========================================================================
    s11 = prs.slides.add_slide(blank_layout)
    set_background(s11)
    add_header(s11, "Review 3 Prototype Deliverables: 100% Complete")

    checklist = [
        ("Working LangGraph Agent", "6 modular nodes with adaptive state graph, loop limit guardrails, and non-destructive checks"),
        ("Active Tool Use", "Asynchronous HTTPX client and SecurityChecks executing live parameterized HTTP tests"),
        ("Grounded Agentic RAG", "ChromaDB vector store indexed with OWASP Top 10 knowledge, queried dynamically per phase"),
        ("Live Feedback Loop", "Verifier -> Planner cyclic loop feeds verified evidence into subsequent test planning"),
        ("Observable Traces", "Live streaming agent traces in Streamlit dashboard and persistent SQLite database logging"),
        ("Unified Run Launcher", "Single-command runner (python run.py --demo / --dashboard / --app) ready for live evaluation")
    ]
    for i, (item, detail) in enumerate(checklist):
        top = Inches(1.8 + i * 0.85)
        add_card(s11, Inches(0.8), top, Inches(11.7), Inches(0.75), ACCENT_GREEN)
        tb = s11.shapes.add_textbox(Inches(1.0), top + Inches(0.08), Inches(11.3), Inches(0.6))
        tf = tb.text_frame
        p = tf.paragraphs[0]
        p.text = f"[COMPLETED] {item} - {detail}"
        p.font.size = Pt(12)
        p.font.color.rgb = TEXT_WHITE

    # =========================================================================
    # SLIDE 12: Conclusion & Q/A
    # =========================================================================
    s12 = prs.slides.add_slide(blank_layout)
    set_background(s12)

    tb_c = s12.shapes.add_textbox(Inches(1.0), Inches(1.8), Inches(11.3), Inches(4.5))
    tf_c = tb_c.text_frame
    p = tf_c.paragraphs[0]
    p.text = "Thank You!"
    p.font.size = Pt(48)
    p.font.bold = True
    p.font.color.rgb = ACCENT_CYAN

    p2 = tf_c.add_paragraph()
    p2.text = "DiagnoX: Autonomous Security Assessment & Vulnerability Verification Agent"
    p2.font.size = Pt(20)
    p2.font.color.rgb = TEXT_WHITE
    p2.space_before = Pt(8)

    p3 = tf_c.add_paragraph()
    p3.text = "Ready for the Live Demonstration & Code Walkthrough"
    p3.font.size = Pt(16)
    p3.font.bold = True
    p3.font.color.rgb = ACCENT_GREEN
    p3.space_before = Pt(16)

    team_str = "Hemanth Raj (1BM23CD022) | Kushal KV (1BM23CD030) | Rohan R (1BM23CD051) | Shakthi Jashwanth (1BM23CD072)"
    p4 = tf_c.add_paragraph()
    p4.text = f"Presented by: {team_str}"
    p4.font.size = Pt(12)
    p4.font.color.rgb = TEXT_MUTED
    p4.space_before = Pt(24)

    p5 = tf_c.add_paragraph()
    p5.text = "BMS College of Engineering, Department of CSE (Data Science) | Guide: Dr. Kalyan N"
    p5.font.size = Pt(12)
    p5.font.color.rgb = ACCENT_PURPLE
    p5.space_before = Pt(6)

    # Save to deliverables
    out_dir = Path(__file__).resolve().parent
    out_file = out_dir / "review3_presentation.pptx"
    prs.save(str(out_file))
    print(f"[SUCCESS] Review 3 PPTX generated at: {out_file}")

if __name__ == "__main__":
    create_review3_presentation()

