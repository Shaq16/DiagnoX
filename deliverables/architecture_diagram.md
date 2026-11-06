# DiagnoX System Architecture & Design Diagrams

## 1. High-Level Component Architecture

```mermaid
graph TD
    subgraph UI_Layer["User Interaction & Presentation Layer"]
        UI["Web Console (HTML/JS)<br/>served by FastAPI (/)"]
        UI_Scan["Launch Scan & Config"]
        UI_Trace["Live Agent Tracing & Observability"]
        UI_Report["Executive Findings & Remediation"]
        UI --> UI_Scan
        UI --> UI_Trace
        UI --> UI_Report
    end

    subgraph Service_Layer["API & Coordination Layer"]
        API["FastAPI REST Backend<br/>(Port 8000)"]
        Routes["Endpoints: /scans, /trace, /findings, /approve"]
        Auth_Gate["Human-in-the-Loop Approval Gate"]
        API --> Routes
        Routes --> Auth_Gate
    end

    subgraph Agent_Core["LangGraph Autonomous Agentic State Machine"]
        State["AgentState (TypedDict)"]
        
        subgraph Graph_Nodes["Agent Workflow Nodes"]
            N1["1. Recon Node<br/>(Endpoint & Tech Discovery)"]
            N2["2. Attack Surface Mapper<br/>(Risk Categorization)"]
            N3["3. Planner & Reasoner<br/>(Hypothesis & Adaptation)"]
            N4["4. Tester Node<br/>(Security Tool Invocation)"]
            N5["5. Verifier Node<br/>(Evidence & FP Elimination)"]
            N6["6. Reporter Node<br/>(CVSS Score & Markdown Export)"]
        end
        
        State <--> Graph_Nodes
    end

    subgraph Tools_Layer["Specialized Security Tooling Layer"]
        T_Browser["Playwright<br/>(Headless Chromium)"]
        T_HTTP["HTTPX Client<br/>(Async API Fuzzing)"]
        T_Static["CodeScanner<br/>(Semgrep & AST/Regex)"]
        T_Checks["SecurityChecks<br/>(Headers, Default Creds, IDOR)"]
    end

    subgraph Knowledge_Layer["Agentic RAG & Persistence Layer"]
        Chroma["ChromaDB Vector Store<br/>(OWASP Top 10 Security KB)"]
        SQLite["SQLite Database<br/>(Scans, Findings, Traces)"]
        FS_Reports["File System<br/>(/reports/scan_*.md)"]
    end

    UI -->|HTTP / JSON| API
    Routes -->|Async Invocation| N1
    N1 --> N2
    N2 --> N3
    N3 -->|Conditional: Tests Available| N4
    N4 --> N5
    N5 -->|Conditional: Continue Adaptation| N3
    N5 -->|Conditional: Loop Limit Reached| N6
    N3 -->|Conditional: Done| N6

    N2 <-->|Semantic Query| Chroma
    N3 <-->|Security Context| Chroma
    N1 --> T_Browser
    N1 --> T_HTTP
    N1 --> T_Static
    N4 --> T_HTTP
    N4 --> T_Checks
    N6 --> SQLite
    N6 --> FS_Reports
```

---

## 2. Observable Agent Reasoning Loop (Plan → Test → Observe → Verify → Adapt → Stop)

```mermaid
stateDiagram-v2
    [*] --> Reconnaissance: Scan Triggered
    Reconnaissance --> AttackSurfaceMapping: Endpoints & Tech Stack Discovered
    AttackSurfaceMapping --> AgenticRAG_Query: Query Security Guidelines
    AgenticRAG_Query --> Planner: Contextualized Risk Vectors
    
    state Reasoning_Loop {
        Planner --> Tester: Prioritized Test Plan (Max 5 Tests)
        Tester --> Verifier: Raw HTTP / Browser Responses
        Verifier --> EvaluateStopping: Filter False Positives & Confirm Proof
        EvaluateStopping --> Planner: Untested Vectors & Iteration < Max (Adapt)
    }

    EvaluateStopping --> Reporter: Iteration >= Max OR All Vectors Tested
    Reporter --> [*]: Final Report Saved & State Persisted
```

---

## 3. Data Flow & State Transition

```mermaid
sequenceDiagram
    autonumber
    actor User as Security Analyst
    participant UI as Web Console
    participant API as FastAPI Backend
    participant Agent as LangGraph Orchestrator
    participant RAG as ChromaDB KB
    participant Tools as Security Tools (HTTPX / Browser)
    participant DB as SQLite DB

    User->>UI: Input Target URL & Launch Scan
    UI->>API: POST /api/v1/scans
    API->>DB: Insert Scan Record (status='running')
    API->>Agent: ainvoke(initial_state)

    rect rgb(240, 248, 255)
        Note over Agent,Tools: Phase 1: Reconnaissance
        Agent->>Tools: Discover routes, forms, headers
        Tools-->>Agent: Discovered 9 endpoints, Server: Flask
    end

    rect rgb(255, 250, 240)
        Note over Agent,RAG: Phase 2 & 3: RAG-Grounded Planning
        Agent->>RAG: Query "IDOR and SQL Injection testing patterns"
        RAG-->>Agent: Returns relevant OWASP testing vectors
        Agent->>Agent: Plan tests: [TEST_SQLI_01, TEST_IDOR_02, TEST_BAC_03]
    end

    rect rgb(240, 255, 240)
        Note over Agent,Tools: Phase 4 & 5: Testing & Verification
        Agent->>Tools: Execute single quote and boolean tests on /search
        Tools-->>Agent: Returns sqlite3.OperationalError
        Agent->>Agent: Verifier corroborates evidence & assigns HIGH severity
    end

    rect rgb(255, 240, 245)
        Note over Agent,DB: Phase 6: Reporting & Persistence
        Agent->>DB: Save verified findings & execution traces
        Agent->>UI: Save Markdown Report
    end

    UI-->>User: Display Live Traces, Findings Breakdown, & Report
```

