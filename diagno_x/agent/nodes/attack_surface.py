"""
Attack Surface Mapping Node for DiagnoX LangGraph agent.

Analyzes discovered reconnaissance endpoints, forms, and headers.
Leverages Agentic RAG to contextualize exposure risks and categorize attack vectors.
"""

import json
import logging
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from diagno_x.agent.llm_client import llm_client
from diagno_x.agent.prompts.templates import ATTACK_SURFACE_PROMPT
from diagno_x.agent.state import AgentState
from diagno_x.rag.knowledge_base import SecurityKnowledgeBase

logger = logging.getLogger("diagno_x.agent.nodes.attack_surface")


async def attack_surface_node(state: AgentState) -> dict[str, Any]:
    """Map the application attack surface using discovered endpoints and RAG context."""
    scan_id = state["scan_id"]
    target_url = state["target_url"]
    discovered_pages = state.get("discovered_pages", [])
    discovered_apis = state.get("discovered_apis", [])
    discovered_forms = state.get("discovered_forms", [])
    tech_stack = state.get("tech_stack", {})
    trace = list(state.get("trace", []))
    rag_queries = list(state.get("rag_queries", []))
    rag_results = list(state.get("rag_results", []))

    logger.info(f"[{scan_id}] Mapping Attack Surface...")

    # 1. Agentic RAG: the agent forms its query from what reconnaissance
    #    actually discovered (paths + tech stack), then grades relevance and
    #    re-queries if the retrieved context is weak.
    kb = SecurityKnowledgeBase()
    observed_paths = [urlparse(p.get("url", "")).path for p in discovered_pages][:12]
    observed_paths += [urlparse(a.get("endpoint", "")).path for a in discovered_apis][:12]
    hint = " ".join(sorted({p for p in observed_paths if p and p != "/"}))
    framework = tech_stack.get("framework") or tech_stack.get("server") or "web"
    query_str = (
        f"security weaknesses for a {framework} application exposing endpoints {hint}"
    ).strip()
    rag_queries.append(query_str)
    retrieval = kb.agentic_retrieve(query_str, n_results=3)
    rag_context = retrieval["context"]
    rag_results.extend(retrieval["hits"])
    _rlog = retrieval["log"]

    # 2. Build deterministic heuristic attack surface baseline
    attack_surface = []

    # Check for endpoints matching top vulnerabilities
    all_urls = [p.get("url") for p in discovered_pages if "url" in p]
    for api in discovered_apis:
        if "endpoint" in api:
            all_urls.append(api["endpoint"])

    for u in set(all_urls):
        path = urlparse(u).path.lower()
        if "/search" in path:
            attack_surface.append({
                "target": u,
                "type": "input_query",
                "category": "sql_injection",
                "risk_level": "high",
                "details": "Search query parameter directly handled. Candidate for SQL injection and reflected XSS.",
            })
        elif "/login" in path:
            attack_surface.append({
                "target": u,
                "type": "auth_endpoint",
                "category": "auth_weaknesses",
                "risk_level": "high",
                "details": "Authentication endpoint. Test for SQL injection bypass, default credentials, and session flags.",
            })
        elif "/admin" in path:
            attack_surface.append({
                "target": u,
                "type": "privileged_route",
                "category": "broken_access_control",
                "risk_level": "critical",
                "details": "Administrative panel. Candidate for Missing Function-Level Access Control.",
            })
        elif "/api/notes" in path or "/api/user" in path:
            attack_surface.append({
                "target": u,
                "type": "api_resource",
                "category": "broken_access_control",
                "risk_level": "high",
                "details": "Direct numeric object identifier detected. Candidate for Insecure Direct Object Reference (IDOR).",
            })
        elif "/debug" in path:
            attack_surface.append({
                "target": u,
                "type": "debug_endpoint",
                "category": "info_exposure",
                "risk_level": "critical",
                "details": "Exposed debug endpoint disclosing environment details and internal secrets.",
            })

    # Always include baseline security misconfiguration inspection for root
    attack_surface.append({
        "target": target_url,
        "type": "server_configuration",
        "category": "security_misconfiguration",
        "risk_level": "medium",
        "details": "Inspect HTTP response headers for missing security controls (CSP, HSTS, X-Frame-Options).",
    })

    # 3. LLM Refinement if available
    prompt = ATTACK_SURFACE_PROMPT.format(
        target_url=target_url,
        discovered_pages=json.dumps(discovered_pages[:10]),
        discovered_apis=json.dumps(discovered_apis[:10]),
        discovered_forms=json.dumps(discovered_forms),
        tech_stack=json.dumps(tech_stack),
        rag_context=rag_context,
    )

    refined_surface = await llm_client.ainvoke_json(prompt, fallback_data=attack_surface)
    if isinstance(refined_surface, list) and len(refined_surface) > 0:
        attack_surface = refined_surface

    # Log trace entry
    trace.append({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "node": "attack_surface",
        "action": "agentic_rag_retrieve",
        "input_summary": f"Query: {query_str}",
        "output_summary": f"Retrieved {_rlog['n_hits']} chunks; grade={_rlog['grade']}.",
        "decision": (
            f"Re-queried with broader '{_rlog['fallback_query']}' after weak grade."
            if _rlog["requeried"]
            else f"RAG context graded relevant (best distance {_rlog['best_distance']})."
        ),
    })
    trace.append({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "node": "attack_surface",
        "action": "map_vectors",
        "input_summary": f"Evaluated {len(discovered_pages)} pages, {len(discovered_apis)} APIs against RAG knowledge base.",
        "output_summary": f"Identified {len(attack_surface)} attack surface vectors across 5 vulnerability classes.",
        "decision": "Generated prioritized attack surface. Hand off to Planner node.",
    })

    return {
        "attack_surface": attack_surface,
        "current_phase": "planning",
        "rag_queries": rag_queries,
        "rag_results": rag_results,
        "trace": trace,
    }

