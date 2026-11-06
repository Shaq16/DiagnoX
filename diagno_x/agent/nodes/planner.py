"""
Planner Node for DiagnoX LangGraph agent.

Forms the central reasoning loop: analyzes mapped attack surface, prior test results,
and retrieves specialized security testing procedures via Agentic RAG.
Dynamically plans, adapts, or terminates the assessment workflow.
"""

import json
import logging
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin

from diagno_x.agent.llm_client import llm_client
from diagno_x.agent.prompts.templates import TEST_PLANNING_PROMPT
from diagno_x.agent.state import AgentState
from diagno_x.rag.knowledge_base import SecurityKnowledgeBase

logger = logging.getLogger("diagno_x.agent.nodes.planner")


async def planner_node(state: AgentState) -> dict[str, Any]:
    """Reason over attack surface, adapt test plan, or decide to terminate."""
    scan_id = state["scan_id"]
    target_url = state["target_url"]
    iteration = state.get("iteration", 0) + 1
    max_iterations = state.get("max_iterations", 5)
    attack_surface = state.get("attack_surface", [])
    test_results = state.get("test_results", [])
    plan_history = list(state.get("plan_history", []))
    trace = list(state.get("trace", []))
    rag_queries = list(state.get("rag_queries", []))
    rag_results = list(state.get("rag_results", []))

    logger.info(f"[{scan_id}] Planner reasoning loop: Iteration {iteration}/{max_iterations}")

    # Check termination condition
    if iteration > max_iterations:
        trace.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "node": "planner",
            "action": "evaluate_stopping_condition",
            "input_summary": f"Iteration limit reached ({iteration-1}/{max_iterations})",
            "output_summary": "Halting testing loop to compile final report.",
            "decision": "Stop testing and transition to Reporter node.",
        })
        return {
            "iteration": iteration,
            "should_continue": False,
            "current_phase": "reporting",
            "current_plan": [],
            "trace": trace,
        }

    # Find already tested endpoints/categories
    tested_pairs = set()
    for res in test_results:
        tested_pairs.add((res.get("category"), res.get("target")))

    # 1. Agentic RAG: the agent decides what to retrieve from the still-untested
    #    attack surface, then grades the relevance of the result and re-queries
    #    with a broader formulation if the context comes back weak.
    kb = SecurityKnowledgeBase()
    needed_categories = list({entry.get("category") for entry in attack_surface if (entry.get("category"), entry.get("target")) not in tested_pairs})
    rag_context = ""
    if needed_categories:
        rag_query = f"vulnerability testing techniques for {', '.join(needed_categories)}"
        rag_queries.append(rag_query)
        retrieval = kb.agentic_retrieve(rag_query, n_results=3)
        rag_context = retrieval["context"]
        rag_results.extend(retrieval["hits"])
        rlog = retrieval["log"]
        # Make the retrieve -> grade -> (re-query) decision observable.
        if rlog["requeried"]:
            rag_decision = (
                f"RAG graded '{rlog['grade']}' (best distance {rlog['best_distance']}); "
                f"re-queried with broader '{rlog['fallback_query']}'."
            )
        else:
            rag_decision = f"RAG context graded relevant (best distance {rlog['best_distance']})."
        trace.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "node": "planner",
            "action": "agentic_rag_retrieve",
            "input_summary": f"Query: {rag_query}",
            "output_summary": f"Retrieved {rlog['n_hits']} chunks; grade={rlog['grade']}.",
            "decision": rag_decision,
        })

    # 2. Formulate deterministic planned tests for un-tested surfaces
    planned_tests = []
    test_counter = len(test_results) + 1

    for vector in attack_surface:
        category = vector.get("category")
        target = vector.get("target")

        if (category, target) in tested_pairs:
            continue

        if category == "sql_injection":
            planned_tests.append({
                "test_id": f"TEST_SQLI_{test_counter:02d}",
                "category": "sql_injection",
                "target": target,
                "method": "GET",
                "param": "q",
                "payload": "' OR 1=1--",
                "priority": "high",
                "hypothesis": "Parameter directly concatenated into SQL query without binding.",
                "status": "pending",
            })
            test_counter += 1

        elif category == "broken_access_control":
            if "/admin" in target:
                planned_tests.append({
                    "test_id": f"TEST_BAC_ADMIN_{test_counter:02d}",
                    "category": "broken_access_control",
                    "target": target,
                    "method": "GET",
                    "priority": "critical",
                    "hypothesis": "Administrative route accessible without valid session authorization.",
                    "status": "pending",
                })
            else:
                planned_tests.append({
                    "test_id": f"TEST_IDOR_{test_counter:02d}",
                    "category": "broken_access_control",
                    "target": target,
                    "method": "GET",
                    "param": "id",
                    "priority": "high",
                    "hypothesis": "Manipulating direct object identifier accesses unauthorized user record.",
                    "status": "pending",
                })
            test_counter += 1

        elif category == "auth_weaknesses":
            planned_tests.append({
                "test_id": f"TEST_AUTH_{test_counter:02d}",
                "category": "auth_weaknesses",
                "target": target,
                "method": "POST",
                "priority": "high",
                "hypothesis": "Authentication accepts default administrator credentials.",
                "status": "pending",
            })
            test_counter += 1

        elif category == "info_exposure":
            planned_tests.append({
                "test_id": f"TEST_INFO_{test_counter:02d}",
                "category": "info_exposure",
                "target": target,
                "method": "GET",
                "priority": "high",
                "hypothesis": "Debug endpoint exposes runtime secrets and configuration keys.",
                "status": "pending",
            })
            test_counter += 1

        elif category == "security_misconfiguration":
            planned_tests.append({
                "test_id": f"TEST_MISCONFIG_{test_counter:02d}",
                "category": "security_misconfiguration",
                "target": target,
                "method": "GET",
                "priority": "medium",
                "hypothesis": "Server lacks defensive HTTP headers and security configurations.",
                "status": "pending",
            })
            test_counter += 1

        if len(planned_tests) >= 5:
            break

    # 3. LLM plan refinement if connected
    prompt = TEST_PLANNING_PROMPT.format(
        target_url=target_url,
        iteration=iteration,
        max_iterations=max_iterations,
        attack_surface=json.dumps(attack_surface),
        previous_results=json.dumps(test_results[-5:]),
        rag_context=rag_context,
    )
    refined_plan = await llm_client.ainvoke_json(prompt, fallback_data=planned_tests)
    if isinstance(refined_plan, list) and len(refined_plan) > 0:
        planned_tests = refined_plan

    should_continue = len(planned_tests) > 0

    trace.append({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "node": "planner",
        "action": "plan_tests",
        "input_summary": f"Iteration {iteration}: {len(attack_surface)} vectors, {len(test_results)} previous results.",
        "output_summary": f"Generated plan with {len(planned_tests)} targeted security tests.",
        "decision": "Proceed to Tester node." if should_continue else "All targets verified. Proceed to Reporter node.",
    })

    if planned_tests:
        plan_history.append({"iteration": iteration, "plan": planned_tests})

    return {
        "iteration": iteration,
        "current_plan": planned_tests,
        "plan_history": plan_history,
        "should_continue": should_continue,
        "current_phase": "testing" if should_continue else "reporting",
        "rag_queries": rag_queries,
        "rag_results": rag_results,
        "trace": trace,
    }

