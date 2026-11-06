"""
LangGraph Orchestration Graph for DiagnoX.

Assembles the autonomous Plan -> Test -> Observe -> Verify -> Adapt -> Stop loop
into a compiled, observable state graph.
"""

import logging
from typing import Literal

from langgraph.graph import END, StateGraph

from diagno_x.agent.nodes import (
    attack_surface_node,
    planner_node,
    recon_node,
    reporter_node,
    tester_node,
    verifier_node,
)
from diagno_x.agent.state import AgentState

logger = logging.getLogger("diagno_x.agent.graph")


def should_test_or_report(state: AgentState) -> Literal["tester", "reporter"]:
    """Conditional routing after planner node.

    If the planner generated tests and should_continue is True, proceed to tester.
    Otherwise, route directly to reporter.
    """
    should_continue = state.get("should_continue", True)
    current_plan = state.get("current_plan", [])

    if should_continue and len(current_plan) > 0:
        return "tester"
    return "reporter"


def should_continue_or_report(state: AgentState) -> Literal["planner", "reporter"]:
    """Conditional routing after verifier node.

    Evaluates whether more iterations/untested surfaces remain.
    Loops back to planner or terminates to reporter.
    """
    iteration = state.get("iteration", 0)
    max_iterations = state.get("max_iterations", 5)
    should_continue = state.get("should_continue", True)

    if should_continue and iteration < max_iterations:
        return "planner"
    return "reporter"


def create_security_agent():
    """Create and compile the DiagnoX LangGraph security assessment workflow.

    Workflow Structure:
        [Entry] -> recon -> attack_surface -> planner
                                                 |
                       +-------------------------+------------------------+
                       | (tests available)                                | (done/halt)
                       v                                                  v
                     tester                                            reporter -> [END]
                       |                                                  ^
                       v                                                  |
                    verifier ---------------------------------------------+
                       |                           (iteration limit/done)
                       v (continue adaptation)
                    planner
    """
    workflow = StateGraph(AgentState)

    # Register workflow nodes
    workflow.add_node("recon", recon_node)
    workflow.add_node("attack_surface", attack_surface_node)
    workflow.add_node("planner", planner_node)
    workflow.add_node("tester", tester_node)
    workflow.add_node("verifier", verifier_node)
    workflow.add_node("reporter", reporter_node)

    # Define linear entry and reconnaissance flow
    workflow.set_entry_point("recon")
    workflow.add_edge("recon", "attack_surface")
    workflow.add_edge("attack_surface", "planner")

    # Planner dynamic branching
    workflow.add_conditional_edges(
        "planner",
        should_test_or_report,
        {
            "tester": "tester",
            "reporter": "reporter",
        },
    )

    # Tester to verifier transition
    workflow.add_edge("tester", "verifier")

    # Verifier feedback and loop-back adaptation
    workflow.add_conditional_edges(
        "verifier",
        should_continue_or_report,
        {
            "planner": "planner",
            "reporter": "reporter",
        },
    )

    # Terminal edge
    workflow.add_edge("reporter", END)

    app = workflow.compile()
    logger.info("Compiled DiagnoX LangGraph security assessment agent.")
    return app
