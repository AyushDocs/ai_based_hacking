"""LangGraph state machine construction and routing."""

from __future__ import annotations

import json
from typing import Any

from langgraph.graph import END, START, StateGraph

from osint_agent.state import OSINTState
from osint_agent.nodes import (
    orchestrator_node, recon_node, web_intel_node, offensive_node,
    validate_node, cross_ref_node, risk_assessor_node,
    research_recommendation_node, analysis_node, synthesis_node,
)


# ── Routing functions ───────────────────────────────────────────────────────

def orchestrator_route(state: dict[str, Any]) -> list[str]:
    phases = state.get("current_phase", "recon,web_intel").split(",")
    return [p.strip() for p in phases]


def phase_done_route(state: dict[str, Any]) -> str:
    # If autonomous scan ran, skip straight to synthesis
    if state.get("_autonomous_scan"):
        return "validate"  # Will route to synthesis via validate
    queued = state.get("queued_phases", [])
    if queued:
        next_phase = queued[0]
        state["queued_phases"] = queued[1:]
        return next_phase
    return "validate"


def validate_route(state: dict[str, Any]) -> str:
    # If autonomous scan ran, skip to synthesis
    if state.get("_autonomous_scan"):
        return "cross_ref"  # Will chain to synthesis
    try:
        v = json.loads(state.get("validate_result", "{}"))
        if v.get("missing_data") and len(v["missing_data"]) > 2:
            return "research_recommendation"
    except (json.JSONDecodeError, TypeError):
        pass
    return "cross_ref"


def cross_ref_to_risk(_state: dict[str, Any]) -> str:
    return "risk_assessor"


def risk_to_analysis(_state: dict[str, Any]) -> str:
    return "analysis"


def research_to_recon(_state: dict[str, Any]) -> str:
    return "recon"


def analysis_route(state: dict[str, Any]) -> str:
    if state.get("next_action") == "gather_more":
        queued = state.get("queued_phases", [])
        if queued:
            next_phase = queued[0]
            state["queued_phases"] = queued[1:]
            return next_phase
        return "recon"
    return "synthesis"


# ── Graph construction ──────────────────────────────────────────────────────

#
#                    orchestrator
#                    /     |     \
#                 recon  web_intel  offensive
#                    \     |     /
#                   validate  <-- research_recommendation (if gaps)
#                      |
#                   cross_ref
#                      |
#                  risk_assessor
#                      |
#                   analysis  -----> synthesis -> END
#                      ^               |
#                      +---gather_more-+

def build_osint_graph(model_name: str = "gpt-3.5-turbo"):
    graph = StateGraph(OSINTState)

    graph.add_node("orchestrator", orchestrator_node)
    graph.add_node("recon", recon_node)
    graph.add_node("web_intel", web_intel_node)
    graph.add_node("offensive", offensive_node)
    graph.add_node("validate", validate_node)
    graph.add_node("cross_ref", cross_ref_node)
    graph.add_node("risk_assessor", risk_assessor_node)
    graph.add_node("research_recommendation", research_recommendation_node)
    graph.add_node("analysis", analysis_node)
    graph.add_node("synthesis", synthesis_node)

    graph.add_edge(START, "orchestrator")

    graph.add_conditional_edges("orchestrator", orchestrator_route, {
        "recon": "recon", "web_intel": "web_intel", "offensive": "offensive",
    })

    graph.add_conditional_edges("recon", phase_done_route, {
        "validate": "validate", "recon": "recon", "web_intel": "web_intel", "offensive": "offensive",
    })
    graph.add_conditional_edges("web_intel", phase_done_route, {
        "validate": "validate", "recon": "recon", "web_intel": "web_intel", "offensive": "offensive",
    })
    graph.add_conditional_edges("offensive", phase_done_route, {
        "validate": "validate", "recon": "recon", "web_intel": "web_intel", "offensive": "offensive",
    })

    graph.add_conditional_edges("validate", validate_route, {
        "cross_ref": "cross_ref",
        "research_recommendation": "research_recommendation",
    })

    graph.add_conditional_edges("cross_ref", cross_ref_to_risk, {"risk_assessor": "risk_assessor"})
    graph.add_conditional_edges("risk_assessor", risk_to_analysis, {"analysis": "analysis"})
    graph.add_conditional_edges("research_recommendation", research_to_recon, {"recon": "recon"})

    graph.add_conditional_edges("analysis", analysis_route, {
        "recon": "recon", "web_intel": "web_intel", "synthesis": "synthesis",
    })

    graph.add_edge("synthesis", END)
    return graph.compile()
