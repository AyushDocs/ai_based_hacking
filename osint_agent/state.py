"""LangGraph state definition for the OSINT pipeline."""

from __future__ import annotations

import operator
from typing import Annotated, Any

from knowledge_graph import OSINTKnowledgeGraph


class OSINTState(dict):
    query: str
    gathered_data: Annotated[dict, lambda a, b: {**a, **b}]
    current_phase: str
    queued_phases: list[str]
    iteration: int
    max_iterations: int
    messages: Annotated[list, operator.add]
    next_action: str
    final_answer: str
    conversation_history: str
    knowledge_graph: OSINTKnowledgeGraph | None
    confidence: float
    risk_score: dict[str, Any]
    hypotheses: list[str]
    data_quality: dict[str, Any]
    validate_result: str
    cross_ref_result: str
    research_recommendations: list[str]
    _autonomous_scan: bool
    _scan_query: str


def default_state(
    query: str,
    conversation_history: str = "",
    kg: OSINTKnowledgeGraph | None = None,
) -> dict:
    return {
        "query": query,
        "gathered_data": {},
        "current_phase": "orchestrator",
        "queued_phases": [],
        "iteration": 0,
        "max_iterations": 3,
        "messages": [],
        "next_action": "",
        "final_answer": "",
        "conversation_history": conversation_history,
        "knowledge_graph": kg,
        "confidence": 0.0,
        "risk_score": {},
        "hypotheses": [],
        "data_quality": {},
        "validate_result": "",
        "cross_ref_result": "",
        "research_recommendations": [],
        "_autonomous_scan": False,
        "_scan_query": "",
    }
