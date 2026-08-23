"""Risk Assessor node - compute risk, confidence, hypotheses."""

from __future__ import annotations

from typing import Any

from langchain_core.messages import AIMessage

from analytics import (
    compute_risk_score, compute_confidence, generate_hypotheses, assess_data_quality,
)


def risk_assessor_node(state: dict[str, Any]) -> dict[str, Any]:
    kg = state.get("knowledge_graph")
    if not kg or kg.graph.number_of_nodes() == 0:
        return {"risk_score": {"risk_score": 0, "risk_level": "UNKNOWN"}, "confidence": 0.0, "hypotheses": [], "data_quality": {}}
    risk = compute_risk_score(kg)
    conf = compute_confidence(kg)
    hyps = generate_hypotheses(kg)
    quality = assess_data_quality(kg)
    msg = AIMessage(
        content=f"[risk] Score: {risk['risk_score']}/100 ({risk['risk_level']}) | "
                f"Confidence: {conf['overall_confidence']:.2f} | "
                f"Hypotheses: {len(hyps)} | Quality: {quality['quality_score']:.2f}"
    )
    return {
        "risk_score": risk, "confidence": conf["overall_confidence"],
        "hypotheses": hyps, "data_quality": quality,
        "messages": [msg],
    }
