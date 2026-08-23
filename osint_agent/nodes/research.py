"""Research Recommendation node - suggest next investigation steps."""

from __future__ import annotations

import json
from typing import Any

from langchain_core.messages import AIMessage

from osint_agent.config import call_llm

RESEARCH_PROMPT = """You are the RESEARCH RECOMMENDATION node of an OSINT pipeline.
Based on the current state of gathered data, risk score, confidence, and data quality,
recommend what additional OSINT research would be most valuable.

## Query
{query}

## Risk Score
{risk}

## Confidence
{confidence}

## Data Quality
{quality}

## Hypotheses
{hypotheses}

## Gaps Identified
{gaps}

Return a JSON object (no markdown fences):
  {{"recommendations": ["specific tool to run and why"], "priority": "high"/"medium"/"low", "reasoning": "one sentence"}}
"""


def research_recommendation_node(state: dict[str, Any]) -> dict[str, Any]:
    risk = state.get("risk_score", {})
    conf = state.get("confidence", 0)
    quality = state.get("data_quality", {})
    hyps = state.get("hypotheses", [])

    gaps = []
    if quality.get("orphan_entities", 0) > 0:
        gaps.append(f"{quality['orphan_entities']} orphan entities need relationships")
    if conf < 0.5:
        gaps.append("Low overall confidence - more corroboration needed")
    if risk.get("risk_score", 0) > 50:
        gaps.append("High risk score - deeper investigation needed")

    resp = call_llm(RESEARCH_PROMPT.format(
        query=state["query"],
        risk=json.dumps(risk, indent=2),
        confidence=f"{conf:.2f}",
        quality=json.dumps(quality, indent=2),
        hypotheses="\n".join(f"- {h}" for h in hyps),
        gaps="\n".join(f"- {g}" for g in gaps) or "(none)",
    ), state["query"])

    try:
        recs = json.loads(resp)
        recommendations = recs.get("recommendations", [])
    except json.JSONDecodeError:
        recommendations = [resp[:500]]

    msg = AIMessage(content=f"[research] Recommendations: {len(recommendations)}")
    return {"research_recommendations": recommendations, "messages": [msg]}
