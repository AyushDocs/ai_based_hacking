"""Synthesis node - produce final intelligence report."""

from __future__ import annotations

import json
from typing import Any

from langchain_core.messages import AIMessage

from analytics import full_analysis
from osint_agent.config import call_llm

SYNTHESIS_PROMPT = """You are the SYNTHESIS node of an OSINT pipeline.
Combine all gathered findings into a clear, structured intelligence report.
Use prior conversation context to avoid repeating known information.
Incorporate all graph analytics, risk assessment, and confidence data.

## Original query
{query}

## Prior conversation
{history}

## Gathered data
{data}

## Validation
{validate}

## Cross-Reference
{cross_ref}

## Knowledge Graph Insights
{kg_insights}

## Risk Assessment
{risk}

## Confidence
{confidence}

## Hypotheses
{hypotheses}

## Data Quality
{quality}

## Research Recommendations
{recommendations}

Produce:
- **Summary** - one-paragraph answer to the query
- **Key Findings** - bullet list of discovered facts
- **Relationships Discovered** - entities connected to the target
- **Sources Used** - which tools/phases contributed
- **Risk Assessment** - risk score, level, and factors
- **Confidence Level** - overall confidence and reasoning
- **Hypotheses** - insights from graph pattern analysis
- **Data Quality** - quality score and any issues
- **Graph Analytics** - PageRank, centrality, communities, attack paths
- **Recommended Next Steps** - what further investigation could help
"""


def synthesis_node(state: dict[str, Any]) -> dict[str, Any]:
    gathered = state.get("gathered_data", {})

    # If autonomous scan was run, its output IS the final report — skip LLM synthesis
    web_intel_data = gathered.get("web_intel", "")
    if web_intel_data.startswith("# OSINT Report:"):
        return {"final_answer": web_intel_data, "messages": [AIMessage(content=web_intel_data)]}

    # If query was handled by autonomous tool (has _autonomous_scan flag), just return gathered data
    if state.get("_autonomous_scan") and web_intel_data:
        return {"final_answer": web_intel_data, "messages": [AIMessage(content=web_intel_data)]}

    data_str = "\n\n".join(f"### {k}\n{v}" for k, v in gathered.items()) or "(no data)"
    history = state.get("conversation_history", "") or "(none)"

    kg = state.get("knowledge_graph")
    kg_insights = "(no knowledge graph data)"
    if kg and kg.graph.number_of_nodes() > 0:
        fa = full_analysis(kg)
        kg_insights = json.dumps(fa, indent=2, default=str)

    report = call_llm(SYNTHESIS_PROMPT.format(
        query=state["query"], history=history, data=data_str,
        validate=state.get("validate_result", "(not run)"),
        cross_ref=state.get("cross_ref_result", "(not run)"),
        kg_insights=kg_insights,
        risk=json.dumps(state.get("risk_score", {}), indent=2),
        confidence=f"{state.get('confidence', 0):.2f}",
        hypotheses="\n".join(f"- {h}" for h in state.get("hypotheses", [])),
        quality=json.dumps(state.get("data_quality", {}), indent=2),
        recommendations="\n".join(f"- {r}" for r in state.get("research_recommendations", [])),
    ), state["query"])

    return {"final_answer": report, "messages": [AIMessage(content=report)]}
