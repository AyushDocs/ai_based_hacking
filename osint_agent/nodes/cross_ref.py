"""Cross-reference node - correlate findings across phases."""

from __future__ import annotations

import json
from typing import Any

from langchain_core.messages import AIMessage

from osint_agent.config import call_llm

CROSSREF_PROMPT = """You are the CROSS-REFERENCE node of an OSINT pipeline.
Correlate findings from different phases. Identify:
1. Overlapping information (confirms reliability)
2. Unique findings from each phase
3. Gaps that could be filled by running additional tools

## Query
{query}

## Gathered data
{data}

## Knowledge Graph Summary
{kg_summary}

Return a JSON object (no markdown fences):
  {{"corroborated": ["confirmed facts"], "unique_findings": {{"recon": [...], "web_intel": [...]}}, "gaps": ["what is missing"], "next_steps": ["suggested tools to run"]}}
"""


def cross_ref_node(state: dict[str, Any]) -> dict[str, Any]:
    gathered = state.get("gathered_data", {})
    data_str = "\n\n".join(f"### {k}\n{v}" for k, v in gathered.items()) or "(no data)"
    kg = state.get("knowledge_graph")
    kg_summary = json.dumps(kg.get_graph_summary(), indent=2) if kg and kg.graph.number_of_nodes() > 0 else "(no KG data)"
    resp = call_llm(CROSSREF_PROMPT.format(
        query=state["query"], data=data_str, kg_summary=kg_summary,
    ), state["query"])
    msg = AIMessage(content=f"[cross_ref] {resp[:200]}")
    return {"cross_ref_result": resp, "messages": [msg]}
