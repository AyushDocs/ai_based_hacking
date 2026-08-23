"""Validate node - data consistency and completeness check."""

from __future__ import annotations

import json
from typing import Any

from langchain_core.messages import AIMessage

from osint_agent.config import call_llm

VALIDATE_PROMPT = """You are the VALIDATION node of an OSINT pipeline.
Analyse the gathered data for:
1. Consistency - are there contradictions between sources?
2. Completeness - what key data is missing?
3. Reliability - are the sources trustworthy?

## Query
{query}

## Gathered data
{data}

## Knowledge Graph Confidence
{confidence}

Return a JSON object (no markdown fences):
  {{"consistent": true/false, "quality": "high"/"medium"/"low", "contradictions": ["list of issues"], "missing_data": ["list of gaps"], "reasoning": "one sentence"}}
"""


def validate_node(state: dict[str, Any]) -> dict[str, Any]:
    gathered = state.get("gathered_data", {})
    data_str = "\n\n".join(f"### {k}\n{v}" for k, v in gathered.items()) or "(no data)"
    conf = state.get("confidence", 0.0)
    resp = call_llm(VALIDATE_PROMPT.format(
        query=state["query"], data=data_str, confidence=f"{conf:.2f}",
    ), state["query"])
    msg = AIMessage(content=f"[validate] {resp[:200]}")
    return {"validate_result": resp, "messages": [msg]}
