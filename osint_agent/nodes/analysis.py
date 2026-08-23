"""Analysis node - decide whether to synthesize or gather more."""

from __future__ import annotations

import json
from typing import Any

from langchain_core.messages import AIMessage

from osint_agent.config import call_llm

ANALYSIS_PROMPT = """You are the ANALYSIS node of an OSINT pipeline.
You have received raw findings from reconnaissance and web-intelligence phases,
plus validation, cross-reference, and risk assessment results.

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

## Risk Assessment
{risk}

## Iteration
{iteration} / {max_iter}

Analyse all the data:
1. What key facts have we uncovered?
2. Are there contradictions or gaps?
3. Is the data sufficient to answer the query?

Return a JSON object (no markdown fences):
  {{"next_action": "synthesize" | "gather_more", "reasoning": "<one sentence>"}}
  If "gather_more", include a "suggestions" list of specific next steps.
"""


def analysis_node(state: dict[str, Any]) -> dict[str, Any]:
    # If autonomous scan ran, skip straight to synthesis
    if state.get("_autonomous_scan"):
        msg = AIMessage(content="[analysis] Autonomous scan complete -> synthesize")
        return {"iteration": state.get("iteration", 0) + 1, "next_action": "synthesize", "messages": [msg]}

    gathered = state.get("gathered_data", {})
    data_str = "\n\n".join(f"### {k}\n{v}" for k, v in gathered.items()) or "(no data)"
    history = state.get("conversation_history", "") or "(none)"
    validate = state.get("validate_result", "(not run)")
    cross_ref = state.get("cross_ref_result", "(not run)")
    risk = json.dumps(state.get("risk_score", {}), indent=2)

    resp = call_llm(ANALYSIS_PROMPT.format(
        query=state["query"], history=history, data=data_str,
        validate=validate, cross_ref=cross_ref, risk=risk,
        iteration=state.get("iteration", 0), max_iter=state.get("max_iterations", 3),
    ), state["query"])

    try:
        decision = json.loads(resp)
    except json.JSONDecodeError:
        decision = {"next_action": "synthesize", "reasoning": "parse failure"}

    iteration = state.get("iteration", 0) + 1
    if iteration >= state.get("max_iterations", 3):
        decision["next_action"] = "synthesize"

    msg = AIMessage(content=f"[analysis] {decision.get('reasoning', '')} -> {decision['next_action']}")
    return {"iteration": iteration, "next_action": decision["next_action"], "messages": [msg]}
