"""Web Intelligence node - search, scraping, social, etc."""

from __future__ import annotations

from typing import Any

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from osint_agent.config import llm
from osint_agent.phase import WEB_INTEL_TOOLS, run_phase_tools, _execute_tool_call
from tools import full_osint_scan

WEB_INTEL_SYSTEM = """You are a WEB INTELLIGENCE specialist. You have these tools:
{tools}

Given the query, call the SINGLE most relevant tool. Do NOT run multiple tools.
Pick the one tool that best answers the question. If unsure, prefer serpapi_search.
When done, summarise findings under "## Web Intel Findings".

CRITICAL: When summarizing results about a person, you may find multiple people with the same name.
ONLY include information that matches the specific person described in the query (check institution, year, field).
Do NOT mix up results from different people with the same name.
If search results are ambiguous, say so explicitly.
"""


def web_intel_node(state: dict[str, Any]) -> dict[str, Any]:
    # Check if this is an autonomous scan request
    if state.get("_autonomous_scan"):
        query = state.get("_scan_query", state["query"])

        # Determine scan type from query
        scan_type = "person"
        q_lower = query.lower()
        if any(kw in q_lower for kw in ["domain", "website", "server", "ip"]):
            scan_type = "domain"

        # Extract target name from query (strip common phrases)
        target = query
        for phrase in ["scan ", "investigate ", "full osint on ", "comprehensive osint on ",
                        "tell me about ", "research ", "look into ", "osint on ",
                        "who is ", "background check on ", "dossier on ",
                        "do a full osint scan on ", "do a full osint on ",
                        "do a scan on ", "run a scan on "]:
            if phrase in q_lower:
                target = query.lower().replace(phrase, "", 1).strip()
                # Capitalize properly
                target = ' '.join(w.capitalize() if w[0].isalpha() else w for w in target.split())
                break

        # Run the autonomous scan tool directly
        result = full_osint_scan.invoke({"target": target, "scan_type": scan_type})

        gathered_new = dict(state.get("gathered_data", {}))
        gathered_new["web_intel"] = str(result)

        # Extract entities into KG
        kg = state.get("knowledge_graph")
        if kg:
            from extractors import extract_entities
            extract_entities(kg, "web_intel", str(result), state["query"])

        msg = AIMessage(content=f"[web_intel] Autonomous OSINT scan complete for '{target}'.")
        return {
            "gathered_data": gathered_new,
            "messages": [msg],
            "_autonomous_scan": True,
            "_scan_query": query,
        }

    return run_phase_tools("web_intel", WEB_INTEL_TOOLS, WEB_INTEL_SYSTEM, state)
