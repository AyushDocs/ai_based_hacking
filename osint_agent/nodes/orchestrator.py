"""Orchestrator node - decides which phases to run."""

from __future__ import annotations

import json
from typing import Any

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import BaseTool

from osint_agent.config import call_llm, llm

ORCH_PROMPT = """You are the ORCHESTRATOR of an OSINT pipeline.
Given the user query and any prior conversation context, decide which reconnaissance phases to run.

Available phases:
  "recon"        - DNS, WHOIS, port scan, Shodan, geolocation, subdomains, BGP, traceroute, certs
  "web_intel"    - web search, page scraping, email harvesting, doc/image analysis, archives, social, code dorks, threat intel
  "offensive"    - Kali Linux tools: password cracking (hydra/john/hashcat), SQL injection (sqlmap), web vuln scanning (nikto/whatweb), directory bruteforce (gobuster/wfuzz), network scanning (nmap/netdiscover), exploit search (searchsploit), DNS enum (dnsrecon/dnsenum), header injection tests, CRLF injection, open redirects

Return a JSON object (no markdown fences) with:
  {"phases": ["recon", "web_intel"],  "reasoning": "<one sentence>"}

Rules:
- If the query is about a domain/IP/network -> include "recon"
- If the query is about people, emails, documents, websites -> include "web_intel"
- If the query asks to hack, brute-force, crack, test for vulnerabilities, or perform active attacks -> include "offensive"
- If the query asks for password cracking, SQL injection, header injection, directory bruteforce -> include "offensive"
- Almost always include "recon" and "web_intel" unless the query is trivially narrow.
- "offensive" should only be included when the user explicitly requests active testing or attacks.
- If prior conversation provides context, use it to refine your decision.
"""

# Keywords that indicate the user wants a full autonomous scan
_SCAN_KEYWORDS = [
    "scan", "investigate", "full osint", "comprehensive", "deep dive",
    "who is", "tell me about", "research this person", "osint on",
    "look into", "profile", "dossier", "background check",
]


def _is_scan_request(query: str) -> bool:
    """Check if the query is asking for a full autonomous OSINT scan."""
    q = query.lower()
    return any(kw in q for kw in _SCAN_KEYWORDS)


def orchestrator_node(state: dict[str, Any]) -> dict[str, Any]:
    query = state["query"]
    history = state.get("conversation_history", "")
    context = f"## Prior conversation\n{history}\n\n" if history else ""

    # Check if this is a full scan request -> use autonomous tool
    if _is_scan_request(query):
        msg = AIMessage(content="[orchestrator] Full OSINT scan requested. Running autonomous pipeline...")
        return {
            "current_phase": "web_intel",
            "queued_phases": [],
            "messages": [msg],
            "_autonomous_scan": True,
            "_scan_query": query,
        }

    resp = call_llm(ORCH_PROMPT, f"{context}## Current query\n{query}")
    try:
        plan = json.loads(resp)
    except json.JSONDecodeError:
        plan = {"phases": ["recon", "web_intel"], "reasoning": "default fallback"}
    phases = plan.get("phases", ["recon", "web_intel"])
    msg = AIMessage(content=f"[orchestrator] Phases selected: {phases}. {plan.get('reasoning', '')}")
    first = phases[0] if phases else "validate"
    rest = phases[1:] if len(phases) > 1 else []
    return {"current_phase": first, "queued_phases": rest, "messages": [msg]}
