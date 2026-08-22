"""LangGraph state-machine OSINT agent with memory, knowledge graph, analytics."""

from __future__ import annotations

import json
import operator
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Annotated, Any, Literal

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from langchain_core.tools import BaseTool
from langchain_openai import ChatOpenAI
from langgraph.graph import END, START, StateGraph
from langgraph.prebuilt import ToolNode

from knowledge_graph import OSINTKnowledgeGraph
from extractors import extract_entities
from analytics import (
    pagerank, betweenness_centrality, compute_risk_score,
    compute_confidence, generate_hypotheses, assess_data_quality,
    find_attack_paths, exposed_services, full_analysis, detect_communities,
)
from tools import (
    # Recon
    dns_lookup, whois_lookup, nmap_port_scan, shodan_host_lookup,
    geolocation_lookup, reverse_dns, bgp_lookup, traceroute_lookup,
    dns_record_lookup, subdomain_enum, crt_sh_search,
    # Web Intel
    serpapi_search, web_content_reader, email_harvester,
    domain_file_inspector, document_link_finder, document_content_loader,
    pdf_content_loader, image_link_finder, exif_metadata_extractor,
    hibp_breach_lookup, wayback_machine, urlscan_search, linkedin_search,
    github_dork, html_meta_extractor, screenshot_capture, threatfox_lookup,
    # Person OSINT
    linkedin_profile_lookup, instagram_lookup, facebook_lookup,
    academic_profile_lookup, person_profile_builder,
    # Infrastructure + Redirect
    redirect_chain_tracker, infrastructure_fingerprint,
    # Batch 1: No-API-Key
    username_enum, email_security_check, source_code_leak_scan, phone_number_lookup,
    # Batch 2: Crypto, Cloud, API, Vuln
    crypto_wallet_trace, cloud_storage_discover, api_endpoint_discover, vulnerability_lookup,
    # Batch 3: Person OSINT
    twitter_lookup, reddit_lookup, telegram_lookup, domain_to_person,
    # Batch 4: Subdomain, DNS, Certs
    subdomain_takeover_check, dns_history, certificate_monitor,
)
from mcp_bridge import get_kali_tools_offline, connect_kali, disconnect_kali
from chain_engine import plan_chain, execute_chain, chain_summary, CHAIN_TEMPLATES
from wordlist_generator import generate_wordlist, generate_dirlist
from monitor import WatchManager
from proxy import set_proxy, unset_proxy, get_proxy, check_proxy, check_tor, proxy_status
from exporter import export_html, export_pdf

# ════════════════════════════════════════════════════════════════════════════
# 1.  STATE
# ════════════════════════════════════════════════════════════════════════════

class OSINTState(dict):
    query: str
    gathered_data: dict[str, str]
    current_phase: str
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


def _default_state(
    query: str, conversation_history: str = "",
    kg: OSINTKnowledgeGraph | None = None,
) -> dict:
    return {
        "query": query,
        "gathered_data": {},
        "current_phase": "orchestrator",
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
    }


# ════════════════════════════════════════════════════════════════════════════
# 2.  TOOL GROUPS
# ════════════════════════════════════════════════════════════════════════════

RECON_TOOLS: list[BaseTool] = [
    dns_lookup, whois_lookup, nmap_port_scan, shodan_host_lookup,
    geolocation_lookup, reverse_dns, bgp_lookup, traceroute_lookup,
    dns_record_lookup, subdomain_enum, crt_sh_search,
    redirect_chain_tracker, infrastructure_fingerprint,
    cloud_storage_discover, api_endpoint_discover, subdomain_takeover_check,
]

WEB_INTEL_TOOLS: list[BaseTool] = [
    serpapi_search, web_content_reader, email_harvester,
    domain_file_inspector, document_link_finder, document_content_loader,
    pdf_content_loader, image_link_finder, exif_metadata_extractor,
    hibp_breach_lookup, wayback_machine, urlscan_search, linkedin_search,
    github_dork, html_meta_extractor, screenshot_capture, threatfox_lookup,
    # Person OSINT
    linkedin_profile_lookup, instagram_lookup, facebook_lookup,
    academic_profile_lookup, person_profile_builder,
    # Batch 1: No-API-Key
    username_enum, email_security_check, source_code_leak_scan, phone_number_lookup,
    # Batch 2: Crypto, Vuln
    crypto_wallet_trace, vulnerability_lookup,
    # Batch 3: Person OSINT
    twitter_lookup, reddit_lookup, telegram_lookup, domain_to_person,
    # Batch 4: DNS, Certs
    dns_history, certificate_monitor,
]

ALL_TOOLS: list[BaseTool] = RECON_TOOLS + WEB_INTEL_TOOLS

# Kali offensive tools — loaded offline (definitions only, container may not be running)
KALI_TOOLS: list[BaseTool] = get_kali_tools_offline()

# 3. LLM HELPERS

def _llm(model: str = "gpt-3.5-turbo", temp: float = 0.2):
    return ChatOpenAI(model=model, temperature=temp)

def _call_llm(system: str, user: str, model: str = "gpt-3.5-turbo") -> str:
    return _llm(model).invoke(
        [SystemMessage(content=system), HumanMessage(content=user)]
    ).content


# 4. PHASE TOOL EXECUTION

def _run_phase_tools(phase_name, tools, system_prompt, state):
    tool_descs = "\n".join(f"- {t.name}: {t.description}" for t in tools)
    gathered = state.get("gathered_data", {})
    existing = "\n".join(f"### {k}\n{v}" for k, v in gathered.items()) if gathered else "(none yet)"
    history = state.get("conversation_history", "")
    history_block = f"## Prior conversation\n{history}\n\n" if history else ""
    user_msg = (
        f"{history_block}Query: {state['query']}\n\n"
        f"Data already gathered:\n{existing}\n\n"
        f"Run the most useful {phase_name} tool(s) and return results."
    )
    tool_node = ToolNode(tools)
    llm = _llm().bind_tools(tools)
    messages = [
        SystemMessage(content=system_prompt.format(tools=tool_descs)),
        HumanMessage(content=user_msg),
    ]
    ai = llm.invoke(messages)
    messages.append(ai)
    if ai.tool_calls:
        tool_result = tool_node.invoke({"messages": messages})
        messages.extend(tool_result["messages"])

    findings = ""
    for m in reversed(messages):
        if isinstance(m, AIMessage) and not m.tool_calls:
            findings = m.content
            break

    gathered_new = dict(state.get("gathered_data", {}))
    gathered_new[phase_name] = findings

    kg = state.get("knowledge_graph")
    if kg:
        for m in messages:
            if hasattr(m, "content") and isinstance(m.content, str) and m.type == "tool":
                extract_entities(kg, phase_name, m.content, state["query"])
        if findings:
            extract_entities(kg, phase_name, findings, state["query"])

    return {"gathered_data": gathered_new, "messages": []}

# 5. GRAPH NODES

# -- 5a. Orchestrator --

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

def orchestrator_node(state):
    history = state.get("conversation_history", "")
    context = f"## Prior conversation\n{history}\n\n" if history else ""
    resp = _call_llm(ORCH_PROMPT, f"{context}## Current query\n{state['query']}")
    try:
        plan = json.loads(resp)
    except json.JSONDecodeError:
        plan = {"phases": ["recon", "web_intel"], "reasoning": "default fallback"}
    phases = plan.get("phases", ["recon", "web_intel"])
    msg = AIMessage(content=f"[orchestrator] Phases selected: {phases}. {plan.get('reasoning', '')}")
    return {"current_phase": ",".join(phases), "messages": [msg]}


# -- 5b. Recon node --

RECON_SYSTEM = """You are a RECONNAISSANCE specialist. You have these tools:
{tools}

Given the query and any prior conversation context, call the most relevant tool(s).
After each call, decide if you need more recon tools.
When done, summarise findings under "## Recon Findings".
"""

def recon_node(state):
    return _run_phase_tools("recon", RECON_TOOLS, RECON_SYSTEM, state)


# -- 5c. Web-intel node --

WEB_INTEL_SYSTEM = """You are a WEB INTELLIGENCE specialist. You have these tools:
{tools}

Given the query and any prior context, call the most relevant tool(s).
After each call, decide if you need more web-intel tools.
When done, summarise findings under "## Web Intel Findings".
"""

def web_intel_node(state):
    return _run_phase_tools("web_intel", WEB_INTEL_TOOLS, WEB_INTEL_SYSTEM, state)

# -- 5c. Offensive node (Kali MCP) --

OFFENSIVE_SYSTEM = """You are the OFFENSIVE node of an OSINT pipeline.
You have access to Kali Linux offensive security tools via the MCP bridge.

Available Kali tools:
{tools}

Use these tools to actively test the target. Common workflows:
- Password brute-force: Use kali_hydra_brute against login pages
- SQL injection: Use kali_sqlmap_scan against URL parameters
- Directory discovery: Use kali_gobuster_dir to find hidden paths
- Web vulnerabilities: Use kali_nikto_scan for server misconfigs
- Header injection: Use kali_host_header_injection, kali_crlf_injection_check
- Open redirects: Use kali_open_redirect_check
- Exploit search: Use kali_searchsploit_search for known CVEs
- Network discovery: Use kali_nmap_scan for port/service enumeration

CRITICAL: Only run tools when explicitly requested. Return the raw tool output.
"""

def offensive_node(state):
    """Run Kali offensive tools via MCP bridge."""
    # Check if Kali container is available
    try:
        from mcp_bridge import get_kali_client
        client = get_kali_client()
        if not client or not client.is_connected():
            # Try to connect
            if not connect_kali():
                return {
                    "gathered_data": {
                        **state.get("gathered_data", {}),
                        "offensive": "Error: Kali MCP container not available. Build it first: cd docker/kali-mcp && bash build.sh",
                    },
                    "messages": [],
                }
            # Refresh tools after connecting
            from mcp_bridge import get_kali_tools
            kali_tools = get_kali_tools()
        else:
            kali_tools = get_kali_tools()
    except Exception as e:
        return {
            "gathered_data": {
                **state.get("gathered_data", {}),
                "offensive": f"Error initializing Kali tools: {e}",
            },
            "messages": [],
        }

    if not kali_tools:
        return {
            "gathered_data": {
                **state.get("gathered_data", {}),
                "offensive": "No Kali tools available. Check that the Docker image is built.",
            },
            "messages": [],
        }

    return _run_phase_tools("offensive", kali_tools, OFFENSIVE_SYSTEM, state)

# -- 5d. Validate node --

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

def validate_node(state):
    gathered = state.get("gathered_data", {})
    data_str = "\n\n".join(f"### {k}\n{v}" for k, v in gathered.items()) or "(no data)"
    conf = state.get("confidence", 0.0)
    resp = _call_llm(VALIDATE_PROMPT.format(
        query=state["query"], data=data_str, confidence=f"{conf:.2f}",
    ), state["query"])
    msg = AIMessage(content=f"[validate] {resp[:200]}")
    return {"validate_result": resp, "messages": [msg]}


# -- 5e. Cross-reference node --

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

def cross_ref_node(state):
    gathered = state.get("gathered_data", {})
    data_str = "\n\n".join(f"### {k}\n{v}" for k, v in gathered.items()) or "(no data)"
    kg = state.get("knowledge_graph")
    kg_summary = json.dumps(kg.get_graph_summary(), indent=2) if kg and kg.graph.number_of_nodes() > 0 else "(no KG data)"
    resp = _call_llm(CROSSREF_PROMPT.format(
        query=state["query"], data=data_str, kg_summary=kg_summary,
    ), state["query"])
    msg = AIMessage(content=f"[cross_ref] {resp[:200]}")
    return {"cross_ref_result": resp, "messages": [msg]}


# -- 5f. Risk Assessor node --

def risk_assessor_node(state):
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


# -- 5g. Research Recommendation node --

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

def research_recommendation_node(state):
    kg = state.get("knowledge_graph")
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

    resp = _call_llm(RESEARCH_PROMPT.format(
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

# -- 5h. Analysis node --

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

def analysis_node(state):
    gathered = state.get("gathered_data", {})
    data_str = "\n\n".join(f"### {k}\n{v}" for k, v in gathered.items()) or "(no data)"
    history = state.get("conversation_history", "") or "(none)"
    validate = state.get("validate_result", "(not run)")
    cross_ref = state.get("cross_ref_result", "(not run)")
    risk = json.dumps(state.get("risk_score", {}), indent=2)

    resp = _call_llm(ANALYSIS_PROMPT.format(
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


# -- 5i. Synthesis node --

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

def synthesis_node(state):
    gathered = state.get("gathered_data", {})
    data_str = "\n\n".join(f"### {k}\n{v}" for k, v in gathered.items()) or "(no data)"
    history = state.get("conversation_history", "") or "(none)"

    kg = state.get("knowledge_graph")
    kg_insights = "(no knowledge graph data)"
    if kg and kg.graph.number_of_nodes() > 0:
        fa = full_analysis(kg)
        kg_insights = json.dumps(fa, indent=2, default=str)

    report = _call_llm(SYNTHESIS_PROMPT.format(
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

# 6. CONDITIONAL EDGES & ROUTING

def orchestrator_route(state):
    phases = state.get("current_phase", "recon,web_intel").split(",")
    return [p.strip() for p in phases]

def recon_to_validate(_state):
    return "validate"

def web_intel_to_validate(_state):
    return "validate"

def validate_route(state):
    try:
        v = json.loads(state.get("validate_result", "{}"))
        if v.get("missing_data") and len(v["missing_data"]) > 2:
            return "research_recommendation"
    except (json.JSONDecodeError, TypeError):
        pass
    return "cross_ref"

def cross_ref_to_risk(_state):
    return "risk_assessor"

def risk_to_analysis(_state):
    return "analysis"

def research_to_recon(_state):
    return "recon"

def analysis_route(state):
    if state.get("next_action") == "gather_more":
        phases = state.get("current_phase", "recon,web_intel").split(",")
        return phases[0].strip()
    return "synthesis"


# 7. BUILD GRAPH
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

def build_osint_graph(model_name="gpt-3.5-turbo"):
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

    graph.add_conditional_edges("recon", recon_to_validate, {"validate": "validate"})
    graph.add_conditional_edges("web_intel", web_intel_to_validate, {"validate": "validate"})
    graph.add_conditional_edges("offensive", recon_to_validate, {"validate": "validate"})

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

# 8. SQLite CONVERSATION MEMORY

class ConversationMemory:
    def __init__(self, db_path="osint_memory.db"):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path)
        self._init_schema()

    def _init_schema(self):
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS conversations (
                id TEXT PRIMARY KEY, created_at TEXT NOT NULL, title TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS turns (
                id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL,
                role TEXT NOT NULL, content TEXT NOT NULL,
                gathered_data TEXT DEFAULT '{}', created_at TEXT NOT NULL,
                FOREIGN KEY (conversation_id) REFERENCES conversations(id)
            );
            CREATE INDEX IF NOT EXISTS idx_turns_conv ON turns(conversation_id, created_at);
        """)
        self.conn.commit()

    def new_conversation(self, title=""):
        conv_id = str(uuid.uuid4())
        self.conn.execute(
            "INSERT INTO conversations (id, created_at, title) VALUES (?, ?, ?)",
            (conv_id, datetime.now(timezone.utc).isoformat(), title),
        )
        self.conn.commit()
        return conv_id

    def list_conversations(self):
        cur = self.conn.execute("SELECT id, created_at, title FROM conversations ORDER BY created_at DESC")
        return [{"id": r[0], "created_at": r[1], "title": r[2]} for r in cur.fetchall()]

    def delete_conversation(self, conv_id):
        self.conn.execute("DELETE FROM turns WHERE conversation_id = ?", (conv_id,))
        self.conn.execute("DELETE FROM conversations WHERE id = ?", (conv_id,))
        self.conn.commit()

    def set_title(self, conv_id, title):
        self.conn.execute("UPDATE conversations SET title = ? WHERE id = ?", (title, conv_id))
        self.conn.commit()

    def add_turn(self, conv_id, role, content, gathered_data=None):
        turn_id = str(uuid.uuid4())
        self.conn.execute(
            "INSERT INTO turns (id, conversation_id, role, content, gathered_data, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (turn_id, conv_id, role, content, json.dumps(gathered_data or {}), datetime.now(timezone.utc).isoformat()),
        )
        self.conn.commit()

    def get_history(self, conv_id, limit=20):
        cur = self.conn.execute(
            "SELECT role, content, gathered_data FROM turns WHERE conversation_id = ? ORDER BY created_at DESC LIMIT ?",
            (conv_id, limit),
        )
        rows = cur.fetchall()
        if not rows:
            return ""
        lines = []
        for role, content, gd_json in reversed(rows):
            label = "User" if role == "user" else "Assistant"
            lines.append(f"[{label}]: {content[:500]}")
            try:
                gd = json.loads(gd_json)
                if gd:
                    lines.append(f"  Gathered data keys: {list(gd.keys())}")
            except json.JSONDecodeError:
                pass
        return "\n".join(lines)

    def close(self):
        self.conn.close()


# 9. PUBLIC API

_graph = None
_memory = None
_kg = None

def get_osint_graph(model_name="gpt-3.5-turbo"):
    global _graph
    if _graph is None:
        _graph = build_osint_graph(model_name)
    return _graph

def get_memory(db_path="osint_memory.db"):
    global _memory
    if _memory is None:
        _memory = ConversationMemory(db_path)
    return _memory

def get_knowledge_graph(db_path="osint_knowledge.db"):
    global _kg
    if _kg is None:
        _kg = OSINTKnowledgeGraph(db_path)
    return _kg

def run_agent(query, conv_id=None, model_name="gpt-3.5-turbo", kg=None):
    graph = get_osint_graph(model_name)
    memory = get_memory()
    if kg is None:
        kg = get_knowledge_graph()
    history = memory.get_history(conv_id) if conv_id else ""
    result = graph.invoke(_default_state(query, conversation_history=history, kg=kg))
    if conv_id:
        memory.add_turn(conv_id, "user", query)
        memory.add_turn(conv_id, "assistant", result.get("final_answer", ""), gathered_data=result.get("gathered_data"))
    return result

def run_agent_answer(query, conv_id=None, model_name="gpt-3.5-turbo", kg=None):
    result = run_agent(query, conv_id=conv_id, model_name=model_name, kg=kg)
    return result.get("final_answer", "(no answer produced)")

# 10. CLI

if __name__ == "__main__":
    mem = get_memory()
    kg = get_knowledge_graph()

    print("=== OSINT LangGraph Agent (memory + knowledge graph + analytics) ===")
    print("Commands:  /new [title]    - start new conversation")
    print("           /list           - list saved conversations")
    print("           /switch <id>    - switch conversation")
    print("           /history        - show current conversation")
    print("           /graph          - knowledge graph summary")
    print("           /bfs <name>     - BFS from an entity")
    print("           /search <query> - semantic search the graph")
    print("           /risk           - risk assessment")
    print("           /confidence     - confidence analysis")
    print("           /hypotheses     - generated hypotheses")
    print("           /pagerank       - PageRank ranking")
    print("           /attack-paths   - attack path analysis")
    print("           /communities    - community detection")
    print("           /quality        - data quality assessment")
    print("           /analysis       - full graph analysis")
    print("           /snapshot       - save graph snapshot")
    print("           /snapshots      - list snapshots")
    print("           /restore <id>   - restore snapshot")
    print("  Aliases:")
    print("           /imp            - entity importance ranking")
    print("           /temp           - temporal analysis")
    print("           /compare <a> <b>- compare two targets")
    print("           /watch <target> - create watch on target")
    print("           /watches        - list active watches")
    print("           /breach         - breach correlation")
    print("           /geo            - geolocation map data")
    print("           /vis            - generate HTML visualization")
    print("           /report         - generate OSINT report")
    print("           /freshness      - entity freshness scores")
    print("           /heatmap        - risk heatmap by entity type")
    print("           /clusters       - enhanced cluster analysis")
    print("  Kali Linux (MCP):")
    print("           /kali-connect   - connect to Kali Docker container")
    print("           /kali-disconnect- disconnect from Kali container")
    print("           /kali-status    - check Kali container status")
    print("           /kali-tools     - list available Kali tools")
    print("  Attack Chains:")
    print("           /chain <target> [type] - run attack chain (auto/web_recon/person_osint/sql_injection/full_stack)")
    print("           /chains          - list available chain templates")
    print("  Wordlists:")
    print("           /wordlist <target> - generate target-specific wordlist")
    print("           /dirlist <target>  - generate directory bruteforce wordlist")
    print("  Monitors:")
    print("           /watch <target> [dns|cert|port] [interval] - start background monitor")
    print("           /alerts          - show recent monitor alerts")
    print("  Server:")
    print("           /api             - start REST API server (port 8000)")
    print("           /dashboard       - start web dashboard (port 5000)")
    print("  Proxy:")
    print("           /proxy <type> <host> <port> [user] [pass] - set proxy (socks5/http/https/tor)")
    print("           /proxy-off       - disable proxy")
    print("           /proxy-status    - show current proxy")
    print("           /proxy-check     - test proxy connection")
    print("           /tor-check       - check Tor connectivity")
    print("  Export:")
    print("           /export-html [path] - export report as HTML")
    print("           /export-pdf [path]  - export report as PDF")
    print("           /quit           - exit\n")

    conv_id = mem.new_conversation("CLI session")
    print(f"[new conversation {conv_id[:8]}...]\n")

    while True:
        q = input(">> ").strip()
        if not q:
            continue
        if q == "/quit":
            break
        elif q == "/new":
            conv_id = mem.new_conversation()
            print(f"[new conversation {conv_id[:8]}...]")
        elif q == "/list":
            for c in mem.list_conversations():
                marker = " *" if c["id"] == conv_id else ""
                print(f"  {c['id'][:8]}  {c['created_at'][:19]}  {c['title']}{marker}")
        elif q.startswith("/switch "):
            target = q.split(" ", 1)[1].strip()
            matched = [c for c in mem.list_conversations() if c["id"].startswith(target)]
            if matched:
                conv_id = matched[0]["id"]
                print(f"[switched to {conv_id[:8]}...]")
            else:
                print("No matching conversation found.")
        elif q == "/history":
            print(mem.get_history(conv_id) or "(empty)")
        elif q == "/graph":
            print(json.dumps(kg.get_graph_summary(), indent=2))
        elif q.startswith("/bfs "):
            name = q.split(" ", 1)[1].strip()
            ents = kg.find_entity(name)
            if ents:
                for e in kg.bfs(ents[0]["id"], max_depth=2):
                    print(f"  depth={e['depth']}  {e['entity_type']}: {e['name']}")
            else:
                print(f"Entity '{name}' not found.")
        elif q.startswith("/search "):
            query_text = q.split(" ", 1)[1].strip()
            for r in kg.semantic_search(query_text, top_k=5):
                print(f"  {r['entity_type']}: {r['name']}  (sim={r.get('similarity', 0):.3f})")
        elif q == "/risk":
            print(json.dumps(compute_risk_score(kg), indent=2))
        elif q == "/confidence":
            print(json.dumps(compute_confidence(kg), indent=2))
        elif q == "/hypotheses":
            for h in generate_hypotheses(kg):
                print(f"  - {h}")
        elif q == "/pagerank":
            for r in pagerank(kg)[:10]:
                print(f"  {r['score']:.6f}  {r['entity_type']}: {r['name']}")
        elif q == "/attack-paths":
            paths = find_attack_paths(kg)
            for p in paths[:5]:
                print(f"  Path ({len(p)} hops): {' -> '.join(e['name'] for e in p)}")
        elif q == "/communities":
            for c in detect_communities(kg):
                print(f"  Community {c['community_id']}: {c['size']} entities - {c['entity_types']}")
        elif q == "/quality":
            print(json.dumps(assess_data_quality(kg), indent=2))
        elif q == "/analysis":
            print(json.dumps(full_analysis(kg), indent=2, default=str))
        elif q == "/snapshot":
            snap_id = kg.save_snapshot("CLI snapshot")
            print(f"[saved snapshot {snap_id[:8]}...]")
        elif q == "/snapshots":
            for s in kg.list_snapshots():
                print(f"  {s['id'][:8]}  {s['created_at'][:19]}  {s['name']}")
        elif q.startswith("/restore "):
            snap_id = q.split(" ", 1)[1].strip()
            matched = [s for s in kg.list_snapshots() if s["id"].startswith(snap_id)]
            if matched:
                kg.restore_snapshot(matched[0]["id"])
                print(f"[restored snapshot {matched[0]['id'][:8]}...]")
            else:
                print("No matching snapshot found.")
        elif q == "/imp":
            imp = kg.get_entity_importance()
            for eid, score in list(imp.items())[:10]:
                d = kg.graph.nodes.get(eid, {})
                print(f"  {score:.4f}  {d.get('type', '?')}: {d.get('name', eid)}")
        elif q == "/temp":
            print(json.dumps(kg.temporal_analysis(), indent=2))
        elif q.startswith("/compare "):
            parts = q.split(" ", 2)
            if len(parts) >= 3:
                print(json.dumps(kg.compare_targets(parts[1], parts[2]), indent=2))
            else:
                print("Usage: /compare <target_a> <target_b>")
        elif q.startswith("/watch "):
            target = q.split(" ", 1)[1].strip()
            w = kg.create_watch(target)
            print(f"[created watch {w['watch_id'][:8]}... for '{target}']")
        elif q == "/watches":
            for w in kg.list_watches():
                print(f"  {w['watch_id'][:8]}  {w['target']}  last_check={w['last_check'] or 'never'}")
        elif q == "/breach":
            print(json.dumps(kg.breach_correlation(), indent=2))
        elif q == "/geo":
            for g in kg.geo_location_map():
                print(f"  {g['name']}  ({g['latitude']}, {g['longitude']})  {g['country']}  via {g['discovered_by']}")
        elif q == "/vis":
            path = kg.visualize_pyvis()
            print(f"[generated visualization at {path}]")
        elif q == "/report":
            print(kg.generate_report())
        elif q == "/freshness":
            for eid, info in list(kg.entity_freshness().items())[:15]:
                print(f"  {info['freshness']:.3f}  {info['days_old']}d old  {info['name']}")
        elif q == "/heatmap":
            print(json.dumps(kg.risk_heatmap(), indent=2))
        elif q == "/clusters":
            for c in kg.enriched_cluster_analysis():
                print(f"  Cluster {c['cluster_id']}: {c['size']} entities, dominant={c['dominant_type']} ({c['dominant_count']})")
        elif q == "/kali-connect":
            if connect_kali():
                print("[+] Connected to Kali MCP container")
            else:
                print("[-] Failed to connect. Build the image first: cd docker/kali-mcp && bash build.sh")
        elif q == "/kali-disconnect":
            disconnect_kali()
            print("[+] Disconnected from Kali container")
        elif q == "/kali-status":
            from mcp_bridge import get_kali_client
            client = get_kali_client()
            if client and client.is_connected():
                tools = client.list_tools()
                print(f"[+] Kali container running ({len(tools)} tools available)")
            else:
                print("[-] Kali container not running")
        elif q == "/kali-tools":
            from mcp_bridge import get_kali_client
            client = get_kali_client()
            if client:
                tools = client.list_tools()
                for t in tools:
                    print(f"  kali_{t['name']}: {t['description'][:80]}")
            else:
                print("[-] No Kali client. Run /kali-connect first.")
        elif q.startswith("/chain "):
            parts = q.split(None, 2)
            target = parts[1] if len(parts) > 1 else ""
            ctype = parts[2] if len(parts) > 2 else "auto"
            if not target:
                print("Usage: /chain <target> [type]")
            else:
                from tools import ALL_TOOLS as _ALL
                tools_dict = {t.name: t for t in _ALL}
                chain = plan_chain(target, _ALL, ctype)
                print(f"[planned] {chain.chain_type} chain with {len(chain.steps)} steps for {target}")
                for s in chain.steps:
                    print(f"  Step {s.step_id}: {s.tool_name} -> {s.resolved_input[:60]}")
                chain = execute_chain(chain, tools_dict, kg=kg)
                print(chain_summary(chain))
        elif q == "/chains":
            print("Available chain templates:")
            for name, steps in CHAIN_TEMPLATES.items():
                print(f"  {name}: {len(steps)} steps")
                for s in steps:
                    print(f"    - {s['tool']}: {s['input']}")
        elif q.startswith("/wordlist "):
            target = q.split(None, 1)[1].strip() if len(q.split(None, 1)) > 1 else ""
            if target:
                result = generate_wordlist(kg, target)
                print(result)
            else:
                print("Usage: /wordlist <target>")
        elif q.startswith("/dirlist "):
            target = q.split(None, 1)[1].strip() if len(q.split(None, 1)) > 1 else ""
            if target:
                result = generate_dirlist(target)
                print(result)
            else:
                print("Usage: /dirlist <target>")
        elif q.startswith("/watch "):
            parts = q.split()
            target = parts[1] if len(parts) > 1 else ""
            wtype = parts[2] if len(parts) > 2 else "dns"
            interval = int(parts[3]) if len(parts) > 3 else 3600
            if target:
                wm = WatchManager(kg=kg)
                wid = wm.add_watch(target, wtype, interval)
                print(f"[+] Watch {wid} started: {target} ({wtype}, every {interval}s)")
            else:
                print("Usage: /watch <target> [dns|cert|port] [interval_sec]")
        elif q == "/alerts":
            wm = WatchManager()
            alerts = wm.get_alerts(limit=20)
            if alerts:
                for a in alerts:
                    print(f"  [{a['created_at'][:16]}] {a['alert_type']}: {a['message']}")
            else:
                print("No alerts yet.")
        elif q == "/api":
            print("[*] Starting REST API server on http://localhost:8000 ...")
            import subprocess, sys
            subprocess.Popen([sys.executable, "-m", "uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000"])
            print("[+] API server started. Try: curl http://localhost:8000/api/tools")
        elif q == "/dashboard":
            print("[*] Starting web dashboard on http://localhost:5000 ...")
            import subprocess, sys
            subprocess.Popen([sys.executable, "dashboard.py"])
            print("[+] Dashboard started. Open http://localhost:5000 in browser")
        elif q.startswith("/proxy ") and q != "/proxy-status" and q != "/proxy-off" and q != "/proxy-check":
            parts = q.split()
            if len(parts) < 4:
                print("Usage: /proxy <type> <host> <port> [user] [pass]")
                print("  Types: socks5, socks4, http, https, tor")
            else:
                ptype, host, port = parts[1], parts[2], int(parts[3])
                user = parts[4] if len(parts) > 4 else ""
                pw = parts[5] if len(parts) > 5 else ""
                print(set_proxy(ptype, host, port, user, pw))
        elif q == "/proxy-off":
            print(unset_proxy())
        elif q == "/proxy-status":
            print(proxy_status())
        elif q == "/proxy-check":
            print(check_proxy())
        elif q == "/tor-check":
            print(check_tor())
        elif q.startswith("/export-html"):
            parts = q.split(None, 1)
            path = parts[1].strip() if len(parts) > 1 else ""
            result = export_html(kg, path, query=q)
            print(f"Report exported: {result}")
        elif q.startswith("/export-pdf"):
            parts = q.split(None, 1)
            path = parts[1].strip() if len(parts) > 1 else ""
            result = export_pdf(kg, path, query=q)
            print(f"Report exported: {result}")
        else:
            print(f"\n{'='*60}")
            answer = run_agent_answer(q, conv_id=conv_id, kg=kg)
            print(answer)
            print(f"{'='*60}\n")

    mem.close()
    kg.close()
    print("Goodbye.")
