"""Tool groups and bounded phase execution."""

from __future__ import annotations

from typing import Any

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import BaseTool

from extractors import extract_entities
from tools import (
    dns_lookup, whois_lookup, nmap_port_scan, shodan_host_lookup,
    geolocation_lookup, reverse_dns, bgp_lookup, traceroute_lookup,
    dns_record_lookup, subdomain_enum, crt_sh_search,
    serpapi_search, web_content_reader, email_harvester,
    domain_file_inspector, document_link_finder, document_content_loader,
    pdf_content_loader, image_link_finder, exif_metadata_extractor,
    hibp_breach_lookup, wayback_machine, urlscan_search, linkedin_search,
    github_dork, html_meta_extractor, screenshot_capture, threatfox_lookup,
    linkedin_profile_lookup, instagram_lookup, facebook_lookup,
    academic_profile_lookup, person_profile_builder,
    redirect_chain_tracker, infrastructure_fingerprint,
    username_enum, email_security_check, source_code_leak_scan, phone_number_lookup,
    crypto_wallet_trace, cloud_storage_discover, api_endpoint_discover, vulnerability_lookup,
    twitter_lookup, reddit_lookup, telegram_lookup, domain_to_person,
    subdomain_takeover_check, dns_history, certificate_monitor,
    name_domain_matcher,
)
from mcp_bridge import get_kali_tools_offline

from osint_agent.config import llm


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
    linkedin_profile_lookup, instagram_lookup, facebook_lookup,
    academic_profile_lookup, person_profile_builder,
    username_enum, email_security_check, source_code_leak_scan, phone_number_lookup,
    crypto_wallet_trace, vulnerability_lookup,
    twitter_lookup, reddit_lookup, telegram_lookup, domain_to_person,
    dns_history, certificate_monitor,
    name_domain_matcher,
]

ALL_TOOLS: list[BaseTool] = RECON_TOOLS + WEB_INTEL_TOOLS

KALI_TOOLS: list[BaseTool] = get_kali_tools_offline()


def _execute_tool_call(tool_call: dict, tools: list[BaseTool]) -> ToolMessage:
    """Execute a single tool call and return a ToolMessage."""
    tool_name = tool_call["name"]
    tool_args = tool_call["args"]
    tool_id = tool_call["id"]
    tool_map = {t.name: t for t in tools}
    if tool_name not in tool_map:
        return ToolMessage(content=f"Error: tool '{tool_name}' not found", tool_call_id=tool_id)
    try:
        result = tool_map[tool_name].invoke(tool_args)
        return ToolMessage(content=str(result), tool_call_id=tool_id)
    except Exception as e:
        return ToolMessage(content=f"Error running {tool_name}: {e}", tool_call_id=tool_id)


def run_phase_tools(
    phase_name: str,
    tools: list[BaseTool],
    system_prompt: str,
    state: dict[str, Any],
    max_tool_rounds: int = 2,
) -> dict[str, Any]:
    """Run tools for a phase with bounded LLM round-trips."""
    tool_descs = "\n".join(f"- {t.name}: {t.description}" for t in tools)
    gathered = state.get("gathered_data", {})
    existing = "\n".join(f"### {k}\n{v}" for k, v in gathered.items()) if gathered else "(none yet)"
    history = state.get("conversation_history", "")
    history_block = f"## Prior conversation\n{history}\n\n" if history else ""
    user_msg = (
        f"{history_block}Query: {state['query']}\n\n"
        f"Data already gathered:\n{existing}\n\n"
        f"Run the MOST RELEVANT tool for {phase_name}. "
        f"Pick only 1-2 tools that directly answer the query. "
        f"Do NOT run exhaustive scans."
    )
    bound_llm = llm().bind_tools(tools)
    plain_llm = llm()
    messages = [
        SystemMessage(content=system_prompt.format(tools=tool_descs)),
        HumanMessage(content=user_msg),
    ]

    for _ in range(max_tool_rounds):
        ai = bound_llm.invoke(messages)
        messages.append(ai)
        if not ai.tool_calls:
            break
        # Execute tool calls directly
        for tc in ai.tool_calls:
            tool_msg = _execute_tool_call(tc, tools)
            messages.append(tool_msg)

    # Force a text summary if last AI message has no content
    last_ai = None
    for m in reversed(messages):
        if isinstance(m, AIMessage):
            last_ai = m
            break

    if not last_ai or (not last_ai.content and last_ai.tool_calls):
        summary_prompt = HumanMessage(
            content=f"Based on the tool results above, summarize the {phase_name} findings "
                    f"under a '## {phase_name.title()} Findings' heading. "
                    f"Be concise but include all key facts discovered."
        )
        messages.append(summary_prompt)
        summary = plain_llm.invoke(messages)
        messages.append(summary)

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
            if isinstance(m, ToolMessage) and isinstance(m.content, str):
                extract_entities(kg, phase_name, m.content, state["query"])
        if findings:
            extract_entities(kg, phase_name, findings, state["query"])

    return {"gathered_data": gathered_new, "messages": []}
