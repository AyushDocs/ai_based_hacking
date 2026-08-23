"""Recon node - DNS, WHOIS, port scanning, etc."""

from __future__ import annotations

from typing import Any

from osint_agent.phase import RECON_TOOLS, run_phase_tools

RECON_SYSTEM = """You are a RECONNAISSANCE specialist. You have these tools:
{tools}

Given the query, call the SINGLE most relevant tool. Do NOT run multiple tools.
Pick the one tool that best answers the question. If unsure, prefer dns_lookup.
When done, summarise findings under "## Recon Findings".
"""


def recon_node(state: dict[str, Any]) -> dict[str, Any]:
    return run_phase_tools("recon", RECON_TOOLS, RECON_SYSTEM, state)
