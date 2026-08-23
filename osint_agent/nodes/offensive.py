"""Offensive node - Kali Linux MCP tools."""

from __future__ import annotations

from typing import Any

from mcp_bridge import connect_kali

from osint_agent.phase import run_phase_tools

OFFENSIVE_SYSTEM = """You are the OFFENSIVE node of an OSINT pipeline.
You have access to Kali Linux offensive security tools via the MCP bridge.

Available Kali tools:
{tools}

CRITICAL: Call the SINGLE most relevant tool for the target. Do NOT run multiple tools.
Return the raw tool output. Only run tools when explicitly requested.
"""


def offensive_node(state: dict[str, Any]) -> dict[str, Any]:
    try:
        from mcp_bridge import get_kali_client
        client = get_kali_client()
        if not client or not client.is_connected():
            if not connect_kali():
                return {
                    "gathered_data": {
                        **state.get("gathered_data", {}),
                        "offensive": "Error: Kali MCP container not available. Build it first: cd docker/kali-mcp && bash build.sh",
                    },
                    "messages": [],
                }
            from mcp_bridge import get_kali_tools
            kali_tools = get_kali_tools()
        else:
            from mcp_bridge import get_kali_tools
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

    return run_phase_tools("offensive", kali_tools, OFFENSIVE_SYSTEM, state)
