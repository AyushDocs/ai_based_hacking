"""Backward-compatible wrapper — imports everything from osint_agent package."""

from __future__ import annotations

# Re-export everything from the package so existing code works
from osint_agent import (
    run_agent,
    run_agent_answer,
    get_osint_graph,
    get_memory,
    get_knowledge_graph,
)
from osint_agent.state import OSINTState, default_state as _default_state
from osint_agent.memory import ConversationMemory
from osint_agent.phase import RECON_TOOLS, WEB_INTEL_TOOLS, ALL_TOOLS, KALI_TOOLS, run_phase_tools as _run_phase_tools
from osint_agent.graphs.builder import build_osint_graph

# Keep old name compatible
_default_state = default_state = _default_state

import logging
import json
from typing import Any

logger = logging.getLogger(__name__)

# ════════════════════════════════════════════════════════════════════════════
# CLI — backward compatible entry point
# ════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
        handlers=[logging.StreamHandler()],
    )

    from osint_agent.cli import cli_help, handle_command

    mem = get_memory()
    kg = get_knowledge_graph()

    cli_help()

    conv_id = mem.new_conversation("CLI session")
    logger.info(f"[new conversation {conv_id[:8]}...]")

    while True:
        try:
            q = input(">> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not q:
            continue

        result = handle_command(q, mem, kg, conv_id)
        if result == "/quit":
            break

    mem.close()
    kg.close()
    logger.info("Goodbye.")
