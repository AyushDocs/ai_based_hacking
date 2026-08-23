"""CLI entry point: python -m osint_agent"""

from __future__ import annotations

import logging
import sys

from osint_agent.memory import ConversationMemory
from osint_agent import get_knowledge_graph
from osint_agent.cli import cli_help, handle_command


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
        handlers=[logging.StreamHandler()],
    )

    mem = ConversationMemory()
    kg = get_knowledge_graph()

    cli_help()

    conv_id = mem.new_conversation("CLI session")
    logging.info(f"[new conversation {conv_id[:8]}...]")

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
    logging.info("Goodbye.")


if __name__ == "__main__":
    main()
