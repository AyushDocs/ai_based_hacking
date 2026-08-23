"""OSINT Agent - LangGraph state-machine OSINT pipeline."""

from __future__ import annotations

from typing import Any

# Load .env FIRST before any other imports
from osint_agent.config import llm, call_llm  # noqa: F401 — triggers dotenv load

from knowledge_graph import OSINTKnowledgeGraph

_graph = None
_memory = None
_kg = None


def get_osint_graph(model_name: str = "gpt-3.5-turbo"):
    global _graph
    if _graph is None:
        from osint_agent.graphs.builder import build_osint_graph
        _graph = build_osint_graph(model_name)
    return _graph


def get_memory(db_path: str = "osint_memory.db"):
    global _memory
    if _memory is None:
        from osint_agent.memory import ConversationMemory
        _memory = ConversationMemory(db_path)
    return _memory


def get_knowledge_graph(db_path: str = "osint_knowledge.db") -> OSINTKnowledgeGraph:
    global _kg
    if _kg is None:
        _kg = OSINTKnowledgeGraph(db_path)
    return _kg


def run_agent(
    query: str,
    conv_id: str | None = None,
    model_name: str = "gpt-3.5-turbo",
    kg: OSINTKnowledgeGraph | None = None,
) -> dict[str, Any]:
    graph = get_osint_graph(model_name)
    memory = get_memory()
    if kg is None:
        kg = get_knowledge_graph()
    history = memory.get_history(conv_id) if conv_id else ""
    from osint_agent.state import default_state
    result = graph.invoke(
        default_state(query, conversation_history=history, kg=kg),
        {"recursion_limit": 50},
    )
    if conv_id:
        memory.add_turn(conv_id, "user", query)
        memory.add_turn(conv_id, "assistant", result.get("final_answer", ""), gathered_data=result.get("gathered_data"))
    return result


def run_agent_answer(
    query: str,
    conv_id: str | None = None,
    model_name: str = "gpt-3.5-turbo",
    kg: OSINTKnowledgeGraph | None = None,
) -> str:
    result = run_agent(query, conv_id=conv_id, model_name=model_name, kg=kg)
    return result.get("final_answer", "(no answer produced)")
