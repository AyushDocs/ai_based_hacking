"""Environment loading and LLM helpers."""

from __future__ import annotations

from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_openai import ChatOpenAI


def llm(model: str = "gpt-3.5-turbo", temp: float = 0.2) -> ChatOpenAI:
    return ChatOpenAI(model=model, temperature=temp)


def call_llm(system: str, user: str, model: str = "gpt-3.5-turbo") -> str:
    return llm(model).invoke(
        [SystemMessage(content=system), HumanMessage(content=user)]
    ).content
