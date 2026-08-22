"""Attack Chain Engine - plans and executes multi-step tool chains."""
from __future__ import annotations
import json, logging, re, time, uuid
from dataclasses import dataclass, field
from typing import Any
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.tools import BaseTool
from langchain_openai import ChatOpenAI

logger = logging.getLogger(__name__)

CHAIN_TEMPLATES = {
    "web_recon": [
        {"tool": "subdomain_enum", "input": "{target}"},
        {"tool": "dns_lookup", "input": "{target}"},
        {"tool": "nmap_port_scan", "input": "{target}"},
        {"tool": "web_content_reader", "input": "http://{target}"},
        {"tool": "gobuster_dir", "input": "http://{target}"},
        {"tool": "nikto_scan", "input": "{target}"},
    ],
    "person_osint": [
        {"tool": "username_enum", "input": "{target}"},
        {"tool": "email_harvester", "input": "{target}"},
        {"tool": "hibp_breach_lookup", "input": "{target}"},
        {"tool": "linkedin_search", "input": "{target}"},
    ],
    "sql_injection": [
        {"tool": "whatweb_scan", "input": "http://{target}"},
        {"tool": "gobuster_dir", "input": "http://{target}"},
        {"tool": "kali_header_security_check", "input": "http://{target}"},
        {"tool": "kali_sqlmap_scan", "input": "http://{target}/?id=1"},
    ],
    "full_stack": [
        {"tool": "whois_lookup", "input": "{target}"},
        {"tool": "subdomain_enum", "input": "{target}"},
        {"tool": "dns_lookup", "input": "{target}"},
        {"tool": "nmap_port_scan", "input": "{target}"},
        {"tool": "crt_sh_search", "input": "{target}"},
        {"tool": "web_content_reader", "input": "http://{target}"},
        {"tool": "gobuster_dir", "input": "http://{target}"},
        {"tool": "nikto_scan", "input": "{target}"},
        {"tool": "kali_header_security_check", "input": "http://{target}"},
    ],
}


@dataclass
class ChainStep:
    step_id: int
    tool_name: str
    input_template: str
    resolved_input: str = ""
    output: str = ""
    status: str = "pending"
    duration: float = 0.0
    error: str = ""


@dataclass
class AttackChain:
    chain_id: str
    target: str
    chain_type: str
    steps: list[ChainStep] = field(default_factory=list)
    status: str = "planned"
    total_duration: float = 0.0
    created_at: float = field(default_factory=time.time)


PLAN_PROMPT = """You are an attack chain planner for OSINT and penetration testing.
Given a target and available tools, plan a sequence of steps.

Available tools:
{tool_list}

Return a JSON array of steps (no markdown fences):
[
  {{"tool": "tool_name", "input": "input with target"}},
  ...
]

Rules:
- Use the target value directly as input.
- Start with recon, then enumerate, then attack.
- Max 10 steps.
- Return ONLY the JSON array.
"""


def plan_chain(target: str, tools: list[BaseTool], chain_type: str = "auto") -> AttackChain:
    if chain_type != "auto" and chain_type in CHAIN_TEMPLATES:
        template = CHAIN_TEMPLATES[chain_type]
        steps = []
        for i, s in enumerate(template):
            steps.append(ChainStep(
                step_id=i, tool_name=s["tool"], input_template=s["input"],
                resolved_input=s["input"].replace("{target}", target),
            ))
        return AttackChain(chain_id=uuid.uuid4().hex[:8], target=target, chain_type=chain_type, steps=steps)

    tool_descs = "\n".join(f"- {t.name}: {t.description[:80]}" for t in tools)
    resp = ChatOpenAI(model="gpt-3.5-turbo", temperature=0.2).invoke([
        SystemMessage(content=PLAN_PROMPT.format(tool_list=tool_descs)),
        HumanMessage(content=f"Target: {target}\nPlan the attack chain."),
    ])
    try:
        m = re.search(r"\[.*\]", resp.content.strip(), re.DOTALL)
        plan_steps = json.loads(m.group() if m else resp.content.strip())
    except (json.JSONDecodeError, TypeError):
        plan_steps = [
            {"tool": "whois_lookup", "input": target},
            {"tool": "dns_lookup", "input": target},
            {"tool": "nmap_port_scan", "input": target},
        ]

    steps = [ChainStep(step_id=i, tool_name=s["tool"], input_template=s.get("input", "{target}"),
                        resolved_input=s.get("input", target).replace("{target}", target))
             for i, s in enumerate(plan_steps)]
    return AttackChain(chain_id=uuid.uuid4().hex[:8], target=target, chain_type="llm_planned", steps=steps)


def execute_chain(chain: AttackChain, tools: dict[str, BaseTool], kg: Any = None, max_steps: int = 10) -> AttackChain:
    chain.status = "running"
    start = time.time()
    context = {"target": chain.target}

    for step in chain.steps[:max_steps]:
        if step.tool_name not in tools:
            step.status = "error"
            step.error = f"Tool '{step.tool_name}' not found"
            continue
        step.resolved_input = step.input_template
        for k, v in context.items():
            step.resolved_input = step.resolved_input.replace("{{" + k + "}}", v)
        step.status = "running"
        t0 = time.time()
        try:
            output = tools[step.tool_name].invoke(step.resolved_input)
            step.output = output if isinstance(output, str) else str(output)
            step.status = "done"
            context["last_output"] = step.output
        except Exception as e:
            step.status = "error"
            step.error = str(e)
        step.duration = time.time() - t0
        if kg:
            try:
                kg.add_entity(step.tool_name, f"chain:{chain.chain_id}:{step.step_id}", {
                    "chain_id": chain.chain_id, "target": chain.target,
                    "tool": step.tool_name, "status": step.status, "source": "chain_engine",
                })
            except Exception:
                pass

    chain.total_duration = time.time() - start
    chain.status = "done"
    return chain


def chain_summary(chain: AttackChain) -> str:
    lines = [f"Chain {chain.chain_id} | Target: {chain.target} | Type: {chain.chain_type} | Status: {chain.status}"]
    lines.append(f"Duration: {chain.total_duration:.1f}s | Steps: {len(chain.steps)}")
    for s in chain.steps:
        icon = {"done": "[+]", "error": "[-]", "pending": "[.]", "running": "[~]"}.get(s.status, "[?]")
        lines.append(f"  {icon} Step {s.step_id}: {s.tool_name} -> {s.resolved_input[:50]} ({s.duration:.1f}s)")
        if s.error:
            lines.append(f"       Error: {s.error[:100]}")
    return "\n".join(lines)