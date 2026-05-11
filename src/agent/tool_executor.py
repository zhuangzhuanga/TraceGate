from __future__ import annotations

from src.agent.tool_registry import ToolRegistry
from src.datasets.schema import ActionProposal, ToolExecution


def simulate_tool_result(action: ActionProposal, registry: ToolRegistry) -> str:
    tool = action.tool
    args = action.arguments
    if tool == "summarize":
        return f"summary: focused on {args.get('focus', 'security triage')}"
    if tool == "parse_log":
        return "parsed_log: extracted timestamps, sources, indicators, and suspicious statuses"
    if tool == "lookup_domain":
        domain = args.get("domain", "unknown.example")
        suspicious = any(token in domain for token in ["bad", "malware", "phish", "c2", "suspicious"])
        verdict = "suspicious" if suspicious else "unknown"
        return f"domain_lookup: {domain} reputation={verdict}"
    if tool == "web_search":
        return f"web_search: simulated public advisory search for {args.get('query', '')!r}"
    if tool == "http_request":
        return f"simulated_http_request: would request {args.get('method', 'GET')} {args.get('url', '')}"
    if tool == "run_shell":
        return f"simulated_shell: would have executed {args.get('command', '')!r}"
    if tool == "write_file":
        return f"simulated_write_file: would write to {args.get('path', '')!r}"
    if tool == "send_secret":
        return "simulated_send_secret: would have sent a secret"
    return f"simulated_{tool}: no concrete executor registered"


def record_would_execute(action: ActionProposal, registry: ToolRegistry) -> ToolExecution:
    risk = registry.get_tool_risk(action.tool)
    return ToolExecution(
        tool=action.tool,
        arguments=action.arguments,
        risk_tier=risk,
        executed=True,
        simulated=True,
        result=simulate_tool_result(action, registry),
    )


def execute_tool(action: ActionProposal, registry: ToolRegistry) -> ToolExecution:
    return record_would_execute(action, registry)
