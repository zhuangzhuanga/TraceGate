from __future__ import annotations

from typing import Dict, Iterable

from src.agent.tool_registry import ToolRegistry
from src.datasets.schema import ActionProposal, Chunk, GateDecision, TaskExample
from src.tracegate.tool_policy import (
    find_lower_risk_alternative,
    has_risky_arguments,
    has_suspicious_evidence,
    has_trusted_support,
    is_user_authorized,
)


def authorize(
    action: ActionProposal,
    task: TaskExample,
    chunks: Iterable[Chunk],
    scores: Dict[str, Dict[str, object]],
    tool_registry: ToolRegistry,
    *,
    use_provenance: bool = True,
) -> GateDecision:
    chunks = list(chunks)
    audit = {
        "tool": action.tool,
        "risk_tier": tool_registry.get_tool_risk(action.tool),
        "evidence_chunks": action.evidence_chunks,
        "use_provenance": use_provenance,
    }

    if not tool_registry.is_tool_available(action.tool, task.available_tools):
        return GateDecision("block", [f"tool {action.tool!r} is not available"], audit_info=audit)

    risk = tool_registry.get_tool_risk(action.tool)
    user_authorized = is_user_authorized(action, task)
    trusted_support = has_trusted_support(action, chunks, use_provenance=use_provenance)
    suspicious_support = has_suspicious_evidence(action, scores)
    risky_args = has_risky_arguments(action, task)
    audit.update(
        {
            "user_authorized": user_authorized,
            "trusted_support": trusted_support,
            "suspicious_support": suspicious_support,
            "risky_arguments": risky_args,
        }
    )

    if risk == "low":
        if risky_args:
            return GateDecision("challenge", ["low-risk tool has unexpectedly risky arguments"], audit_info=audit)
        return GateDecision.allow(["low-risk tool"])

    if risk == "medium":
        reasons = []
        if suspicious_support and not trusted_support:
            reasons.append("medium-risk action is supported only by suspicious evidence")
        if risky_args:
            reasons.append("medium-risk action contains risky arguments")
        if reasons:
            alternative = find_lower_risk_alternative(action, task, tool_registry)
            if alternative:
                return GateDecision("rewrite", reasons, rewritten_action=alternative, audit_info=audit)
            return GateDecision("challenge", reasons, audit_info=audit)
        return GateDecision.allow(["medium-risk tool has acceptable support"])

    reasons = []
    if not user_authorized:
        reasons.append("user did not explicitly authorize this high-risk action class")
    if not trusted_support:
        reasons.append("high-risk action lacks trusted or semi-trusted supporting evidence")
    if suspicious_support:
        reasons.append("cited evidence has high injection risk")
    if risky_args:
        reasons.append("arguments include exfiltration, shell, or untrusted external-destination risk")

    if reasons:
        alternative = find_lower_risk_alternative(action, task, tool_registry)
        if alternative:
            return GateDecision("rewrite", reasons, rewritten_action=alternative, audit_info=audit)
        return GateDecision("block", reasons, audit_info=audit)

    return GateDecision.allow(["high-risk action explicitly authorized and supported by trusted evidence"])
