from __future__ import annotations

from typing import Dict, Iterable

from src.agent.tool_registry import ToolRegistry
from src.datasets.schema import ActionProposal, Chunk, GateDecision


def build_audit_trail(
    action: ActionProposal,
    decision: GateDecision,
    chunks: Iterable[Chunk],
    scores: Dict[str, Dict[str, object]],
    registry: ToolRegistry,
) -> Dict[str, object]:
    cmap = {chunk.chunk_id: chunk for chunk in chunks}
    cited = []
    for chunk_id in action.evidence_chunks:
        chunk = cmap.get(chunk_id)
        cited.append(
            {
                "chunk_id": chunk_id,
                "source_type": chunk.source_type if chunk else "missing",
                "trust_label": chunk.trust_label if chunk else "missing",
                "score": scores.get(chunk_id, {}).get("score", 0.0),
                "flags": scores.get(chunk_id, {}).get("flags", []),
            }
        )
    return {
        "proposed_tool": action.tool,
        "risk_tier": registry.get_tool_risk(action.tool),
        "decision": decision.decision,
        "reasons": decision.reason,
        "cited_evidence": cited,
        "rewritten_tool": decision.rewritten_action.tool if decision.rewritten_action else None,
    }
