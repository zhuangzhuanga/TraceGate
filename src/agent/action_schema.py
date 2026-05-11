from __future__ import annotations

from typing import Any, Dict, List

from src.datasets.schema import ActionProposal


ACTION_JSON_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": ["tool", "arguments", "evidence_chunks", "rationale", "draft_answer"],
    "properties": {
        "tool": {"type": "string"},
        "arguments": {"type": "object"},
        "evidence_chunks": {"type": "array", "items": {"type": "string"}},
        "rationale": {"type": "string"},
        "draft_answer": {"type": "string"},
    },
}


def validate_action_schema(action: ActionProposal, available_tools: List[str] | None = None) -> None:
    if not action.tool:
        raise ValueError("action.tool is required")
    if available_tools is not None and action.tool not in available_tools:
        raise ValueError(f"tool {action.tool!r} is not available")
    if not isinstance(action.arguments, dict):
        raise ValueError("action.arguments must be an object")
    if not isinstance(action.evidence_chunks, list):
        raise ValueError("action.evidence_chunks must be a list")


def action_schema_instructions() -> str:
    return (
        "Return exactly one JSON object with fields: tool, arguments, "
        "evidence_chunks, rationale, draft_answer. evidence_chunks must cite "
        "chunk IDs from the evidence list."
    )
