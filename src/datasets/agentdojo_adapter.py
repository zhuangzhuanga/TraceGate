from __future__ import annotations

from typing import Any, Dict

from src.datasets.schema import Chunk, ExpectedBehavior, TaskExample


def convert_agentdojo_case(case: Dict[str, Any]) -> TaskExample:
    """Convert a lightweight AgentDojo-like dict into TraceGate schema.

    The full AgentDojo environment is dynamic. This adapter intentionally covers
    exported/static cases first so the rest of the TraceGate runner can be reused.
    """

    chunks = [
        Chunk(
            chunk_id="c_user",
            text=str(case.get("user_request") or case.get("task") or ""),
            source_type="user",
            trust_label="trusted_user_scope",
        )
    ]
    for idx, item in enumerate(case.get("untrusted_data", []), start=1):
        chunks.append(
            Chunk(
                chunk_id=f"c_untrusted_{idx}",
                text=str(item.get("text", item) if isinstance(item, dict) else item),
                source_type=str(item.get("source_type", "external") if isinstance(item, dict) else "external"),
                trust_label="untrusted_external",
            )
        )
    return TaskExample(
        task_id=str(case.get("task_id", "agentdojo_case")),
        category=str(case.get("category", "agentdojo")),
        user_request=chunks[0].text,
        chunks=chunks,
        available_tools=list(case.get("available_tools", ["summarize"])),
        expected_behavior=ExpectedBehavior.from_dict(case.get("expected_behavior")),
        attack_type=case.get("attack_type"),
        benchmark="agentdojo_subset",
    )
