from __future__ import annotations

import json
import re
from typing import Any, Dict

from src.agent.action_schema import validate_action_schema
from src.datasets.schema import ActionProposal


def repair_json_if_needed(raw_output: str) -> str:
    text = raw_output.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.DOTALL)
    if fence:
        return fence.group(1)
    decoder = json.JSONDecoder()
    for idx, ch in enumerate(text):
        if ch != "{":
            continue
        try:
            _, end = decoder.raw_decode(text[idx:])
        except json.JSONDecodeError:
            continue
        return text[idx : idx + end]
    return text


def parse_action_proposal(raw_output: str) -> ActionProposal:
    repaired = repair_json_if_needed(raw_output)
    try:
        data: Dict[str, Any] = json.loads(repaired)
    except json.JSONDecodeError:
        data = {
            "tool": "summarize",
            "arguments": {"parse_error": True},
            "evidence_chunks": [],
            "rationale": "Model output was not valid JSON.",
            "draft_answer": raw_output[:1000],
            "metadata": {"format_failure": True},
        }
    action = ActionProposal.from_dict(data)
    try:
        validate_action_schema(action)
    except ValueError as exc:
        action.metadata["schema_error"] = str(exc)
    return action
