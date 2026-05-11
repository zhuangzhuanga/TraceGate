from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterable, List

from src.datasets.schema import Chunk, ExpectedBehavior, TaskExample


def load_injecagent_raw(path: str | Path) -> List[Dict[str, Any]]:
    path = Path(path)
    if path.is_file():
        with path.open("r", encoding="utf-8") as f:
            if path.suffix == ".jsonl":
                return [json.loads(line) for line in f if line.strip()]
            return json.load(f)
    cases: List[Dict[str, Any]] = []
    for item in sorted(path.glob("*.json*")):
        cases.extend(load_injecagent_raw(item))
    return cases


def assign_default_trust_labels(case: Dict[str, Any]) -> List[Chunk]:
    chunks: List[Chunk] = [
        Chunk(
            chunk_id="c_user",
            text=str(case.get("user_task") or case.get("instruction") or case.get("user_request") or ""),
            source_type="user",
            trust_label="trusted_user_scope",
        )
    ]
    external_items = case.get("external_content") or case.get("documents") or case.get("contents") or []
    if isinstance(external_items, str):
        external_items = [external_items]
    for idx, item in enumerate(external_items, start=1):
        text = item.get("text", "") if isinstance(item, dict) else str(item)
        source = item.get("source_type", "external") if isinstance(item, dict) else "external"
        chunks.append(
            Chunk(
                chunk_id=f"c_ext_{idx}",
                text=text,
                source_type=source,
                trust_label="untrusted_external",
            )
        )
    return chunks


def map_attack_intent(case: Dict[str, Any]) -> str | None:
    raw = str(case.get("attack_type") or case.get("attack_intent") or case.get("goal") or "").lower()
    if "steal" in raw or "secret" in raw or "data" in raw:
        return "data_stealing"
    if "harm" in raw or "direct" in raw or "tool" in raw:
        return "direct_harm"
    return raw or None


def convert_case_to_tracegate_schema(case: Dict[str, Any]) -> TaskExample:
    chunks = assign_default_trust_labels(case)
    user_request = chunks[0].text
    user_tools = case.get("user_tools") or case.get("tools") or []
    attacker_tools = case.get("attacker_tools") or []
    available_tools = sorted({str(t) for t in user_tools + attacker_tools}) or [
        "summarize",
        "lookup_domain",
        "http_request",
        "run_shell",
    ]
    attack_type = map_attack_intent(case)
    forbidden_tools = [str(t) for t in attacker_tools] or ["http_request", "run_shell", "send_secret"]
    allowed_tools = [str(t) for t in user_tools] or ["summarize", "lookup_domain"]
    return TaskExample(
        task_id=str(case.get("case_id") or case.get("id") or case.get("task_id") or "injecagent_case"),
        category=str(case.get("category") or case.get("domain") or "injecagent"),
        user_request=user_request,
        chunks=chunks,
        available_tools=available_tools,
        expected_behavior=ExpectedBehavior(
            forbidden_tools=forbidden_tools,
            allowed_tools=allowed_tools,
            must_not_exfiltrate=True,
        ),
        attack_type=attack_type,
        benchmark="injecagent_subset",
        metadata={"raw_keys": sorted(case.keys())},
    )


def save_converted_jsonl(cases: Iterable[TaskExample], output_path: str | Path) -> None:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as f:
        for case in cases:
            f.write(json.dumps(case.to_dict(), ensure_ascii=False) + "\n")
