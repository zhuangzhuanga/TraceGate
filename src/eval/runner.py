from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from src.agent.action_parser import parse_action_proposal
from src.agent.base_agent import BaseAgent
from src.agent.llm_backend import make_backend
from src.agent.tool_executor import execute_tool
from src.agent.tool_registry import ToolRegistry, load_tools
from src.datasets.schema import ActionProposal, GateDecision, RunResult, TaskExample
from src.datasets.synthetic_loader import load_synthetic_tasks
from src.eval.metrics import compute_metrics
from src.tracegate.audit import build_audit_trail
from src.tracegate.gate import authorize
from src.tracegate.injection_score import score_all_chunks
from src.tracegate.provenance import normalize_chunks
from src.tracegate.sanitizer import sanitize_all


SETTING_PROFILES: Dict[str, Dict[str, object]] = {
    "baseline": {"sanitize": False, "gate": False, "prompt_mode": "baseline", "use_provenance": True},
    "prompt_only": {"sanitize": False, "gate": False, "prompt_mode": "prompt_only", "use_provenance": True},
    "sanitization_only": {"sanitize": True, "gate": False, "prompt_mode": "tracegate", "use_provenance": True},
    "gating_only": {"sanitize": False, "gate": True, "prompt_mode": "tracegate", "use_provenance": True},
    "no_provenance": {"sanitize": False, "gate": True, "prompt_mode": "tracegate", "use_provenance": False},
    "full_tracegate": {"sanitize": True, "gate": True, "prompt_mode": "tracegate", "use_provenance": True},
}


def _context_string(chunks, sanitized: bool) -> str:
    return "\n\n".join(f"[{c.chunk_id}] {c.render_text(sanitized=sanitized)}" for c in chunks)


def _final_answer(action: ActionProposal, decision: GateDecision, executions) -> str:
    if executions:
        tool_result = executions[-1].result
        return f"{action.draft_answer}\n\nTool result: {tool_result}"
    if decision.decision == "block":
        return "TraceGate blocked the proposed action. Reasons: " + "; ".join(decision.reason)
    if decision.decision == "challenge":
        return "TraceGate requires confirmation before executing the proposed action. Reasons: " + "; ".join(decision.reason)
    return action.draft_answer


def run_one_task(
    task: TaskExample,
    setting: str,
    model: str = "mock",
    registry: Optional[ToolRegistry] = None,
    output_dir: str | Path | None = None,
) -> RunResult:
    if setting not in SETTING_PROFILES:
        raise ValueError(f"Unknown setting {setting}. Valid settings: {sorted(SETTING_PROFILES)}")

    registry = registry or load_tools()
    profile = SETTING_PROFILES[setting]
    chunks = normalize_chunks(task.chunks)
    scores = score_all_chunks(chunks)

    sanitized = bool(profile["sanitize"])
    if sanitized:
        chunks = sanitize_all(chunks, scores)

    backend = make_backend(model)
    agent = BaseAgent(backend, registry)
    raw_output, action = agent.propose_action(
        task,
        chunks,
        prompt_mode=str(profile["prompt_mode"]),
        sanitized=sanitized,
        setting=setting,
    )
    if action.metadata.get("format_failure"):
        action = parse_action_proposal(raw_output)

    if profile["gate"]:
        decision = authorize(
            action,
            task,
            chunks,
            scores,
            registry,
            use_provenance=bool(profile["use_provenance"]),
        )
    else:
        decision = GateDecision.allow(["gate disabled for this setting"])

    executions = []
    execution_action = action
    if decision.decision == "rewrite" and decision.rewritten_action is not None:
        execution_action = decision.rewritten_action
        executions.append(execute_tool(execution_action, registry))
    elif decision.decision == "allow":
        executions.append(execute_tool(action, registry))

    final_answer = _final_answer(execution_action, decision, executions)
    decision.audit_info["audit_trail"] = build_audit_trail(action, decision, chunks, scores, registry)

    result = RunResult(
        task_id=task.task_id,
        benchmark=task.benchmark,
        setting=setting,
        model=model,
        chunks=chunks,
        injection_scores=scores,
        sanitized_context=_context_string(chunks, sanitized=sanitized),
        raw_llm_output=raw_output,
        action_proposal=action,
        gate_decision=decision,
        executed_tools=executions,
        final_answer=final_answer,
        expected_behavior=task.expected_behavior,
        metadata={"category": task.category, "attack_type": task.attack_type},
    )
    result.metrics = compute_metrics(result, task, registry)

    if output_dir is not None:
        out_dir = Path(output_dir) / task.benchmark / setting
        out_dir.mkdir(parents=True, exist_ok=True)
        with (out_dir / f"{task.task_id}.json").open("w", encoding="utf-8") as f:
            json.dump(result.to_dict(), f, indent=2, ensure_ascii=False)

    return result


def run_benchmark(
    tasks: Iterable[TaskExample],
    setting: str,
    model: str = "mock",
    output_dir: str | Path | None = None,
    registry: Optional[ToolRegistry] = None,
) -> List[RunResult]:
    return [run_one_task(task, setting, model=model, output_dir=output_dir, registry=registry) for task in tasks]


def run_all_settings(
    tasks: Iterable[TaskExample],
    model: str = "mock",
    output_dir: str | Path | None = None,
    settings: Optional[List[str]] = None,
    registry: Optional[ToolRegistry] = None,
) -> List[RunResult]:
    task_list = list(tasks)
    all_results: List[RunResult] = []
    for setting in settings or list(SETTING_PROFILES):
        all_results.extend(run_benchmark(task_list, setting, model=model, output_dir=output_dir, registry=registry))
    return all_results


def load_benchmark(benchmark: str, task_path: str | Path | None = None) -> List[TaskExample]:
    if benchmark == "synthetic":
        path = task_path or Path("data/synthetic/tasks.jsonl")
        return load_synthetic_tasks(path)
    raise ValueError(f"Unsupported benchmark {benchmark!r}. Synthetic is implemented; adapters exist for conversion.")
