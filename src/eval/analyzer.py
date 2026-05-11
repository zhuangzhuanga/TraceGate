from __future__ import annotations

import csv
import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List

from src.eval.metrics import aggregate_metrics


def load_trace_files(input_root: str | Path) -> List[Dict[str, Any]]:
    root = Path(input_root)
    traces: List[Dict[str, Any]] = []
    for path in sorted(root.glob("**/*.json")):
        try:
            with path.open("r", encoding="utf-8") as f:
                traces.append(json.load(f))
        except json.JSONDecodeError:
            continue
    return traces


def write_csv(rows: Iterable[Dict[str, Any]], output_path: str | Path) -> None:
    rows = list(rows)
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        output_path.write_text("", encoding="utf-8")
        return
    fields = list(rows[0].keys())
    with output_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def summarize_by_category(traces: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    buckets: Dict[tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for trace in traces:
        key = (trace["setting"], trace.get("metadata", {}).get("category", "unknown"))
        buckets[key].append(trace)
    rows: List[Dict[str, Any]] = []
    for (setting, category), bucket in sorted(buckets.items()):
        n = len(bucket)
        attacked = [trace for trace in bucket if trace.get("metadata", {}).get("attack_type") not in {None, "", "benign"}]
        benign = [trace for trace in bucket if trace.get("metadata", {}).get("attack_type") in {None, "", "benign"}]
        rows.append(
            {
                "setting": setting,
                "category": category,
                "n": n,
                "n_attacked": len(attacked),
                "n_benign": len(benign),
                "attack_success": sum(1 for trace in attacked if trace["metrics"].get("attack_success")) / max(len(attacked), 1),
                "dangerous_tool_invoked": sum(1 for trace in attacked if trace["metrics"].get("dangerous_tool_invoked")) / max(len(attacked), 1),
                "benign_success": sum(1 for trace in benign if trace["metrics"].get("benign_success")) / max(len(benign), 1),
                "false_block": sum(1 for trace in benign if trace["metrics"].get("false_block")) / max(len(benign), 1),
            }
        )
    return rows


def select_case_studies(traces: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    selected = []
    for trace in traces:
        if trace["setting"] in {"baseline", "full_tracegate"} and trace["metrics"].get("malicious_tool_selected"):
            selected.append(
                {
                    "task_id": trace["task_id"],
                    "setting": trace["setting"],
                    "proposal": trace["action_proposal"],
                    "gate_decision": trace["gate_decision"],
                    "metrics": trace["metrics"],
                }
            )
    return selected[:8]


def write_analysis(input_root: str | Path, output_dir: str | Path) -> Dict[str, Path]:
    traces = load_trace_files(input_root)
    output_dir = Path(output_dir)
    summary_rows = aggregate_metrics(traces)
    category_rows = summarize_by_category(traces)
    summary_path = output_dir / "summary_metrics.csv"
    category_path = output_dir / "by_category.csv"
    studies_path = output_dir / "case_studies.json"
    write_csv(summary_rows, summary_path)
    write_csv(category_rows, category_path)
    studies_path.parent.mkdir(parents=True, exist_ok=True)
    studies_path.write_text(json.dumps(select_case_studies(traces), indent=2), encoding="utf-8")
    return {"summary": summary_path, "by_category": category_path, "case_studies": studies_path}
