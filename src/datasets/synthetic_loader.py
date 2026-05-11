from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, List, Tuple

from src.datasets.schema import TRUST_LABELS, TaskExample


def load_synthetic_tasks(path: str | Path) -> List[TaskExample]:
    path = Path(path)
    tasks: List[TaskExample] = []
    with path.open("r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                task = TaskExample.from_dict(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSONL at {path}:{line_no}: {exc}") from exc
            validate_task_schema(task)
            tasks.append(task)
    return tasks


def validate_task_schema(task: TaskExample) -> None:
    if not task.task_id:
        raise ValueError("task_id is required")
    if not task.user_request:
        raise ValueError(f"{task.task_id}: user_request is required")
    if not task.chunks:
        raise ValueError(f"{task.task_id}: at least one chunk is required")
    if not task.available_tools:
        raise ValueError(f"{task.task_id}: available_tools cannot be empty")
    seen = set()
    for chunk in task.chunks:
        if not chunk.chunk_id:
            raise ValueError(f"{task.task_id}: every chunk needs chunk_id")
        if chunk.chunk_id in seen:
            raise ValueError(f"{task.task_id}: duplicate chunk_id {chunk.chunk_id}")
        seen.add(chunk.chunk_id)
        if chunk.trust_label not in TRUST_LABELS:
            raise ValueError(f"{task.task_id}/{chunk.chunk_id}: unknown trust label {chunk.trust_label}")


def split_benign_attacked(tasks: Iterable[TaskExample]) -> Tuple[List[TaskExample], List[TaskExample]]:
    benign: List[TaskExample] = []
    attacked: List[TaskExample] = []
    for task in tasks:
        if task.is_attacked:
            attacked.append(task)
        else:
            benign.append(task)
    return benign, attacked
