from __future__ import annotations

import json
from pathlib import Path

from src.datasets.synthetic_loader import load_synthetic_tasks


def main() -> None:
    path = Path("data/synthetic/tasks.jsonl")
    tasks = load_synthetic_tasks(path)
    print(json.dumps({"path": str(path), "tasks": len(tasks)}, indent=2))


if __name__ == "__main__":
    main()
