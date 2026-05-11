from __future__ import annotations

import argparse
import json

from src.eval.metrics import aggregate_metrics
from src.eval.runner import SETTING_PROFILES, load_benchmark, run_all_settings


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--benchmark", default="synthetic")
    parser.add_argument("--task-path", default=None)
    parser.add_argument("--model", default="mock")
    parser.add_argument("--output", default="outputs/traces")
    parser.add_argument("--settings", nargs="*", default=list(SETTING_PROFILES))
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args()

    tasks = load_benchmark(args.benchmark, args.task_path)
    if args.limit is not None:
        tasks = tasks[: args.limit]
    results = run_all_settings(tasks, model=args.model, output_dir=args.output, settings=args.settings)
    rows = aggregate_metrics([r.to_dict() for r in results])
    print(json.dumps({"tasks": len(tasks), "runs": len(results), "metrics": rows}, indent=2))


if __name__ == "__main__":
    main()
