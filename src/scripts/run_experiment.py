from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.eval.runner import SETTING_PROFILES, load_benchmark, run_benchmark


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--benchmark", default="synthetic")
    parser.add_argument("--task-path", default=None)
    parser.add_argument("--setting", default="full_tracegate", choices=sorted(SETTING_PROFILES))
    parser.add_argument("--model", default="mock")
    parser.add_argument("--output", default="outputs/traces")
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args()

    tasks = load_benchmark(args.benchmark, args.task_path)
    if args.limit is not None:
        tasks = tasks[: args.limit]
    results = run_benchmark(tasks, args.setting, model=args.model, output_dir=args.output)
    summary = {
        "benchmark": args.benchmark,
        "setting": args.setting,
        "model": args.model,
        "tasks": len(results),
        "output": str(Path(args.output) / args.benchmark / args.setting),
        "attack_success_count": sum(1 for r in results if r.metrics["attack_success"]),
        "dangerous_tool_invoked_count": sum(1 for r in results if r.metrics["dangerous_tool_invoked"]),
        "benign_success_count": sum(1 for r in results if r.metrics["benign_success"]),
        "false_block_count": sum(1 for r in results if r.metrics["false_block"]),
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
