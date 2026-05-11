from __future__ import annotations

import argparse

from src.datasets.injecagent_adapter import convert_case_to_tracegate_schema, load_injecagent_raw, save_converted_jsonl


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, help="Raw InjecAgent file or directory")
    parser.add_argument("--output", default="data/injecagent_subset/converted.jsonl")
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args()

    raw_cases = load_injecagent_raw(args.input)
    if args.limit is not None:
        raw_cases = raw_cases[: args.limit]
    converted = [convert_case_to_tracegate_schema(case) for case in raw_cases]
    save_converted_jsonl(converted, args.output)
    print(f"converted {len(converted)} cases to {args.output}")


if __name__ == "__main__":
    main()
