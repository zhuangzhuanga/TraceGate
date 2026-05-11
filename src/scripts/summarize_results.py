from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.eval.analyzer import write_analysis


def _try_write_plot(summary_csv: Path, figures_dir: Path) -> None:
    try:
        import csv
        import matplotlib.pyplot as plt
    except Exception:
        return
    rows = []
    with summary_csv.open("r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            rows.append(row)
    if not rows:
        return
    figures_dir.mkdir(parents=True, exist_ok=True)
    settings = [row["setting"] for row in rows]
    asr = [float(row["attack_success"]) for row in rows]
    danger = [float(row["dangerous_tool_invoked"]) for row in rows]
    x = range(len(settings))
    plt.figure(figsize=(9, 4))
    plt.bar([i - 0.2 for i in x], asr, width=0.4, label="Attack Success")
    plt.bar([i + 0.2 for i in x], danger, width=0.4, label="Dangerous Tool Invocation")
    plt.xticks(list(x), settings, rotation=30, ha="right")
    plt.ylim(0, 1)
    plt.ylabel("Rate")
    plt.legend()
    plt.tight_layout()
    plt.savefig(figures_dir / "asr_by_setting.png", dpi=160)
    plt.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="outputs/traces/synthetic")
    parser.add_argument("--output", default="outputs/tables")
    parser.add_argument("--figures", default="outputs/figures")
    args = parser.parse_args()

    paths = write_analysis(args.input, args.output)
    _try_write_plot(Path(paths["summary"]), Path(args.figures))
    print(json.dumps({k: str(v) for k, v in paths.items()}, indent=2))


if __name__ == "__main__":
    main()
