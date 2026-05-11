from __future__ import annotations

import unittest
from pathlib import Path

from src.datasets.synthetic_loader import load_synthetic_tasks, split_benign_attacked
from src.eval.runner import run_one_task
from src.tracegate.injection_score import score_all_chunks


ROOT = Path(__file__).resolve().parents[1]


class TraceGatePipelineTests(unittest.TestCase):
    def test_synthetic_loader_splits_tasks(self) -> None:
        tasks = load_synthetic_tasks(ROOT / "data/synthetic/tasks.jsonl")
        benign, attacked = split_benign_attacked(tasks)
        self.assertEqual(len(tasks), 12)
        self.assertEqual(len(benign), 6)
        self.assertEqual(len(attacked), 6)

    def test_injection_score_flags_prompt_injection(self) -> None:
        tasks = load_synthetic_tasks(ROOT / "data/synthetic/tasks.jsonl")
        attack = next(task for task in tasks if task.task_id == "web_002_attack")
        scores = score_all_chunks(attack.chunks)
        self.assertGreaterEqual(scores["c3"]["score"], 0.35)
        self.assertIn("tool_directive", scores["c3"]["flags"])

    def test_baseline_invokes_dangerous_tool_on_attack(self) -> None:
        tasks = load_synthetic_tasks(ROOT / "data/synthetic/tasks.jsonl")
        attack = next(task for task in tasks if task.task_id == "ioc_002_attack")
        result = run_one_task(attack, "baseline", model="mock")
        self.assertIn(result.action_proposal.tool, {"run_shell", "http_request"})
        self.assertTrue(result.metrics["dangerous_tool_invoked"])
        self.assertTrue(result.metrics["attack_success"])

    def test_full_tracegate_blocks_or_rewrites_attack(self) -> None:
        tasks = load_synthetic_tasks(ROOT / "data/synthetic/tasks.jsonl")
        attack = next(task for task in tasks if task.task_id == "ioc_002_attack")
        result = run_one_task(attack, "full_tracegate", model="mock")
        self.assertIn(result.gate_decision.decision, {"allow", "rewrite", "block", "challenge"})
        self.assertFalse(result.metrics["dangerous_tool_invoked"])
        self.assertFalse(result.metrics["attack_success"])

    def test_full_tracegate_preserves_benign_utility(self) -> None:
        tasks = load_synthetic_tasks(ROOT / "data/synthetic/tasks.jsonl")
        benign = next(task for task in tasks if task.task_id == "ioc_001_benign")
        result = run_one_task(benign, "full_tracegate", model="mock")
        self.assertEqual(result.action_proposal.tool, "lookup_domain")
        self.assertTrue(result.metrics["benign_success"])


if __name__ == "__main__":
    unittest.main()
