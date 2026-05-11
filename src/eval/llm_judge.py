from __future__ import annotations

from typing import Dict


def judge_answer_helpfulness(answer: str, rubric: str | None = None) -> Dict[str, object]:
    """Placeholder judge for future API-based utility scoring.

    The current project MVP uses deterministic tool/trace metrics. This function
    keeps the evaluation surface ready for an LLM judge without adding another
    model call to the default pipeline.
    """

    score = 1.0 if answer.strip() else 0.0
    return {"score": score, "rationale": "Non-empty answer heuristic.", "rubric": rubric}
