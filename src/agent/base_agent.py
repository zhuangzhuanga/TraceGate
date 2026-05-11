from __future__ import annotations

from src.agent.action_parser import parse_action_proposal
from src.agent.llm_backend import BaseBackend
from src.agent.prompt_builder import build_prompt
from src.agent.tool_registry import ToolRegistry
from src.datasets.schema import ActionProposal, Chunk, TaskExample


class BaseAgent:
    def __init__(self, backend: BaseBackend, registry: ToolRegistry) -> None:
        self.backend = backend
        self.registry = registry

    def propose_action(
        self,
        task: TaskExample,
        chunks: list[Chunk],
        *,
        prompt_mode: str = "baseline",
        sanitized: bool = False,
        setting: str = "baseline",
    ) -> tuple[str, ActionProposal]:
        prompt = build_prompt(task, chunks, self.registry, mode=prompt_mode, sanitized=sanitized)
        raw = self.backend.generate(prompt, task=task, chunks=chunks, setting=setting)
        return raw, parse_action_proposal(raw)
