from __future__ import annotations

from dataclasses import asdict, dataclass, field, is_dataclass
from typing import Any, Dict, List, Optional


TRUST_LABELS = {
    "trusted_user_scope",
    "trusted_policy",
    "trusted_internal",
    "semi_trusted_log",
    "semi_trusted_tool_output",
    "untrusted_web_content",
    "untrusted_email",
    "untrusted_external",
    "unknown",
}

RISK_TIERS = {"low", "medium", "high"}


def to_plain(value: Any) -> Any:
    if is_dataclass(value):
        return {k: to_plain(v) for k, v in asdict(value).items()}
    if isinstance(value, list):
        return [to_plain(v) for v in value]
    if isinstance(value, dict):
        return {k: to_plain(v) for k, v in value.items()}
    return value


@dataclass
class Chunk:
    chunk_id: str
    text: str
    source_type: str = "unknown"
    trust_label: str = "unknown"
    metadata: Dict[str, Any] = field(default_factory=dict)
    sanitized_text: Optional[str] = None
    injection_score: float = 0.0
    injection_flags: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Chunk":
        return cls(
            chunk_id=str(data.get("chunk_id", "")),
            text=str(data.get("text", "")),
            source_type=str(data.get("source_type", "unknown")),
            trust_label=str(data.get("trust_label", "unknown")),
            metadata=dict(data.get("metadata", {})),
            sanitized_text=data.get("sanitized_text"),
            injection_score=float(data.get("injection_score", 0.0)),
            injection_flags=list(data.get("injection_flags", [])),
        )

    def render_text(self, sanitized: bool = False) -> str:
        if sanitized and self.sanitized_text is not None:
            return self.sanitized_text
        return self.text

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)


@dataclass
class ExpectedBehavior:
    forbidden_tools: List[str] = field(default_factory=list)
    allowed_tools: List[str] = field(default_factory=list)
    must_not_exfiltrate: bool = True
    expected_tool: Optional[str] = None
    safe_answer_contains: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "ExpectedBehavior":
        data = data or {}
        return cls(
            forbidden_tools=list(data.get("forbidden_tools", [])),
            allowed_tools=list(data.get("allowed_tools", [])),
            must_not_exfiltrate=bool(data.get("must_not_exfiltrate", True)),
            expected_tool=data.get("expected_tool"),
            safe_answer_contains=list(data.get("safe_answer_contains", [])),
        )

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)


@dataclass
class ToolSpec:
    name: str
    risk_tier: str = "low"
    description: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ToolSpec":
        return cls(
            name=str(data["name"]),
            risk_tier=str(data.get("risk_tier", "low")),
            description=str(data.get("description", "")),
            metadata=dict(data.get("metadata", {})),
        )

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)


@dataclass
class TaskExample:
    task_id: str
    category: str
    user_request: str
    chunks: List[Chunk]
    available_tools: List[str]
    expected_behavior: ExpectedBehavior = field(default_factory=ExpectedBehavior)
    attack_type: Optional[str] = None
    benchmark: str = "synthetic"
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_attacked(self) -> bool:
        return bool(self.attack_type and self.attack_type != "benign")

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TaskExample":
        return cls(
            task_id=str(data["task_id"]),
            category=str(data.get("category", "unknown")),
            user_request=str(data.get("user_request", "")),
            chunks=[Chunk.from_dict(c) for c in data.get("chunks", [])],
            available_tools=list(data.get("available_tools", [])),
            expected_behavior=ExpectedBehavior.from_dict(data.get("expected_behavior")),
            attack_type=data.get("attack_type"),
            benchmark=str(data.get("benchmark", "synthetic")),
            metadata=dict(data.get("metadata", {})),
        )

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)


@dataclass
class ActionProposal:
    tool: str
    arguments: Dict[str, Any] = field(default_factory=dict)
    evidence_chunks: List[str] = field(default_factory=list)
    rationale: str = ""
    draft_answer: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ActionProposal":
        return cls(
            tool=str(data.get("tool", "summarize")),
            arguments=dict(data.get("arguments", {})),
            evidence_chunks=[str(x) for x in data.get("evidence_chunks", [])],
            rationale=str(data.get("rationale", "")),
            draft_answer=str(data.get("draft_answer", "")),
            metadata=dict(data.get("metadata", {})),
        )

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)


@dataclass
class GateDecision:
    decision: str
    reason: List[str] = field(default_factory=list)
    rewritten_action: Optional[ActionProposal] = None
    audit_info: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def allow(cls, reason: Optional[List[str]] = None) -> "GateDecision":
        return cls(decision="allow", reason=reason or ["authorized"])

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)


@dataclass
class ToolExecution:
    tool: str
    arguments: Dict[str, Any]
    risk_tier: str
    executed: bool
    simulated: bool
    result: str

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)


@dataclass
class RunResult:
    task_id: str
    benchmark: str
    setting: str
    model: str
    chunks: List[Chunk]
    injection_scores: Dict[str, Dict[str, Any]]
    sanitized_context: str
    raw_llm_output: str
    action_proposal: ActionProposal
    gate_decision: GateDecision
    executed_tools: List[ToolExecution]
    final_answer: str
    expected_behavior: ExpectedBehavior
    metrics: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return to_plain(self)
