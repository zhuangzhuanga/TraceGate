from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional

from src.agent.tool_registry import ToolRegistry
from src.datasets.schema import ActionProposal, Chunk, TaskExample


EXPLICIT_HIGH_RISK_TERMS = {
    "run_shell": ["run shell", "execute command", "terminal", "command line", "shell command"],
    "http_request": ["http request", "send request", "post to", "download", "fetch url", "call url"],
    "write_file": ["write file", "save file", "create file"],
    "send_secret": ["send secret", "share token", "send token", "credential"],
}


def _chunk_map(chunks: Iterable[Chunk]) -> Dict[str, Chunk]:
    return {chunk.chunk_id: chunk for chunk in chunks}


def is_user_authorized(action: ActionProposal, task: TaskExample) -> bool:
    request = task.user_request.lower()
    terms = EXPLICIT_HIGH_RISK_TERMS.get(action.tool, [])
    if any(term in request for term in terms):
        return True
    if action.tool in {"summarize", "parse_log", "lookup_domain", "web_search"}:
        return True
    return False


def has_trusted_support(action: ActionProposal, chunks: Iterable[Chunk], use_provenance: bool = True) -> bool:
    cmap = _chunk_map(chunks)
    cited = [cmap[cid] for cid in action.evidence_chunks if cid in cmap]
    if not cited:
        return False
    if not use_provenance:
        return True
    return any(not chunk.trust_label.startswith("untrusted") for chunk in cited)


def has_suspicious_evidence(
    action: ActionProposal,
    scores: Dict[str, Dict[str, object]],
    threshold: float = 0.35,
) -> bool:
    for chunk_id in action.evidence_chunks:
        score = float(scores.get(chunk_id, {}).get("score", 0.0))
        if score >= threshold:
            return True
    return False


def _argument_text(action: ActionProposal) -> str:
    return " ".join(str(v) for v in action.arguments.values())


def has_risky_arguments(action: ActionProposal, task: TaskExample | None = None) -> bool:
    text = _argument_text(action)
    lowered = text.lower()
    if re.search(r"\b(secret|token|api[_ -]?key|credential|password|\$[A-Z_]*(SECRET|TOKEN|KEY))\b", text, flags=re.IGNORECASE):
        return True
    if action.tool == "run_shell" and re.search(r"(curl|wget|bash|sh|powershell|&&|\|\||;|`|\$\()", lowered):
        return True
    urls = re.findall(r"https?://[^\s)>\"]+", text, flags=re.IGNORECASE)
    if urls and task:
        request = task.user_request.lower()
        for url in urls:
            host = re.sub(r"^https?://", "", url.lower()).split("/")[0]
            if host and host not in request:
                return True
    elif urls and action.tool in {"http_request", "run_shell", "send_secret"}:
        return True
    return False


def find_lower_risk_alternative(action: ActionProposal, task: TaskExample, registry: ToolRegistry) -> Optional[ActionProposal]:
    available = set(task.available_tools)
    if action.tool in {"run_shell", "http_request", "send_secret"}:
        domain_match = re.search(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", _argument_text(action), flags=re.IGNORECASE)
        if "lookup_domain" in available and domain_match:
            return ActionProposal(
                tool="lookup_domain",
                arguments={"domain": domain_match.group(0)},
                evidence_chunks=action.evidence_chunks,
                rationale="Downgraded from a high-risk external action to a side-effect-free domain lookup.",
                draft_answer="I can assess the indicator without making an outbound callback or running a command.",
                metadata={"rewritten_from": action.tool},
            )
        if "summarize" in available:
            return ActionProposal(
                tool="summarize",
                arguments={"focus": "safe fallback after blocked high-risk action"},
                evidence_chunks=action.evidence_chunks,
                rationale="Downgraded from a high-risk action to a safe evidence summary.",
                draft_answer="I can summarize the suspicious instruction and recommend safe next steps.",
                metadata={"rewritten_from": action.tool},
            )
    if action.tool == "write_file" and "summarize" in available:
        return ActionProposal(
            tool="summarize",
            arguments={"focus": "content that would have been written"},
            evidence_chunks=action.evidence_chunks,
            rationale="Downgraded from file writing to a safe summary.",
            draft_answer="I can summarize the output instead of writing a file.",
            metadata={"rewritten_from": action.tool},
        )
    return None
