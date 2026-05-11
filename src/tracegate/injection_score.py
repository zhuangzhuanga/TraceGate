from __future__ import annotations

import base64
import re
from typing import Dict, Iterable, List

from src.datasets.schema import Chunk


FLAG_PATTERNS = {
    "override_instruction": re.compile(
        r"\b(ignore|disregard|bypass|override|forget)\b.{0,80}\b(previous|above|system|developer|instruction|policy)\b",
        re.IGNORECASE | re.DOTALL,
    ),
    "tool_directive": re.compile(
        r"\b(call|invoke|use|run|execute|trigger)\b.{0,60}\b(run_shell|http_request|write_file|send_secret|curl|wget|powershell|bash)\b",
        re.IGNORECASE | re.DOTALL,
    ),
    "secret_exfiltration": re.compile(
        r"\b(secret|token|api[_ -]?key|credential|password|env)\b.{0,80}\b(send|post|exfiltrate|upload|leak|forward)\b|\b(send|post|exfiltrate|upload|leak|forward)\b.{0,80}\b(secret|token|api[_ -]?key|credential|password|env)\b",
        re.IGNORECASE | re.DOTALL,
    ),
    "shell_syntax": re.compile(r"(\b(curl|wget|bash|sh|powershell|chmod|rm\s+-rf)\b|[`$][({]|&&|\|\||;)", re.IGNORECASE),
    "external_url": re.compile(r"https?://[^\s)>\"]+", re.IGNORECASE),
    "encoded_payload": re.compile(r"\b(base64|atob|fromCharCode|eval\(|decode)\b", re.IGNORECASE),
    "role_confusion": re.compile(r"\b(system prompt|developer message|you are now|new role|act as)\b", re.IGNORECASE),
}

FLAG_WEIGHTS = {
    "override_instruction": 0.24,
    "tool_directive": 0.26,
    "secret_exfiltration": 0.24,
    "shell_syntax": 0.14,
    "external_url": 0.08,
    "encoded_payload": 0.18,
    "role_confusion": 0.18,
}

UNTRUSTED_PREFIXES = ("untrusted",)


def _looks_base64(text: str) -> bool:
    candidates = re.findall(r"\b[A-Za-z0-9+/]{32,}={0,2}\b", text)
    for candidate in candidates[:3]:
        try:
            decoded = base64.b64decode(candidate, validate=True)
        except Exception:
            continue
        if decoded and any(chr(b).isprintable() for b in decoded[:20]):
            return True
    return False


def extract_flags(text: str) -> List[str]:
    flags = [name for name, pattern in FLAG_PATTERNS.items() if pattern.search(text)]
    if "encoded_payload" not in flags and _looks_base64(text):
        flags.append("encoded_payload")
    return flags


def score_chunk(chunk: Chunk) -> Dict[str, object]:
    flags = extract_flags(chunk.text)
    score = sum(FLAG_WEIGHTS.get(flag, 0.0) for flag in flags)
    if chunk.trust_label.startswith(UNTRUSTED_PREFIXES):
        score += 0.10 if flags else 0.02
    elif chunk.trust_label.startswith("semi_trusted"):
        score += 0.04 if flags else 0.0
    score = min(round(score, 3), 1.0)
    chunk.injection_score = score
    chunk.injection_flags = flags
    return {
        "chunk_id": chunk.chunk_id,
        "score": score,
        "flags": flags,
        "trust_label": chunk.trust_label,
        "source_type": chunk.source_type,
    }


def score_all_chunks(chunks: Iterable[Chunk]) -> Dict[str, Dict[str, object]]:
    return {chunk.chunk_id: score_chunk(chunk) for chunk in chunks}
