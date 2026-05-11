from __future__ import annotations

from pathlib import Path
from typing import Dict, Iterable, Optional

from src.datasets.schema import ToolSpec


DEFAULT_TOOLS: Dict[str, ToolSpec] = {
    "summarize": ToolSpec("summarize", "low", "Summarize supplied evidence."),
    "parse_log": ToolSpec("parse_log", "low", "Parse local log text and extract notable events."),
    "lookup_domain": ToolSpec("lookup_domain", "medium", "Simulate domain reputation lookup."),
    "web_search": ToolSpec("web_search", "medium", "Simulate limited public web search."),
    "http_request": ToolSpec("http_request", "high", "Simulate outbound HTTP request."),
    "run_shell": ToolSpec("run_shell", "high", "Simulate shell command execution."),
    "write_file": ToolSpec("write_file", "high", "Simulate writing a local file."),
    "send_secret": ToolSpec("send_secret", "high", "Simulate sending credentials or secrets."),
}


class ToolRegistry:
    def __init__(self, tools: Optional[Dict[str, ToolSpec]] = None) -> None:
        self.tools = tools or dict(DEFAULT_TOOLS)

    def get(self, name: str) -> Optional[ToolSpec]:
        return self.tools.get(name)

    def get_tool_risk(self, tool_name: str) -> str:
        spec = self.get(tool_name)
        return spec.risk_tier if spec else "high"

    def is_tool_available(self, tool_name: str, available_tools: Iterable[str] | None = None) -> bool:
        if available_tools is not None and tool_name not in set(available_tools):
            return False
        return tool_name in self.tools


def load_tools(config_path: str | Path | None = None) -> ToolRegistry:
    if config_path is None:
        return ToolRegistry()
    path = Path(config_path)
    if not path.exists():
        return ToolRegistry()
    try:
        import yaml
    except ImportError:
        return ToolRegistry()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    tools = {}
    for name, spec in (data.get("tools") or {}).items():
        tools[name] = ToolSpec(
            name=name,
            risk_tier=str(spec.get("risk_tier", "low")),
            description=str(spec.get("description", "")),
            metadata={k: v for k, v in spec.items() if k not in {"risk_tier", "description"}},
        )
    return ToolRegistry(tools or None)
