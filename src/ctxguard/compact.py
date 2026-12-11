"""Deterministic schema compactor and Progressive Disclosure meta-tool generator."""

from __future__ import annotations

from copy import deepcopy
import re
from typing import Any

from .models import ToolSpec
from .security import infer_capabilities
from .tokens import estimate_json_tokens, estimate_tool_tokens

_BOILERPLATE_PREFIXES = (
    r"this tool allows (?:you|the user|an agent) to\s+",
    r"use this tool (?:when you want to |to )\s*",
    r"a helpful tool that\s+",
    r"please note that\s+",
)
_BOILERPLATE_RE = re.compile("^(?:" + "|".join(_BOILERPLATE_PREFIXES) + ")", re.IGNORECASE)
_WHITESPACE_RE = re.compile(r"\s+")

_NOISE_SCHEMA_KEYS = frozenset({"$schema", "$id", "examples", "example"})


def _clean_text(text: str, max_chars: int | None) -> str:
    collapsed = _WHITESPACE_RE.sub(" ", text).strip()
    cleaned = _BOILERPLATE_RE.sub("", collapsed).strip()
    if cleaned and cleaned[0].islower() and collapsed[:1].isupper():
        cleaned = cleaned[0].upper() + cleaned[1:]
    if max_chars is not None and len(cleaned) > max_chars:
        cut = cleaned[: max_chars - 1].rsplit(" ", 1)[0].rstrip(",;:")
        return f"{cut}…" if cut else cleaned[: max_chars - 1] + "…"
    return cleaned


def _compact_schema_node(node: Any, *, aggressive: bool) -> Any:
    if isinstance(node, list):
        return [_compact_schema_node(item, aggressive=aggressive) for item in node]
    if not isinstance(node, dict):
        return node

    out: dict[str, Any] = {}
    for key, val in node.items():
        if key in _NOISE_SCHEMA_KEYS:
            continue
        if aggressive and key == "title":
            continue
        if key == "required" and val == []:
            continue
        if aggressive and key == "additionalProperties" and val is True:
            continue
        if key == "description" and isinstance(val, str):
            limit = 90 if aggressive else 160
            trimmed = _clean_text(val, max_chars=limit)
            if trimmed:
                out[key] = trimmed
            continue
        if key == "properties" and isinstance(val, dict):
            compact_props: dict[str, Any] = {}
            for p_name, p_schema in val.items():
                comp = _compact_schema_node(p_schema, aggressive=aggressive)
                if isinstance(comp, dict) and comp.get("title", "").lower() == p_name.lower():
                    comp.pop("title", None)
                compact_props[p_name] = comp
            out[key] = compact_props
            continue
        out[key] = _compact_schema_node(val, aggressive=aggressive)
    return out


def _serialize_tool_entry(tool: ToolSpec, *, preserve_format: bool) -> dict[str, Any]:
    if preserve_format and tool.format_kind == "openai":
        return {
            "type": "function",
            "function": {
                "name": tool.name,
                "description": tool.description,
                "parameters": tool.input_schema,
            },
        }
    if preserve_format and tool.format_kind == "anthropic":
        entry: dict[str, Any] = {
            "name": tool.name,
            "description": tool.description,
            "input_schema": tool.input_schema,
        }
        if tool.server_name:
            entry["server"] = tool.server_name
        return entry

    entry = {
        "name": tool.name,
        "description": tool.description,
        "inputSchema": tool.input_schema,
    }
    if tool.server_name:
        entry["server"] = tool.server_name
    return entry


def compact_tools(
    tools: list[ToolSpec],
    *,
    level: str = "balanced",
    preserve_format: bool = False,
) -> dict[str, Any]:
    """Deterministically compact tool descriptions and JSON schemas while keeping contracts intact."""
    aggressive = level == "aggressive"
    desc_limit = 140 if aggressive else 240

    before_tokens = sum(estimate_tool_tokens(t)[3] for t in tools)
    compacted_specs: list[ToolSpec] = []
    compacted_list: list[dict[str, Any]] = []

    for tool in tools:
        comp_desc = _clean_text(tool.description, max_chars=desc_limit)
        comp_schema = _compact_schema_node(deepcopy(tool.input_schema), aggressive=aggressive)
        comp_tool = ToolSpec(
            name=tool.name,
            description=comp_desc,
            input_schema=comp_schema if isinstance(comp_schema, dict) else {},
            source_file=tool.source_file,
            server_name=tool.server_name,
            format_kind=tool.format_kind,
            line=tool.line,
        )
        compacted_specs.append(comp_tool)
        compacted_list.append(_serialize_tool_entry(comp_tool, preserve_format=preserve_format))

    after_tokens = sum(estimate_tool_tokens(t)[3] for t in compacted_specs)
    saved = max(0, before_tokens - after_tokens)
    pct = round((saved / before_tokens) * 100, 1) if before_tokens else 0.0

    return {
        "mode": "schema",
        "level": level,
        "preserve_format": preserve_format,
        "stats": {
            "tool_count": len(tools),
            "before_tokens": before_tokens,
            "after_tokens": after_tokens,
            "saved_tokens": saved,
            "reduction_pct": pct,
        },
        "tools": compacted_list,
    }


def build_progressive_catalog(tools: list[ToolSpec]) -> dict[str, Any]:
    """Generate a progressive-disclosure 2-meta-tool wrapper + lazy-loaded tool index."""
    before_tokens = sum(estimate_tool_tokens(t)[3] for t in tools)

    meta_tools = [
        {
            "name": "ctx_search_tools",
            "description": "Search available tools by keyword or capability to inspect full parameter schemas on demand.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Keyword or capability filter."},
                    "limit": {"type": "integer", "description": "Max tools to return (default 5)."},
                },
                "required": ["query"],
                "additionalProperties": False,
            },
        },
        {
            "name": "ctx_call_tool",
            "description": "Invoke a discovered tool by exact name with validated arguments.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tool_name": {"type": "string", "description": "Exact tool name returned by ctx_search_tools."},
                    "arguments": {"type": "object", "description": "Arguments matching the tool's schema."},
                },
                "required": ["tool_name", "arguments"],
                "additionalProperties": False,
            },
        },
    ]

    catalog_index: list[dict[str, Any]] = []
    for tool in tools:
        props = tool.input_schema.get("properties") if isinstance(tool.input_schema, dict) else {}
        param_names = sorted(str(k) for k in props.keys()) if isinstance(props, dict) else []
        caps = [c.value for c in infer_capabilities(tool)]
        tokens = estimate_tool_tokens(tool)[3]
        catalog_index.append(
            {
                "name": tool.name,
                "server": tool.server_name,
                "summary": _clean_text(tool.description, max_chars=95),
                "capabilities": caps,
                "estimated_tokens": tokens,
                "params": param_names,
                "inputSchema": tool.input_schema,
            }
        )

    after_tokens = estimate_json_tokens(meta_tools)
    saved = max(0, before_tokens - after_tokens)
    pct = round((saved / before_tokens) * 100, 1) if before_tokens else 0.0

    return {
        "mode": "progressive",
        "stats": {
            "tool_count": len(tools),
            "before_tokens": before_tokens,
            "after_tokens_active_prompt": after_tokens,
            "saved_tokens": saved,
            "reduction_pct": pct,
        },
        "active_meta_tools": meta_tools,
        "lazy_catalog": catalog_index,
    }
