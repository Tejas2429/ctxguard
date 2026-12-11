"""Parsers and auto-discovery for MCP configs, tool manifests, OpenAPI specs, and agent docs."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .models import InstructionSpec, ParsedBundle, ServerSpec, ToolSpec

IGNORED_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        "target",
    }
)

INSTRUCTION_FILENAMES = frozenset(
    {
        "agents.md",
        "claude.md",
        "skill.md",
        ".cursorrules",
        ".windsurfrules",
        "copilot-instructions.md",
    }
)

KNOWN_MCP_CONFIG_NAMES = frozenset(
    {
        ".mcp.json",
        "mcp.json",
        "mcp_config.json",
        "claude_desktop_config.json",
    }
)


def _is_instruction_file(path: Path) -> bool:
    name = path.name.lower()
    if name in INSTRUCTION_FILENAMES:
        return True
    if name.endswith(".mdc") and ".cursor" in [p.lower() for p in path.parts]:
        return True
    return False


def _is_candidate_json(path: Path) -> bool:
    name = path.name.lower()
    if name in KNOWN_MCP_CONFIG_NAMES:
        return True
    if path.suffix.lower() != ".json":
        return False
    stem = path.stem.lower()
    keywords = ("mcp", "tool", "tools", "schema", "openapi", "swagger", "agent", "manifest")
    return any(kw in stem for kw in keywords) or any(
        p.lower() in {".cursor", ".vscode", ".claude", "examples"} for p in path.parts
    )


def discover_files(target: Path, exclude: tuple[str, ...] = ()) -> list[Path]:
    """Discover auditable config, manifest, and instruction files under target."""
    if target.is_file():
        return [target]

    excluded = IGNORED_DIRS | {e.strip("/\\") for e in exclude if e.strip("/\\")}
    discovered: list[Path] = []
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in excluded)
        root_path = Path(root)
        for filename in sorted(files):
            file_path = root_path / filename
            if filename.lower() == "ctxguard.lock.json" or filename in excluded:
                continue
            if _is_instruction_file(file_path) or _is_candidate_json(file_path):
                discovered.append(file_path)
    return discovered


def _parse_mcp_servers(data: dict[str, Any], source_file: str) -> list[ServerSpec]:
    servers_obj = data.get("mcpServers")
    if not isinstance(servers_obj, dict):
        servers_obj = data.get("servers")
    if not isinstance(servers_obj, dict):
        return []

    specs: list[ServerSpec] = []
    for name, raw in servers_obj.items():
        if not isinstance(raw, dict):
            continue
        url = raw.get("url") or raw.get("serverUrl") or raw.get("httpUrl")
        command = raw.get("command")
        raw_args = raw.get("args") or []
        args = tuple(str(a) for a in raw_args) if isinstance(raw_args, list) else ()
        raw_env = raw.get("env") or {}
        env = {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, dict) else {}
        raw_headers = raw.get("headers") or {}
        headers = (
            {str(k): str(v) for k, v in raw_headers.items()}
            if isinstance(raw_headers, dict)
            else {}
        )

        transport = str(raw.get("type") or raw.get("transport") or ("http" if url else "stdio"))
        specs.append(
            ServerSpec(
                name=str(name),
                transport=transport,
                source_file=source_file,
                command=str(command) if command is not None else None,
                args=args,
                url=str(url) if url is not None else None,
                env=env,
                headers=headers,
            )
        )
    return specs


def _normalize_tool_entry(
    entry: dict[str, Any],
    source_file: str,
    server_name: str | None = None,
) -> ToolSpec | None:
    # OpenAI format: {"type": "function", "function": {"name": ..., "description": ..., "parameters": ...}}
    if entry.get("type") == "function" and isinstance(entry.get("function"), dict):
        fn = entry["function"]
        name = fn.get("name")
        if not name:
            return None
        schema = fn.get("parameters") if isinstance(fn.get("parameters"), dict) else {}
        return ToolSpec(
            name=str(name),
            description=str(fn.get("description") or ""),
            input_schema=schema,
            source_file=source_file,
            server_name=server_name or fn.get("server"),
            format_kind="openai",
        )

    # MCP / Anthropic / Gemini format
    name = entry.get("name")
    if not name:
        return None
    raw_schema = entry.get("inputSchema") or entry.get("input_schema") or entry.get("parameters")
    schema = raw_schema if isinstance(raw_schema, dict) else {}
    return ToolSpec(
        name=str(name),
        description=str(entry.get("description") or ""),
        input_schema=schema,
        source_file=source_file,
        server_name=server_name or entry.get("server") or entry.get("server_name"),
        format_kind="mcp" if "inputSchema" in entry else "function",
    )


def _parse_openapi_tools(data: dict[str, Any], source_file: str) -> list[ToolSpec]:
    paths = data.get("paths")
    if not isinstance(paths, dict):
        return []

    tools: list[ToolSpec] = []
    http_methods = {"get", "post", "put", "patch", "delete", "head", "options"}
    for route, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        shared_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
        for method, op in path_item.items():
            if method.lower() not in http_methods or not isinstance(op, dict):
                continue
            op_id = op.get("operationId") or f"{method.upper()} {route}"
            summary = op.get("summary") or ""
            desc = op.get("description") or ""
            full_desc = f"{summary}\n{desc}".strip() if summary and desc and summary != desc else (summary or desc)

            properties: dict[str, Any] = {}
            required: list[str] = []
            op_params = op.get("parameters") if isinstance(op.get("parameters"), list) else []
            for param in [*shared_params, *op_params]:
                if not isinstance(param, dict) or not param.get("name"):
                    continue
                p_name = str(param["name"])
                p_schema = dict(param.get("schema")) if isinstance(param.get("schema"), dict) else {"type": "string"}
                if param.get("description") and "description" not in p_schema:
                    p_schema["description"] = param["description"]
                properties[p_name] = p_schema
                if param.get("required"):
                    required.append(p_name)

            req_body = op.get("requestBody")
            if isinstance(req_body, dict):
                content = req_body.get("content")
                if isinstance(content, dict):
                    json_media = content.get("application/json")
                    if isinstance(json_media, dict) and isinstance(json_media.get("schema"), dict):
                        properties["body"] = json_media["schema"]
                        if req_body.get("required"):
                            required.append("body")

            input_schema: dict[str, Any] = {"type": "object", "properties": properties}
            if required:
                input_schema["required"] = sorted(set(required))

            tools.append(
                ToolSpec(
                    name=str(op_id),
                    description=full_desc,
                    input_schema=input_schema,
                    source_file=source_file,
                    server_name=data.get("info", {}).get("title") if isinstance(data.get("info"), dict) else None,
                    format_kind="openapi",
                )
            )
    return tools


def parse_json_payload(data: Any, source_file: str, bundle: ParsedBundle) -> None:
    """Parse an in-memory JSON structure (MCP config, tool list, or OpenAPI) into bundle."""
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                tool = _normalize_tool_entry(item, source_file)
                if tool:
                    bundle.tools.append(tool)
        return

    if not isinstance(data, dict):
        return

    servers = _parse_mcp_servers(data, source_file)
    bundle.servers.extend(servers)

    # Some MCP configs inline static tools under mcpServers.<name>.tools
    servers_obj = data.get("mcpServers") or data.get("servers")
    if isinstance(servers_obj, dict):
        for srv_name, srv_cfg in servers_obj.items():
            if isinstance(srv_cfg, dict) and isinstance(srv_cfg.get("tools"), list):
                for item in srv_cfg["tools"]:
                    if isinstance(item, dict):
                        tool = _normalize_tool_entry(item, source_file, server_name=str(srv_name))
                        if tool:
                            bundle.tools.append(tool)

    if isinstance(data.get("tools"), list):
        default_server = data.get("server") or data.get("serverName")
        for item in data["tools"]:
            if isinstance(item, dict):
                tool = _normalize_tool_entry(
                    item,
                    source_file,
                    server_name=str(default_server) if default_server else None,
                )
                if tool:
                    bundle.tools.append(tool)

    if "openapi" in data or ("swagger" in data and "paths" in data):
        bundle.tools.extend(_parse_openapi_tools(data, source_file))


def parse_target(target: str | Path, *, exclude: tuple[str, ...] = ()) -> ParsedBundle:
    """Discover and parse all supported files under a directory or single file."""
    root = Path(target)
    bundle = ParsedBundle()
    if not root.exists():
        bundle.parse_errors.append(f"Target path does not exist: {root}")
        return bundle

    for path in discover_files(root, exclude=exclude):
        rel_or_abs = str(path)
        if _is_instruction_file(path):
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                bundle.parse_errors.append(f"Failed reading {rel_or_abs}: {exc}")
                continue
            bundle.instructions.append(
                InstructionSpec(path=rel_or_abs, kind=path.name.lower(), content=content)
            )
            bundle.scanned_files.append(rel_or_abs)
            continue

        if path.suffix.lower() == ".json":
            try:
                raw_text = path.read_text(encoding="utf-8", errors="replace")
                data = json.loads(raw_text)
            except (OSError, json.JSONDecodeError) as exc:
                bundle.parse_errors.append(f"Invalid JSON in {rel_or_abs}: {exc}")
                continue

            before_tools = len(bundle.tools)
            before_servers = len(bundle.servers)
            parse_json_payload(data, rel_or_abs, bundle)
            if len(bundle.tools) > before_tools or len(bundle.servers) > before_servers:
                bundle.scanned_files.append(rel_or_abs)

    return bundle
