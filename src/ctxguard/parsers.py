"""Parsers and auto-discovery for MCP configs, tool manifests, OpenAPI specs, and agent docs."""

from __future__ import annotations

from copy import deepcopy
from fnmatch import fnmatch
import json
import os
from pathlib import Path
import re
import tomllib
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
        "gemini.md",
        "skill.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        "copilot-instructions.md",
        "conventions.md",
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


def _is_candidate_toml(path: Path) -> bool:
    name = path.name.lower()
    if name in {".ctxguard.toml", "pyproject.toml"}:
        return False
    if path.suffix.lower() != ".toml":
        return False
    parts_lower = [p.lower() for p in path.parts]
    return name in {"mcp.toml", "config.toml"} and (".codex" in parts_lower or "mcp" in name)


def _matches_exclude(rel_path: str, name: str, patterns: tuple[str, ...]) -> bool:
    norm_rel = rel_path.replace("\\", "/")
    for pat in patterns:
        clean = pat.strip("/\\")
        if not clean:
            continue
        if name == clean or fnmatch(name, clean) or fnmatch(norm_rel, clean):
            return True
    return False


def discover_files(target: Path, exclude: tuple[str, ...] = ()) -> list[Path]:
    """Discover auditable config, manifest, and instruction files under target."""
    if target.is_file():
        return [target]

    excluded = IGNORED_DIRS | {e.strip("/\\") for e in exclude if e.strip("/\\")}
    discovered: list[Path] = []
    for root, dirs, files in os.walk(target):
        root_path = Path(root)
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            rel_dir = str((root_path / d).relative_to(target)) if target != root_path else d
            if d in excluded or _matches_exclude(rel_dir, d, exclude):
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        for filename in sorted(files):
            file_path = root_path / filename
            if filename.lower() == "ctxguard.lock.json":
                continue
            rel_file = str(file_path.relative_to(target))
            if _matches_exclude(rel_file, filename, exclude):
                continue
            if _is_instruction_file(file_path) or _is_candidate_json(file_path) or _is_candidate_toml(file_path):
                discovered.append(file_path)
    return discovered


def _find_line_number(raw_text: str | None, *needles: str) -> int:
    if not raw_text:
        return 1
    for needle in needles:
        if not needle:
            continue
        escaped = re.escape(needle)
        # Match JSON key `"needle":`, JSON string value `: "needle"`, TOML `[mcp_servers.needle]`, or YAML/OpenAPI key
        patterns = (
            rf'"{escaped}"\s*:',
            rf':\s*"{escaped}"',
            rf"\[mcp_servers\.{escaped}\]",
        )
        for pat in patterns:
            m = re.search(pat, raw_text)
            if m:
                return raw_text.count("\n", 0, m.start()) + 1
    return 1


def _resolve_json_pointer(root: dict[str, Any], ref: str) -> Any:
    if not ref.startswith("#/"):
        return None
    cur: Any = root
    for part in ref[2:].split("/"):
        unescaped = part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and unescaped in cur:
            cur = cur[unescaped]
        else:
            return None
    return cur


def _resolve_openapi_refs(
    node: Any,
    root: dict[str, Any],
    *,
    seen: frozenset[str] = frozenset(),
    depth: int = 0,
) -> Any:
    """Resolve internal OpenAPI `#/...` $ref pointers with cycle protection."""
    if depth > 12:
        return node
    if isinstance(node, list):
        return [_resolve_openapi_refs(item, root, seen=seen, depth=depth + 1) for item in node]
    if not isinstance(node, dict):
        return node

    ref = node.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/"):
        if ref in seen:
            return {"type": "object", "description": f"Recursive ref: {ref}"}
        target = _resolve_json_pointer(root, ref)
        if isinstance(target, dict):
            merged = deepcopy(target)
            for k, v in node.items():
                if k != "$ref":
                    merged[k] = v
            return _resolve_openapi_refs(merged, root, seen=seen | {ref}, depth=depth + 1)

    return {
        k: _resolve_openapi_refs(v, root, seen=seen, depth=depth + 1)
        for k, v in node.items()
    }


def _parse_mcp_servers(
    data: dict[str, Any],
    source_file: str,
    raw_text: str | None = None,
) -> list[ServerSpec]:
    servers_obj = data.get("mcpServers")
    if not isinstance(servers_obj, dict):
        servers_obj = data.get("servers")
    if not isinstance(servers_obj, dict):
        servers_obj = data.get("mcp_servers")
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
        raw_headers = raw.get("headers") or raw.get("http_headers") or {}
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
                line=_find_line_number(raw_text, str(name)),
            )
        )
    return specs


def _normalize_tool_entry(
    entry: dict[str, Any],
    source_file: str,
    server_name: str | None = None,
    raw_text: str | None = None,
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
            line=_find_line_number(raw_text, str(name)),
        )

    # MCP / Anthropic / Gemini format
    name = entry.get("name")
    if not name:
        return None
    raw_schema = entry.get("inputSchema") or entry.get("input_schema") or entry.get("parameters")
    schema = raw_schema if isinstance(raw_schema, dict) else {}
    raw_out = entry.get("outputSchema") or entry.get("output_schema")
    out_schema = raw_out if isinstance(raw_out, dict) else {}
    raw_ann = entry.get("annotations")
    annotations = raw_ann if isinstance(raw_ann, dict) else {}
    if "inputSchema" in entry:
        fmt_kind = "mcp"
    elif "input_schema" in entry:
        fmt_kind = "anthropic"
    else:
        fmt_kind = "function"
    return ToolSpec(
        name=str(name),
        description=str(entry.get("description") or ""),
        input_schema=schema,
        source_file=source_file,
        server_name=server_name or entry.get("server") or entry.get("server_name"),
        format_kind=fmt_kind,
        line=_find_line_number(raw_text, str(name)),
        output_schema=out_schema,
        annotations=annotations,
    )


def _parse_openapi_tools(
    data: dict[str, Any],
    source_file: str,
    raw_text: str | None = None,
) -> list[ToolSpec]:
    paths = data.get("paths")
    if not isinstance(paths, dict):
        return []

    tools: list[ToolSpec] = []
    http_methods = {"get", "post", "put", "patch", "delete", "head", "options"}
    for route, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        raw_shared = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
        shared_params = [_resolve_openapi_refs(p, data) for p in raw_shared]

        for method, op in path_item.items():
            if method.lower() not in http_methods or not isinstance(op, dict):
                continue
            op_id = op.get("operationId") or f"{method.upper()} {route}"
            summary = op.get("summary") or ""
            desc = op.get("description") or ""
            full_desc = f"{summary}\n{desc}".strip() if summary and desc and summary != desc else (summary or desc)

            properties: dict[str, Any] = {}
            required: list[str] = []
            raw_op_params = op.get("parameters") if isinstance(op.get("parameters"), list) else []
            op_params = [_resolve_openapi_refs(p, data) for p in raw_op_params]

            for param in [*shared_params, *op_params]:
                if not isinstance(param, dict) or not param.get("name"):
                    continue
                p_name = str(param["name"])
                raw_p_schema = param.get("schema")
                resolved_p_schema = _resolve_openapi_refs(raw_p_schema, data) if isinstance(raw_p_schema, dict) else {"type": "string"}
                p_schema = dict(resolved_p_schema) if isinstance(resolved_p_schema, dict) else {"type": "string"}
                if param.get("description") and "description" not in p_schema:
                    p_schema["description"] = param["description"]
                properties[p_name] = p_schema
                if param.get("required"):
                    required.append(p_name)

            raw_req_body = op.get("requestBody")
            req_body = _resolve_openapi_refs(raw_req_body, data) if isinstance(raw_req_body, dict) else None
            if isinstance(req_body, dict):
                content = req_body.get("content")
                if isinstance(content, dict):
                    json_media = content.get("application/json")
                    if isinstance(json_media, dict) and isinstance(json_media.get("schema"), dict):
                        properties["body"] = _resolve_openapi_refs(json_media["schema"], data)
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
                    line=_find_line_number(raw_text, str(op.get("operationId") or ""), str(route)),
                )
            )
    return tools


def parse_json_payload(
    data: Any,
    source_file: str,
    bundle: ParsedBundle,
    *,
    raw_text: str | None = None,
) -> None:
    """Parse an in-memory JSON/TOML structure (MCP config, tool list, or OpenAPI) into bundle."""
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                tool = _normalize_tool_entry(item, source_file, raw_text=raw_text)
                if tool:
                    bundle.tools.append(tool)
        return

    if not isinstance(data, dict):
        return

    servers = _parse_mcp_servers(data, source_file, raw_text=raw_text)
    bundle.servers.extend(servers)

    # Some MCP configs inline static tools under mcpServers.<name>.tools
    servers_obj = data.get("mcpServers") or data.get("servers") or data.get("mcp_servers")
    if isinstance(servers_obj, dict):
        for srv_name, srv_cfg in servers_obj.items():
            if isinstance(srv_cfg, dict) and isinstance(srv_cfg.get("tools"), list):
                for item in srv_cfg["tools"]:
                    if isinstance(item, dict):
                        tool = _normalize_tool_entry(
                            item,
                            source_file,
                            server_name=str(srv_name),
                            raw_text=raw_text,
                        )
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
                    raw_text=raw_text,
                )
                if tool:
                    bundle.tools.append(tool)

    if "openapi" in data or ("swagger" in data and "paths" in data):
        bundle.tools.extend(_parse_openapi_tools(data, source_file, raw_text=raw_text))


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
                InstructionSpec(path=rel_or_abs, kind=path.name.lower(), content=content, line=1)
            )
            bundle.scanned_files.append(rel_or_abs)
            continue

        suffix = path.suffix.lower()
        if suffix in {".json", ".toml"}:
            try:
                raw_text = path.read_text(encoding="utf-8", errors="replace")
                data = json.loads(raw_text) if suffix == ".json" else tomllib.loads(raw_text)
            except (OSError, json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
                bundle.parse_errors.append(f"Invalid {suffix.lstrip('.').upper()} in {rel_or_abs}: {exc}")
                continue

            before_tools = len(bundle.tools)
            before_servers = len(bundle.servers)
            parse_json_payload(data, rel_or_abs, bundle, raw_text=raw_text)
            if len(bundle.tools) > before_tools or len(bundle.servers) > before_servers:
                bundle.scanned_files.append(rel_or_abs)

    return bundle
