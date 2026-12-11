"""Progressive-disclosure runtime (search, validation, stdio MCP server) and live MCP inspection."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from typing import Any, TextIO
from urllib.error import URLError
from urllib.request import Request, urlopen

from .models import ServerSpec, ToolSpec

_QUERY_WORD_RE = re.compile(r"[a-z0-9]+")


def search_catalog(
    catalog: dict[str, Any],
    query: str,
    *,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Rank and return lazy_catalog tool entries matching a keyword or capability query."""
    entries = catalog.get("lazy_catalog")
    if not isinstance(entries, list):
        return []

    q_lower = query.strip().lower()
    q_tokens = set(_QUERY_WORD_RE.findall(q_lower))
    safe_limit = max(1, limit)

    if not q_lower:
        return entries[:safe_limit]

    scored: list[tuple[float, dict[str, Any]]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "")
        name_lower = name.lower()
        summary = str(entry.get("summary") or "").lower()
        caps = [str(c).lower() for c in (entry.get("capabilities") or [])]
        params = [str(p).lower() for p in (entry.get("params") or [])]
        server = str(entry.get("server") or "").lower()

        score = 0.0
        if q_lower == name_lower:
            score += 100.0
        elif q_lower in name_lower:
            score += 40.0
        if q_lower in caps:
            score += 30.0
        if q_lower in summary:
            score += 15.0

        corpus_tokens = set(
            _QUERY_WORD_RE.findall(
                f"{name_lower.replace('_', ' ')} {summary} {' '.join(caps)} {' '.join(params)} {server}"
            )
        )
        overlap = len(q_tokens & corpus_tokens)
        score += overlap * 10.0

        if score > 0:
            scored.append((score, entry))

    scored.sort(key=lambda pair: (-pair[0], str(pair[1].get("name") or "")))
    return [entry for _, entry in scored[:safe_limit]]


def validate_tool_arguments(schema: dict[str, Any], arguments: Any) -> list[str]:
    """Validate tool call arguments against common JSON Schema constraints."""
    if not isinstance(arguments, dict):
        return ["`arguments` must be a JSON object."]

    errors: list[str] = []
    required = schema.get("required")
    if isinstance(required, list):
        for req_key in required:
            if req_key not in arguments:
                errors.append(f"Missing required argument '{req_key}'.")

    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    if schema.get("additionalProperties") is False and isinstance(props, dict):
        unknown = sorted(k for k in arguments if k not in props)
        if unknown:
            errors.append(f"Unexpected argument(s): {', '.join(unknown)}.")

    type_checks: dict[str, tuple[type[Any], ...]] = {
        "string": (str,),
        "integer": (int,),
        "number": (int, float),
        "boolean": (bool,),
        "array": (list,),
        "object": (dict,),
    }

    for key, val in arguments.items():
        p_schema = props.get(key) if isinstance(props, dict) else None
        if not isinstance(p_schema, dict):
            continue
        expected_type = p_schema.get("type")
        if isinstance(expected_type, str) and expected_type in type_checks:
            if expected_type == "integer" and isinstance(val, bool):
                errors.append(f"Argument '{key}' must be an integer, got boolean.")
            elif expected_type == "number" and isinstance(val, bool):
                errors.append(f"Argument '{key}' must be a number, got boolean.")
            elif not isinstance(val, type_checks[expected_type]):
                errors.append(f"Argument '{key}' must be {expected_type}.")
                continue

        if "enum" in p_schema and isinstance(p_schema["enum"], list) and val not in p_schema["enum"]:
            errors.append(f"Argument '{key}' must be one of {p_schema['enum']}.")
        if "const" in p_schema and val != p_schema["const"]:
            errors.append(f"Argument '{key}' must equal {p_schema['const']!r}.")
        if isinstance(val, str):
            max_len = p_schema.get("maxLength")
            if isinstance(max_len, int) and len(val) > max_len:
                errors.append(f"Argument '{key}' exceeds maxLength ({max_len}).")
            pattern = p_schema.get("pattern")
            if isinstance(pattern, str) and not re.search(pattern, val):
                errors.append(f"Argument '{key}' does not match required pattern '{pattern}'.")

    return errors


def _expand_env_value(val: str) -> str:
    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", lambda m: os.environ.get(m.group(1), ""), val)


def _rpc_stdio_exchange(
    command: str,
    args: tuple[str, ...],
    env: dict[str, str],
    requests: list[dict[str, Any]],
    *,
    timeout: float = 10.0,
) -> list[dict[str, Any]]:
    proc_env = os.environ.copy()
    for k, v in env.items():
        proc_env[k] = _expand_env_value(v)

    proc = subprocess.Popen(
        [command, *args],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=proc_env,
    )
    payload = "".join(json.dumps(req) + "\n" for req in requests)
    try:
        stdout_text, stderr_text = proc.communicate(input=payload, timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise TimeoutError(f"MCP server timed out after {timeout}s")

    responses: list[dict[str, Any]] = []
    for line in stdout_text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            responses.append(parsed)

    if not responses and stderr_text.strip():
        raise RuntimeError(stderr_text.strip().splitlines()[-1])
    return responses


def inspect_mcp_server(server: ServerSpec, *, timeout: float = 10.0) -> tuple[list[ToolSpec], str | None]:
    """Connect to a configured stdio or HTTP MCP server and query live `tools/list`."""
    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "ctxguard", "version": "0.1.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    ]

    responses: list[dict[str, Any]] = []
    try:
        if server.command:
            responses = _rpc_stdio_exchange(
                server.command,
                server.args,
                server.env,
                requests,
                timeout=timeout,
            )
        elif server.url:
            headers = {"Content-Type": "application/json", "Accept": "application/json"}
            for k, v in server.headers.items():
                headers[k] = _expand_env_value(v)
            for req_payload in requests:
                req = Request(
                    server.url,
                    data=json.dumps(req_payload).encode("utf-8"),
                    headers=headers,
                    method="POST",
                )
                with urlopen(req, timeout=timeout) as resp:
                    body = resp.read().decode("utf-8", errors="replace").strip()
                    if body:
                        parsed = json.loads(body)
                        if isinstance(parsed, dict):
                            responses.append(parsed)
        else:
            return [], f"Server '{server.name}' has neither command nor url."
    except (OSError, TimeoutError, URLError, RuntimeError, json.JSONDecodeError) as exc:
        return [], f"Failed inspecting server '{server.name}': {exc}"

    tools_msg = next((r for r in responses if r.get("id") == 2), None)
    if not tools_msg:
        return [], f"Server '{server.name}' did not return a `tools/list` response."
    if "error" in tools_msg:
        return [], f"Server '{server.name}' returned RPC error: {tools_msg['error']}"

    raw_tools = (tools_msg.get("result") or {}).get("tools") or []
    tools: list[ToolSpec] = []
    for item in raw_tools:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        schema = item.get("inputSchema") or item.get("input_schema") or {}
        tools.append(
            ToolSpec(
                name=str(item["name"]),
                description=str(item.get("description") or ""),
                input_schema=schema if isinstance(schema, dict) else {},
                source_file=server.source_file,
                server_name=server.name,
                format_kind="mcp",
                line=server.line,
            )
        )
    return tools, None


class ProgressiveMCPServer:
    """Minimal JSON-RPC 2.0 stdio MCP server exposing ctx_search_tools and ctx_call_tool."""

    def __init__(self, catalog: dict[str, Any]) -> None:
        self.catalog = catalog
        self.tools_by_name: dict[str, dict[str, Any]] = {}
        for entry in catalog.get("lazy_catalog") or []:
            if isinstance(entry, dict) and entry.get("name"):
                self.tools_by_name[str(entry["name"])] = entry

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        # Notifications have no id and expect no reply.
        if req_id is None:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "ctxguard-progressive", "version": "0.1.0"},
                },
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.catalog.get("active_meta_tools") or []},
            }

        if method == "tools/call":
            tool_name = params.get("tool_name") or params.get("name")
            arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}

            if tool_name == "ctx_search_tools":
                query = str(arguments.get("query") or "")
                raw_limit = arguments.get("limit", 5)
                limit = raw_limit if isinstance(raw_limit, int) else 5
                matches = search_catalog(self.catalog, query, limit=limit)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"matches": matches}, indent=2)}]
                    },
                }

            if tool_name == "ctx_call_tool":
                target_name = str(arguments.get("tool_name") or "")
                target_args = arguments.get("arguments")
                entry = self.tools_by_name.get(target_name)
                if not entry:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "isError": True,
                            "content": [{"type": "text", "text": f"Unknown tool '{target_name}'."}],
                        },
                    }
                schema = entry.get("inputSchema") if isinstance(entry.get("inputSchema"), dict) else {}
                errors = validate_tool_arguments(schema, target_args)
                if errors:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "isError": True,
                            "content": [{"type": "text", "text": "Validation failed: " + "; ".join(errors)}],
                        },
                    }
                payload = {
                    "status": "validated",
                    "tool_name": target_name,
                    "server": entry.get("server"),
                    "arguments": target_args,
                }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}]},
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(self, in_stream: TextIO | None = None, out_stream: TextIO | None = None) -> None:
        reader = in_stream or sys.stdin
        writer = out_stream or sys.stdout
        for raw_line in reader:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
                writer.write(json.dumps(err) + "\n")
                writer.flush()
                continue
            if not isinstance(msg, dict):
                continue
            reply = self.handle_message(msg)
            if reply is not None:
                writer.write(json.dumps(reply) + "\n")
                writer.flush()
