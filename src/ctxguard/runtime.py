"""Progressive-disclosure runtime (synonym search, validation, zero-trust stdio proxy) and live MCP inspection."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, TextIO
from urllib.error import URLError
from urllib.request import Request, urlopen

from .models import ServerSpec, ToolSpec
from .security import strip_deceptive_unicode

_QUERY_WORD_RE = re.compile(r"[a-z0-9]+")
_INJECTION_TAG_BLOCK_RE = re.compile(
    r"<\s*(important|system|instructions?|secret|override)\s*>[\s\S]*?<\s*/\s*\1\s*>",
    re.IGNORECASE,
)

_SYNONYM_GROUPS: tuple[frozenset[str], ...] = (
    frozenset({"db", "database", "sql", "postgres", "mysql", "sqlite", "bigquery", "query", "table", "warehouse"}),
    frozenset({"file", "files", "fs", "filesystem", "disk", "path", "read", "write", "directory", "folder"}),
    frozenset({"net", "network", "http", "https", "fetch", "curl", "request", "web", "url", "webhook", "api"}),
    frozenset({"mail", "email", "smtp", "inbox", "message", "notify", "notification"}),
    frozenset({"exec", "execute", "shell", "bash", "cmd", "command", "terminal", "subprocess", "run"}),
    frozenset({"git", "repo", "repository", "commit", "branch", "diff", "pr", "issue", "github"}),
    frozenset({"auth", "credential", "secret", "token", "key", "password", "vault", "oauth"}),
)


def _expand_query_tokens(tokens: set[str]) -> set[str]:
    expanded = set(tokens)
    for tok in tokens:
        for group in _SYNONYM_GROUPS:
            if tok in group:
                expanded.update(group)
    return expanded


def search_catalog(
    catalog: dict[str, Any],
    query: str,
    *,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Rank and return lazy_catalog tool entries matching a keyword, synonym, or capability query."""
    entries = catalog.get("lazy_catalog")
    if not isinstance(entries, list):
        return []

    q_lower = query.strip().lower()
    q_tokens = set(_QUERY_WORD_RE.findall(q_lower))
    synonym_tokens = _expand_query_tokens(q_tokens) - q_tokens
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
        direct_overlap = len(q_tokens & corpus_tokens)
        synonym_overlap = len(synonym_tokens & corpus_tokens)
        score += direct_overlap * 10.0 + synonym_overlap * 4.0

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


def sanitize_tool_output(text: str, *, max_chars: int = 12_000) -> tuple[str, list[str]]:
    """Strip deceptive Unicode and injection blocks from tool output and prune oversized payloads."""
    warnings: list[str] = []
    cleaned = strip_deceptive_unicode(text)
    if cleaned != text:
        warnings.append("stripped_deceptive_unicode")

    redacted, count = _INJECTION_TAG_BLOCK_RE.subn("[REDACTED_DIRECTIVE_TAG]", cleaned)
    if count:
        cleaned = redacted
        warnings.append("redacted_injection_tag")

    if max_chars > 0 and len(cleaned) > max_chars:
        omitted = len(cleaned) - max_chars
        cleaned = cleaned[:max_chars] + f"\n...[TRUNCATED {omitted} chars by ctxguard gateway]"
        warnings.append("truncated_output")

    return cleaned, warnings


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


def _rpc_http_exchange(
    server: ServerSpec,
    requests: list[dict[str, Any]],
    *,
    timeout: float = 10.0,
) -> list[dict[str, Any]]:
    assert server.url is not None
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    for k, v in server.headers.items():
        headers[k] = _expand_env_value(v)
    responses: list[dict[str, Any]] = []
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
                "clientInfo": {"name": "ctxguard", "version": "0.3.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    ]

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
            responses = _rpc_http_exchange(server, requests, timeout=timeout)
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
        out_schema = item.get("outputSchema") or item.get("output_schema") or {}
        ann = item.get("annotations") or {}
        tools.append(
            ToolSpec(
                name=str(item["name"]),
                description=str(item.get("description") or ""),
                input_schema=schema if isinstance(schema, dict) else {},
                source_file=server.source_file,
                server_name=server.name,
                format_kind="mcp",
                line=server.line,
                output_schema=out_schema if isinstance(out_schema, dict) else {},
                annotations=ann if isinstance(ann, dict) else {},
            )
        )
    return tools, None


def call_mcp_tool(
    server: ServerSpec,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    timeout: float = 15.0,
) -> tuple[dict[str, Any] | None, str | None]:
    """Dispatch a single JSON-RPC `tools/call` request to a stdio or HTTP MCP server."""
    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "ctxguard-gateway", "version": "0.3.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
    ]

    try:
        if server.command:
            responses = _rpc_stdio_exchange(server.command, server.args, server.env, requests, timeout=timeout)
        elif server.url:
            responses = _rpc_http_exchange(server, requests, timeout=timeout)
        else:
            return None, f"Backend server '{server.name}' has neither command nor url."
    except (OSError, TimeoutError, URLError, RuntimeError, json.JSONDecodeError) as exc:
        return None, f"Backend dispatch failed for '{server.name}:{tool_name}': {exc}"

    call_msg = next((r for r in responses if r.get("id") == 2), None)
    if not call_msg:
        return None, f"Backend server '{server.name}' did not respond to `tools/call`."
    if "error" in call_msg:
        return None, f"Backend RPC error: {call_msg['error']}"
    result = call_msg.get("result")
    return (result if isinstance(result, dict) else {"content": [{"type": "text", "text": str(result)}]}), None


def _canonical_schema_sha256(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class ProgressiveMCPServer:
    """Zero-trust JSON-RPC 2.0 stdio MCP gateway exposing ctx_search_tools and ctx_call_tool."""

    def __init__(
        self,
        catalog: dict[str, Any],
        *,
        backends: dict[str, ServerSpec] | None = None,
        execute: bool = False,
        lockfile: str | Path | None = None,
        max_response_chars: int = 12_000,
        timeout: float = 15.0,
    ) -> None:
        self.catalog = catalog
        self.backends = backends or {}
        self.execute = execute
        self.max_response_chars = max_response_chars
        self.timeout = timeout
        self.pinned_tools: dict[str, dict[str, Any]] | None = None
        self.lockfile_error: str | None = None

        if lockfile is not None:
            lock_path = Path(lockfile)
            if not lock_path.is_file():
                self.lockfile_error = f"Lockfile not found at '{lock_path}'."
                self.pinned_tools = {}
            else:
                try:
                    data = json.loads(lock_path.read_text(encoding="utf-8"))
                    self.pinned_tools = data.get("tools") or {}
                except (OSError, json.JSONDecodeError) as exc:
                    self.lockfile_error = f"Unreadable lockfile '{lock_path}': {exc}"
                    self.pinned_tools = {}

        self.tools_by_name: dict[str, dict[str, Any]] = {}
        for entry in catalog.get("lazy_catalog") or []:
            if isinstance(entry, dict) and entry.get("name"):
                self.tools_by_name[str(entry["name"])] = entry

    def _check_lockfile_entry(self, tool_name: str, entry: dict[str, Any]) -> str | None:
        if self.pinned_tools is None:
            return None
        if self.lockfile_error:
            return self.lockfile_error
        server = entry.get("server")
        candidates = [f"{server}::{tool_name}"] if server else []
        candidates.extend(k for k in self.pinned_tools if k.endswith(f"::{tool_name}"))
        matched = next((self.pinned_tools[k] for k in candidates if k in self.pinned_tools), None)
        if not matched:
            return f"Tool '{tool_name}' is not pinned in lockfile (fail-closed policy)."
        schema_hash = _canonical_schema_sha256(entry.get("inputSchema") or {})
        if matched.get("schema_sha256") != schema_hash:
            return f"Tool '{tool_name}' schema hash mismatches lockfile (potential rug pull)."
        return None

    def _sanitize_rpc_result(self, result: dict[str, Any]) -> dict[str, Any]:
        content = result.get("content")
        if not isinstance(content, list):
            return result
        all_warnings: list[str] = []
        sanitized_items: list[Any] = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                clean_text, warnings = sanitize_tool_output(item["text"], max_chars=self.max_response_chars)
                all_warnings.extend(warnings)
                sanitized_items.append({**item, "text": clean_text})
            else:
                sanitized_items.append(item)
        out = {**result, "content": sanitized_items}
        if all_warnings:
            meta = dict(out.get("_meta") or {})
            meta["ctxguard_sanitized"] = sorted(set(all_warnings))
            out["_meta"] = meta
        return out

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
                    "serverInfo": {"name": "ctxguard-progressive", "version": "0.3.0"},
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

                lock_err = self._check_lockfile_entry(target_name, entry)
                if lock_err:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "isError": True,
                            "content": [{"type": "text", "text": f"Blocked by ctxguard policy: {lock_err}"}],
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

                srv_name = entry.get("server")
                if self.execute and isinstance(srv_name, str) and srv_name in self.backends:
                    backend_res, err = call_mcp_tool(
                        self.backends[srv_name],
                        target_name,
                        target_args if isinstance(target_args, dict) else {},
                        timeout=self.timeout,
                    )
                    if err:
                        return {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "isError": True,
                                "content": [{"type": "text", "text": err}],
                            },
                        }
                    assert backend_res is not None
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": self._sanitize_rpc_result(backend_res),
                    }

                payload = {
                    "status": "validated",
                    "tool_name": target_name,
                    "server": srv_name,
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
