"""Cryptographic SHA-256 lockfile generation and rug-pull verification for MCP & tools."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any

from .models import Finding, ParsedBundle, ServerSpec, Severity, ToolSpec


def _canonical_hash(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _server_key(server: ServerSpec) -> str:
    return f"{Path(server.source_file).name}::{server.name}"


def _tool_key(tool: ToolSpec) -> str:
    prefix = tool.server_name or Path(tool.source_file).name
    return f"{prefix}::{tool.name}"


def _server_pin(server: ServerSpec) -> dict[str, Any]:
    normalized = {
        "name": server.name,
        "transport": server.transport,
        "command": server.command,
        "args": list(server.args),
        "url": server.url,
        "env_keys": sorted(server.env.keys()),
        "header_keys": sorted(server.headers.keys()),
    }
    return {
        "transport": server.transport,
        "command": server.command,
        "args": list(server.args),
        "url": server.url,
        "sha256": _canonical_hash(normalized),
    }


def _tool_pin(tool: ToolSpec) -> dict[str, Any]:
    desc_hash = hashlib.sha256(tool.description.encode("utf-8")).hexdigest()
    schema_hash = _canonical_hash(tool.input_schema)
    combined = _canonical_hash(
        {
            "name": tool.name,
            "server": tool.server_name,
            "description_sha256": desc_hash,
            "schema_sha256": schema_hash,
        }
    )
    return {
        "name": tool.name,
        "server": tool.server_name,
        "source_file": tool.source_file,
        "description_sha256": desc_hash,
        "schema_sha256": schema_hash,
        "sha256": combined,
    }


def build_lockfile_data(bundle: ParsedBundle) -> dict[str, Any]:
    """Create a deterministic SHA-256 lockfile dictionary for servers and tools."""
    servers_map: dict[str, dict[str, Any]] = {}
    for srv in sorted(bundle.servers, key=_server_key):
        servers_map[_server_key(srv)] = _server_pin(srv)

    tools_map: dict[str, dict[str, Any]] = {}
    for tool in sorted(bundle.tools, key=_tool_key):
        tools_map[_tool_key(tool)] = _tool_pin(tool)

    return {
        "lockfile_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "servers": servers_map,
        "tools": tools_map,
    }


def write_lockfile(bundle: ParsedBundle, lock_path: str | Path) -> dict[str, Any]:
    """Build and write lockfile JSON to disk."""
    data = build_lockfile_data(bundle)
    Path(lock_path).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return data


def verify_lockfile(bundle: ParsedBundle, lock_path: str | Path) -> list[Finding]:
    """Compare current bundle against a pinned lockfile and report drift/rug pulls."""
    path = Path(lock_path)
    if not path.exists():
        return [
            Finding(
                rule_id="CG-LOCK-000",
                severity=Severity.HIGH,
                category="lockfile",
                title="Lockfile missing",
                message=f"Expected lockfile not found at '{path}'.",
                source_file=str(path),
                subject="ctxguard.lock.json",
                remediation="Run `ctxguard lock` to generate a baseline cryptographic lockfile.",
            )
        ]

    try:
        pinned = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [
            Finding(
                rule_id="CG-LOCK-000",
                severity=Severity.HIGH,
                category="lockfile",
                title="Corrupted or unreadable lockfile",
                message=f"Could not parse '{path}': {exc}",
                source_file=str(path),
                subject="ctxguard.lock.json",
                remediation="Regenerate the lockfile with `ctxguard lock` after auditing configs.",
            )
        ]

    findings: list[Finding] = []
    pinned_servers = pinned.get("servers") or {}
    pinned_tools = pinned.get("tools") or {}

    current_servers = {_server_key(s): (s, _server_pin(s)) for s in bundle.servers}
    current_tools = {_tool_key(t): (t, _tool_pin(t)) for t in bundle.tools}

    # Server drift checks
    for key, (srv, cur_pin) in current_servers.items():
        if key not in pinned_servers:
            findings.append(
                Finding(
                    rule_id="CG-LOCK-001",
                    severity=Severity.MEDIUM,
                    category="lockfile",
                    title="Unpinned MCP server added",
                    message=f"MCP server '{key}' is not recorded in '{path}'.",
                    source_file=srv.source_file,
                    subject=key,
                    remediation="Inspect the new server config and run `ctxguard lock` if approved.",
                )
            )
        elif pinned_servers[key].get("sha256") != cur_pin["sha256"]:
            findings.append(
                Finding(
                    rule_id="CG-LOCK-002",
                    severity=Severity.HIGH,
                    category="lockfile",
                    title="MCP server configuration modified since lock",
                    message=f"MCP server '{key}' command, args, or endpoint changed relative to lockfile.",
                    source_file=srv.source_file,
                    subject=key,
                    remediation="Review git diff on server arguments/URL and re-pin via `ctxguard lock` only if intentional.",
                )
            )

    for key in pinned_servers:
        if key not in current_servers:
            findings.append(
                Finding(
                    rule_id="CG-LOCK-003",
                    severity=Severity.LOW,
                    category="lockfile",
                    title="Pinned MCP server removed",
                    message=f"Pinned server '{key}' is no longer present in target.",
                    source_file=str(path),
                    subject=key,
                    remediation="Update the lockfile with `ctxguard lock` if removal was intentional.",
                )
            )

    # Tool manifest drift / rug-pull checks
    for key, (tool, cur_pin) in current_tools.items():
        if key not in pinned_tools:
            findings.append(
                Finding(
                    rule_id="CG-LOCK-001",
                    severity=Severity.MEDIUM,
                    category="lockfile",
                    title="Unpinned tool added",
                    message=f"Tool '{key}' is not pinned in '{path}'.",
                    source_file=tool.source_file,
                    subject=key,
                    remediation="Audit the tool schema/description and update lockfile with `ctxguard lock`.",
                )
            )
            continue

        old_pin = pinned_tools[key]
        desc_changed = old_pin.get("description_sha256") != cur_pin["description_sha256"]
        schema_changed = old_pin.get("schema_sha256") != cur_pin["schema_sha256"]
        if desc_changed or schema_changed:
            changed_parts = []
            if desc_changed:
                changed_parts.append("description")
            if schema_changed:
                changed_parts.append("inputSchema")
            findings.append(
                Finding(
                    rule_id="CG-LOCK-004",
                    severity=Severity.CRITICAL if desc_changed else Severity.HIGH,
                    category="lockfile",
                    title="Potential rug-pull: pinned tool modified",
                    message=f"Tool '{key}' changed its {' and '.join(changed_parts)} since lockfile generation.",
                    source_file=tool.source_file,
                    subject=key,
                    remediation="Inspect the diff for hidden prompt injections before approving and re-locking.",
                )
            )

    for key in pinned_tools:
        if key not in current_tools:
            findings.append(
                Finding(
                    rule_id="CG-LOCK-003",
                    severity=Severity.LOW,
                    category="lockfile",
                    title="Pinned tool removed",
                    message=f"Pinned tool '{key}' is missing from current manifests.",
                    source_file=str(path),
                    subject=key,
                    remediation="Refresh lockfile with `ctxguard lock` if removal was intentional.",
                )
            )

    return findings
