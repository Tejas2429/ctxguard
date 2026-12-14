"""Cryptographic SHA-256 lockfile generation and rug-pull verification for MCP, tools & instructions."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any

from .models import Finding, InstructionSpec, ParsedBundle, ServerSpec, Severity, ToolSpec


def _canonical_hash(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _server_key(server: ServerSpec) -> str:
    return f"{Path(server.source_file).name}::{server.name}"


def _tool_key(tool: ToolSpec) -> str:
    prefix = tool.server_name or Path(tool.source_file).name
    return f"{prefix}::{tool.name}"


def _instruction_key(instr: InstructionSpec) -> str:
    return Path(instr.path).name


def _unique_key(base_key: str, existing: dict[str, Any]) -> str:
    if base_key not in existing:
        return base_key
    idx = 2
    while f"{base_key}#{idx}" in existing:
        idx += 1
    return f"{base_key}#{idx}"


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
    out_hash = _canonical_hash(tool.output_schema) if tool.output_schema else None
    ann_hash = _canonical_hash(tool.annotations) if tool.annotations else None
    combined_payload: dict[str, Any] = {
        "name": tool.name,
        "server": tool.server_name,
        "description_sha256": desc_hash,
        "schema_sha256": schema_hash,
    }
    if out_hash:
        combined_payload["output_schema_sha256"] = out_hash
    if ann_hash:
        combined_payload["annotations_sha256"] = ann_hash
    combined = _canonical_hash(combined_payload)
    pin: dict[str, Any] = {
        "name": tool.name,
        "server": tool.server_name,
        "source_file": tool.source_file,
        "description_sha256": desc_hash,
        "schema_sha256": schema_hash,
        "sha256": combined,
    }
    if out_hash:
        pin["output_schema_sha256"] = out_hash
    if ann_hash:
        pin["annotations_sha256"] = ann_hash
    return pin


def _instruction_pin(instr: InstructionSpec) -> dict[str, Any]:
    content_hash = hashlib.sha256(instr.content.encode("utf-8")).hexdigest()
    return {
        "kind": instr.kind,
        "path": instr.path,
        "sha256": content_hash,
    }


def build_lockfile_data(bundle: ParsedBundle) -> dict[str, Any]:
    """Create a deterministic SHA-256 lockfile dictionary for servers, tools, and instructions."""
    servers_map: dict[str, dict[str, Any]] = {}
    for srv in sorted(bundle.servers, key=lambda s: (_server_key(s), s.source_file)):
        key = _unique_key(_server_key(srv), servers_map)
        servers_map[key] = _server_pin(srv)

    tools_map: dict[str, dict[str, Any]] = {}
    for tool in sorted(bundle.tools, key=lambda t: (_tool_key(t), t.source_file)):
        key = _unique_key(_tool_key(tool), tools_map)
        tools_map[key] = _tool_pin(tool)

    instructions_map: dict[str, dict[str, Any]] = {}
    for instr in sorted(bundle.instructions, key=lambda i: (_instruction_key(i), i.path)):
        key = _unique_key(_instruction_key(instr), instructions_map)
        instructions_map[key] = _instruction_pin(instr)

    return {
        "lockfile_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "servers": servers_map,
        "tools": tools_map,
        "instructions": instructions_map,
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
    has_pinned_instructions = "instructions" in pinned
    pinned_instructions = pinned.get("instructions") or {}

    current_servers: dict[str, tuple[ServerSpec, dict[str, Any]]] = {}
    for srv in sorted(bundle.servers, key=lambda s: (_server_key(s), s.source_file)):
        key = _unique_key(_server_key(srv), current_servers)
        current_servers[key] = (srv, _server_pin(srv))

    current_tools: dict[str, tuple[ToolSpec, dict[str, Any]]] = {}
    for tool in sorted(bundle.tools, key=lambda t: (_tool_key(t), t.source_file)):
        key = _unique_key(_tool_key(tool), current_tools)
        current_tools[key] = (tool, _tool_pin(tool))

    current_instructions: dict[str, tuple[InstructionSpec, dict[str, Any]]] = {}
    for instr in sorted(bundle.instructions, key=lambda i: (_instruction_key(i), i.path)):
        key = _unique_key(_instruction_key(instr), current_instructions)
        current_instructions[key] = (instr, _instruction_pin(instr))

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
                    line=srv.line,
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
                    line=srv.line,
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
                    line=tool.line,
                )
            )
            continue

        old_pin = pinned_tools[key]
        desc_changed = old_pin.get("description_sha256") != cur_pin["description_sha256"]
        schema_changed = old_pin.get("schema_sha256") != cur_pin["schema_sha256"]
        out_changed = old_pin.get("output_schema_sha256") != cur_pin.get("output_schema_sha256")
        ann_changed = old_pin.get("annotations_sha256") != cur_pin.get("annotations_sha256")
        if desc_changed or schema_changed or out_changed or ann_changed:
            changed_parts = []
            if desc_changed:
                changed_parts.append("description")
            if schema_changed:
                changed_parts.append("inputSchema")
            if out_changed:
                changed_parts.append("outputSchema")
            if ann_changed:
                changed_parts.append("annotations")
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
                    line=tool.line,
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

    # Instruction file drift checks (if lockfile includes instructions)
    if has_pinned_instructions:
        for key, (instr, cur_pin) in current_instructions.items():
            if key not in pinned_instructions:
                findings.append(
                    Finding(
                        rule_id="CG-LOCK-001",
                        severity=Severity.MEDIUM,
                        category="lockfile",
                        title="Unpinned instruction file added",
                        message=f"Instruction file '{key}' is not pinned in '{path}'.",
                        source_file=instr.path,
                        subject=key,
                        remediation="Review the instruction file for prompt injections and update lockfile with `ctxguard lock`.",
                    )
                )
            elif pinned_instructions[key].get("sha256") != cur_pin["sha256"]:
                findings.append(
                    Finding(
                        rule_id="CG-LOCK-005",
                        severity=Severity.HIGH,
                        category="lockfile",
                        title="Pinned instruction file modified since lock",
                        message=f"Instruction file '{key}' changed its content hash relative to lockfile.",
                        source_file=instr.path,
                        subject=key,
                        remediation="Inspect the diff for untrusted prompt changes before re-locking.",
                    )
                )

        for key in pinned_instructions:
            if key not in current_instructions:
                findings.append(
                    Finding(
                        rule_id="CG-LOCK-003",
                        severity=Severity.LOW,
                        category="lockfile",
                        title="Pinned instruction file removed",
                        message=f"Pinned instruction file '{key}' is no longer present in target.",
                        source_file=str(path),
                        subject=key,
                        remediation="Update the lockfile with `ctxguard lock` if removal was intentional.",
                    )
                )

    return findings
