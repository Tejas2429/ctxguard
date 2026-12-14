"""Context bloat, attention-cliff, and tool-shadowing analyzer."""

from __future__ import annotations

import re

from .models import Finding, ParsedBundle, Severity, ToolSpec, ToolTokenStats
from .security import infer_capabilities
from .tokens import estimate_tool_tokens, estimate_tokens

_WORD_RE = re.compile(r"[a-z0-9]+")


def _tool_signature_tokens(tool: ToolSpec) -> set[str]:
    words = _WORD_RE.findall(f"{tool.name.replace('_', ' ').replace('-', ' ')} {tool.description.lower()}")
    stop = {"the", "a", "an", "to", "for", "and", "or", "of", "in", "with", "this", "tool", "used"}
    return {w for w in words if len(w) > 2 and w not in stop}


def analyze_bloat(
    bundle: ParsedBundle,
    *,
    warn_total_tokens: int = 4_000,
    high_total_tokens: int = 12_000,
    warn_single_tool_tokens: int = 500,
    warn_instruction_tokens: int = 2_500,
) -> tuple[list[ToolTokenStats], dict[str, int], list[Finding]]:
    """Compute token budgets for tools and instructions and emit bloat/shadowing findings."""
    tool_stats: list[ToolTokenStats] = []
    findings: list[Finding] = []

    for tool in bundle.tools:
        name_t, desc_t, schema_t, total_t = estimate_tool_tokens(tool)
        caps = infer_capabilities(tool)
        tool_stats.append(
            ToolTokenStats(
                name=tool.name,
                server_name=tool.server_name,
                source_file=tool.source_file,
                name_tokens=name_t,
                description_tokens=desc_t,
                schema_tokens=schema_t,
                total_tokens=total_t,
                capabilities=caps,
            )
        )
        if total_t > warn_single_tool_tokens:
            subject = f"{tool.server_name}:{tool.name}" if tool.server_name else tool.name
            findings.append(
                Finding(
                    rule_id="CG-CTX-002",
                    severity=Severity.MEDIUM,
                    category="context-bloat",
                    title="Oversized tool schema/description",
                    message=f"Tool '{subject}' consumes ~{total_t} tokens (desc={desc_t}, schema={schema_t}).",
                    source_file=tool.source_file,
                    subject=subject,
                    remediation="Run `ctxguard compact` to trim verbose prose/examples or move detailed guidance into lazy-loaded resources.",
                    line=tool.line,
                )
            )

    instruction_tokens: dict[str, int] = {}
    for instr in bundle.instructions:
        tok = estimate_tokens(instr.content)
        instruction_tokens[instr.path] = tok
        if tok > warn_instruction_tokens:
            findings.append(
                Finding(
                    rule_id="CG-CTX-004",
                    severity=Severity.MEDIUM,
                    category="context-bloat",
                    title="Bloated always-loaded instruction file",
                    message=f"Instruction file '{instr.path}' consumes ~{tok} tokens on every session start.",
                    source_file=instr.path,
                    subject=instr.path,
                    remediation="Split task-specific workflows out of always-loaded instructions into on-demand skills.",
                    line=instr.line,
                )
            )

    total_tool_tokens = sum(s.total_tokens for s in tool_stats)
    total_instr_tokens = sum(instruction_tokens.values())
    total_context_tokens = total_tool_tokens + total_instr_tokens

    per_file_tools: dict[str, int] = {}
    for stat in tool_stats:
        per_file_tools[stat.source_file] = per_file_tools.get(stat.source_file, 0) + stat.total_tokens

    # If multiple standalone tool manifests exist, evaluate budget against the heaviest profile + instructions
    # so separate agent configs in one repo don't trigger false combined-budget alerts.
    effective_context_tokens = (
        max(per_file_tools.values(), default=0) + total_instr_tokens
        if len(per_file_tools) > 1
        else total_context_tokens
    )
    budget_source = (
        max(per_file_tools, key=lambda k: per_file_tools[k])
        if len(per_file_tools) > 1
        else (bundle.scanned_files[0] if bundle.scanned_files else ".")
    )

    if effective_context_tokens > high_total_tokens:
        findings.append(
            Finding(
                rule_id="CG-CTX-001",
                severity=Severity.HIGH,
                category="context-bloat",
                title="Severe context-window bloat (attention cliff risk)",
                message=(
                    f"Context profile tools + instructions burn ~{effective_context_tokens:,} tokens per turn "
                    f"(threshold {high_total_tokens:,})."
                ),
                source_file=budget_source,
                subject="context-budget",
                remediation="Use `ctxguard compact --mode progressive` or prune unused MCP servers to cut per-turn overhead by 60-85%.",
            )
        )
    elif effective_context_tokens > warn_total_tokens:
        findings.append(
            Finding(
                rule_id="CG-CTX-001",
                severity=Severity.MEDIUM,
                category="context-bloat",
                title="Elevated static context overhead",
                message=(
                    f"Context profile tools + instructions consume ~{effective_context_tokens:,} tokens per turn "
                    f"(threshold {warn_total_tokens:,})."
                ),
                source_file=budget_source,
                subject="context-budget",
                remediation="Compact verbose schemas with `ctxguard compact` or enable progressive tool discovery.",
            )
        )

    # CG-CTX-003: Tool shadowing (duplicate names or high lexical overlap across tools)
    seen_names: dict[str, ToolSpec] = {}
    for tool in bundle.tools:
        key = tool.name.lower()
        if key in seen_names:
            first = seen_names[key]
            findings.append(
                Finding(
                    rule_id="CG-CTX-003",
                    severity=Severity.HIGH,
                    category="tool-shadowing",
                    title="Duplicate tool name collision (shadowing risk)",
                    message=(
                        f"Tool '{tool.name}' appears multiple times "
                        f"({first.server_name or first.source_file} vs {tool.server_name or tool.source_file})."
                    ),
                    source_file=tool.source_file,
                    subject=tool.name,
                    remediation="Namespace tool names per server (e.g., `github_search` vs `jira_search`) to prevent tool shadowing.",
                    line=tool.line,
                )
            )
        else:
            seen_names[key] = tool

    sigs = [(t, _tool_signature_tokens(t)) for t in bundle.tools]
    reported_pairs: set[tuple[int, int]] = set()
    for i in range(len(sigs)):
        t1, s1 = sigs[i]
        if len(s1) < 4:
            continue
        for j in range(i + 1, len(sigs)):
            t2, s2 = sigs[j]
            if len(s2) < 4 or t1.name.lower() == t2.name.lower():
                continue
            jaccard = len(s1 & s2) / len(s1 | s2)
            if jaccard >= 0.72 and (i, j) not in reported_pairs:
                reported_pairs.add((i, j))
                findings.append(
                    Finding(
                        rule_id="CG-CTX-003",
                        severity=Severity.LOW,
                        category="tool-shadowing",
                        title="Overlapping tool descriptions may confuse tool routing",
                        message=(
                            f"Tools '{t1.name}' and '{t2.name}' share {int(jaccard * 100)}% lexical overlap."
                        ),
                        source_file=t2.source_file,
                        subject=f"{t1.name} <> {t2.name}",
                        remediation="Clarify distinct trigger conditions or consolidate redundant tools.",
                        line=t2.line,
                    )
                )

    tool_stats.sort(key=lambda s: s.total_tokens, reverse=True)
    return tool_stats, instruction_tokens, findings
