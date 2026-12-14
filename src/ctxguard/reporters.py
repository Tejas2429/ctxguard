"""Output formatters: Terminal, JSON, Markdown PR summary, and SARIF 2.1.0."""

from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
from typing import Any

from .models import AuditReport, Finding, Severity

_ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "bright_red": "\033[91m",
    "yellow": "\033[33m",
    "cyan": "\033[36m",
    "green": "\033[32m",
    "magenta": "\033[35m",
}


def _c(text: str, style: str, use_color: bool) -> str:
    if not use_color or style not in _ANSI:
        return text
    return f"{_ANSI[style]}{text}{_ANSI['reset']}"


def _sev_badge(sev: Severity, use_color: bool) -> str:
    label = f"[{sev.value.upper():8s}]"
    color_map = {
        Severity.CRITICAL: "bright_red",
        Severity.HIGH: "red",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "cyan",
        Severity.INFO: "dim",
    }
    return _c(label, color_map[sev], use_color)


def _bar(pct: float, width: int = 24) -> str:
    clamped = max(0.0, min(100.0, pct))
    filled = int(round((clamped / 100.0) * width))
    return "#" * filled + "-" * (width - filled)


def render_terminal(report: AuditReport, *, color: bool = True, top_n: int = 8) -> str:
    """Render a human-friendly terminal audit report."""
    lines: list[str] = []
    lines.append(_c("ctxguard — AI Agent Context, MCP & Security Audit", "bold", color))
    lines.append(
        f"Target: {report.target} | Files: {len(report.scanned_files)} | "
        f"Servers: {report.servers_count} | Tools: {report.tools_count} | "
        f"Instructions: {report.instructions_count}"
    )
    lines.append("")

    # Context Budget Summary
    lines.append(_c("1. Context Budget Breakdown", "cyan", color))
    lines.append(
        f"  Tool schemas : {report.total_tool_tokens:,} tokens\n"
        f"  Instructions : {report.total_instruction_tokens:,} tokens\n"
        f"  Total / turn : {_c(f'{report.total_context_tokens:,} tokens', 'bold', color)}"
    )

    if report.cost_projections:
        lines.append("")
        lines.append(_c(f"2. Multi-Turn Overhead Projection ({report.cost_projections[0].turns} turns)", "cyan", color))
        lines.append("  Model              Window%     Visual                   Total Tokens    Est. Cost   Cached")
        for proj in report.cost_projections:
            lines.append(
                f"  {proj.model:<18s} {proj.overhead_pct_of_window:>5.2f}%  "
                f"[{_bar(proj.overhead_pct_of_window * 2)}]  "
                f"{proj.total_overhead_tokens:>10,}     ${proj.projected_overhead_usd:>7.4f}  ${proj.cached_overhead_usd:>6.4f}"
            )

    if report.tool_stats:
        lines.append("")
        lines.append(_c(f"3. Top Token-Heavy Tools (top {min(top_n, len(report.tool_stats))})", "cyan", color))
        lines.append("  Tool                           Total   Desc   Schema  Capabilities")
        for stat in report.tool_stats[:top_n]:
            label = f"{stat.server_name}:{stat.name}" if stat.server_name else stat.name
            if len(label) > 29:
                label = label[:26] + "..."
            caps = ",".join(c.value for c in stat.capabilities) or "-"
            lines.append(
                f"  {label:<30s} {stat.total_tokens:>5}  {stat.description_tokens:>5}  "
                f"{stat.schema_tokens:>6}  {caps}"
            )

    lines.append("")
    counts = report.count_by_severity()
    summary_line = ", ".join(f"{k}={v}" for k, v in counts.items() if v > 0) or "none"
    sup_note = f", suppressed={report.suppressed_count}" if report.suppressed_count else ""
    lines.append(_c(f"4. Findings ({len(report.findings)} total: {summary_line}{sup_note})", "cyan", color))

    if not report.findings:
        lines.append(_c("  PASS: No security, supply-chain, or bloat findings detected.", "green", color))
    else:
        ordered = sorted(report.findings, key=lambda f: f.severity.rank, reverse=True)
        for finding in ordered:
            loc = f"{finding.source_file}:{finding.line}" if finding.line > 1 else finding.source_file
            lines.append(f"  {_sev_badge(finding.severity, color)} {finding.rule_id} — {finding.title}")
            lines.append(f"             Subject : {finding.subject} ({loc})")
            lines.append(f"             Detail  : {finding.message}")
            lines.append(f"             Fix     : {finding.remediation}")

    if report.parse_errors:
        lines.append("")
        lines.append(_c("Parse Warnings:", "yellow", color))
        for err in report.parse_errors:
            lines.append(f"  - {err}")

    return "\n".join(lines)


def render_json(report: AuditReport) -> str:
    """Render AuditReport as formatted JSON."""
    payload: dict[str, Any] = {
        "target": report.target,
        "summary": {
            "scanned_files": len(report.scanned_files),
            "servers_count": report.servers_count,
            "tools_count": report.tools_count,
            "instructions_count": report.instructions_count,
            "total_tool_tokens": report.total_tool_tokens,
            "total_instruction_tokens": report.total_instruction_tokens,
            "total_context_tokens": report.total_context_tokens,
            "findings_by_severity": report.count_by_severity(),
            "suppressed_count": report.suppressed_count,
        },
        "scanned_files": report.scanned_files,
        "cost_projections": [asdict(p) for p in report.cost_projections],
        "tool_stats": [
            {
                **asdict(s),
                "capabilities": [c.value for c in s.capabilities],
            }
            for s in report.tool_stats
        ],
        "instruction_tokens": report.instruction_tokens,
        "file_tokens": report.file_tokens,
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "category": f.category,
                "title": f.title,
                "message": f.message,
                "source_file": f.source_file,
                "line": f.line,
                "subject": f.subject,
                "remediation": f.remediation,
                "metadata": f.metadata,
            }
            for f in sorted(report.findings, key=lambda x: x.severity.rank, reverse=True)
        ],
        "parse_errors": report.parse_errors,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_markdown(report: AuditReport) -> str:
    """Render AuditReport as a GitHub PR comment friendly Markdown summary."""
    counts = report.count_by_severity()
    lines = [
        "## `ctxguard` Audit Report",
        "",
        f"- **Target:** `{report.target}`",
        f"- **Scanned:** {len(report.scanned_files)} files | {report.servers_count} MCP servers | {report.tools_count} tools | {report.instructions_count} instruction docs",
        f"- **Context Overhead:** **{report.total_context_tokens:,} tokens/turn** ({report.total_tool_tokens:,} tools + {report.total_instruction_tokens:,} instructions)",
        f"- **Findings:** critical={counts['critical']}, high={counts['high']}, medium={counts['medium']}, low={counts['low']}",
        "",
    ]

    if report.findings:
        lines.extend(
            [
                "| Severity | Rule | Subject | Issue |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for f in sorted(report.findings, key=lambda x: x.severity.rank, reverse=True):
            msg = f.message.replace("|", "\\|")
            subj = f.subject.replace("|", "\\|")
            lines.append(f"| **{f.severity.value.upper()}** | `{f.rule_id}` | `{subj}` | {msg} |")
    else:
        lines.append("No security, supply-chain, or context-bloat issues detected.")

    return "\n".join(lines)


def render_sarif(report: AuditReport) -> str:
    """Render findings as SARIF 2.1.0 JSON for GitHub Code Scanning."""
    rules_by_id: dict[str, Finding] = {}
    for f in report.findings:
        rules_by_id.setdefault(f.rule_id, f)

    rules_payload = [
        {
            "id": rule_id,
            "name": f.title,
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.remediation},
            "defaultConfiguration": {"level": f.severity.sarif_level},
            "properties": {"category": f.category, "severity": f.severity.value},
        }
        for rule_id, f in sorted(rules_by_id.items())
    ]

    results_payload = []
    for f in report.findings:
        norm_uri = f.source_file.replace("\\", "/")
        fp_src = f"{f.rule_id}|{norm_uri}|{f.subject}|{max(1, f.line)}".encode("utf-8")
        fingerprint = hashlib.sha256(fp_src).hexdigest()[:16]
        results_payload.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {"text": f"{f.message} Fix: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": norm_uri},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": fingerprint},
                "properties": {"subject": f.subject, "severity": f.severity.value},
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ctxguard",
                        "version": "0.3.0",
                        "informationUri": "https://github.com/Tejas2429/ctxguard",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)
