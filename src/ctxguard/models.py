"""Core data models for ctxguard analysis, compaction, and lockfiles."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity ordered from most to least urgent."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }[self]

    @property
    def sarif_level(self) -> str:
        return {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }[self]


class Capability(str, Enum):
    """Inferred runtime capability / blast-radius category."""

    READ = "read"
    WRITE = "write"
    EXEC = "exec"
    NET = "net"
    CREDENTIAL = "credential"
    DB = "db"


@dataclass(frozen=True)
class ToolSpec:
    """Normalized representation of an agent tool / function schema."""

    name: str
    description: str
    input_schema: dict[str, Any]
    source_file: str
    server_name: str | None = None
    format_kind: str = "mcp"
    line: int = 1
    output_schema: dict[str, Any] = field(default_factory=dict)
    annotations: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ServerSpec:
    """Normalized representation of an MCP server declaration."""

    name: str
    transport: str
    source_file: str
    command: str | None = None
    args: tuple[str, ...] = ()
    url: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    line: int = 1


@dataclass(frozen=True)
class InstructionSpec:
    """Normalized representation of an agent instruction/context markdown file."""

    path: str
    kind: str
    content: str
    line: int = 1


@dataclass
class ParsedBundle:
    """All artifacts discovered across one or more target paths."""

    tools: list[ToolSpec] = field(default_factory=list)
    servers: list[ServerSpec] = field(default_factory=list)
    instructions: list[InstructionSpec] = field(default_factory=list)
    scanned_files: list[str] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Finding:
    """A single security, supply-chain, or context-budget finding."""

    rule_id: str
    severity: Severity
    category: str
    title: str
    message: str
    source_file: str
    subject: str
    remediation: str
    line: int = 1
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ToolTokenStats:
    """Token breakdown for a single tool schema."""

    name: str
    server_name: str | None
    source_file: str
    name_tokens: int
    description_tokens: int
    schema_tokens: int
    total_tokens: int
    capabilities: tuple[Capability, ...] = ()


@dataclass(frozen=True)
class LoopCostProjection:
    """Projected multi-turn token cost for a reference model."""

    model: str
    context_window: int
    input_usd_per_1m: float
    turns: int
    overhead_pct_of_window: float
    total_overhead_tokens: int
    projected_overhead_usd: float
    cached_overhead_usd: float = 0.0


@dataclass
class AuditReport:
    """Complete ctxguard audit output."""

    target: str
    scanned_files: list[str]
    servers_count: int
    tools_count: int
    instructions_count: int
    total_tool_tokens: int
    total_instruction_tokens: int
    total_context_tokens: int
    tool_stats: list[ToolTokenStats]
    instruction_tokens: dict[str, int]
    cost_projections: list[LoopCostProjection]
    findings: list[Finding]
    parse_errors: list[str] = field(default_factory=list)
    suppressed_count: int = 0
    file_tokens: dict[str, int] = field(default_factory=dict)

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: f.severity.rank).severity

    def count_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts
