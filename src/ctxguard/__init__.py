"""ctxguard — Audit, compact, and lockfile-pin AI agent tool schemas and MCP configs."""

from .bloat import analyze_bloat
from .compact import build_progressive_catalog, compact_tools
from .lockfile import build_lockfile_data, verify_lockfile, write_lockfile
from .models import AuditReport, Capability, Finding, ParsedBundle, ServerSpec, Severity, ToolSpec
from .parsers import parse_target
from .security import run_security_checks
from .tokens import estimate_tokens, simulate_loop_costs

__all__ = [
    "AuditReport",
    "Capability",
    "Finding",
    "ParsedBundle",
    "ServerSpec",
    "Severity",
    "ToolSpec",
    "analyze_bloat",
    "build_lockfile_data",
    "build_progressive_catalog",
    "compact_tools",
    "estimate_tokens",
    "parse_target",
    "run_security_checks",
    "simulate_loop_costs",
    "verify_lockfile",
    "write_lockfile",
]
__version__ = "0.1.0"
