"""ctxguard — Audit, compact, sanitize, and lockfile-pin AI agent tool schemas and MCP configs."""

from .bloat import analyze_bloat
from .compact import build_progressive_catalog, compact_tools, sanitize_tools
from .config import GuardConfig, SuppressionRule, filter_findings, load_config
from .lockfile import build_lockfile_data, verify_lockfile, write_lockfile
from .models import AuditReport, Capability, Finding, ParsedBundle, ServerSpec, Severity, ToolSpec
from .parsers import parse_target
from .runtime import (
    ProgressiveMCPServer,
    call_mcp_tool,
    inspect_mcp_server,
    sanitize_tool_output,
    search_catalog,
    validate_tool_arguments,
)
from .security import run_security_checks, strip_deceptive_unicode
from .tokens import estimate_tokens, simulate_loop_costs

__all__ = [
    "AuditReport",
    "Capability",
    "Finding",
    "GuardConfig",
    "ParsedBundle",
    "ProgressiveMCPServer",
    "ServerSpec",
    "Severity",
    "SuppressionRule",
    "ToolSpec",
    "analyze_bloat",
    "build_lockfile_data",
    "build_progressive_catalog",
    "call_mcp_tool",
    "compact_tools",
    "estimate_tokens",
    "filter_findings",
    "inspect_mcp_server",
    "load_config",
    "parse_target",
    "run_security_checks",
    "sanitize_tool_output",
    "sanitize_tools",
    "search_catalog",
    "simulate_loop_costs",
    "strip_deceptive_unicode",
    "validate_tool_arguments",
    "verify_lockfile",
    "write_lockfile",
]
__version__ = "0.3.0"
