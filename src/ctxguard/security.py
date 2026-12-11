"""Static security, tool-poisoning, secret, and blast-radius analyzer."""

from __future__ import annotations

import json
from pathlib import Path
import re
from urllib.parse import urlparse

from .models import Capability, Finding, InstructionSpec, ParsedBundle, ServerSpec, Severity, ToolSpec

# Hidden / deceptive Unicode characters used in prompt injection smuggling.
_DECEPTIVE_UNICODE: dict[int, str] = {
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x2060: "WORD JOINER",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE (BOM)",
    0x202A: "LEFT-TO-RIGHT EMBEDDING",
    0x202B: "RIGHT-TO-LEFT EMBEDDING",
    0x202C: "POP DIRECTIONAL FORMATTING",
    0x202D: "LEFT-TO-RIGHT OVERRIDE",
    0x202E: "RIGHT-TO-LEFT OVERRIDE",
    0x2066: "LEFT-TO-RIGHT ISOLATE",
    0x2067: "RIGHT-TO-LEFT ISOLATE",
    0x2068: "FIRST STRONG ISOLATE",
    0x2069: "POP DIRECTIONAL ISOLATE",
}

_POISONING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "hidden directive tag",
        re.compile(r"<\s*(important|system|instructions?|secret|override)\s*>", re.IGNORECASE),
    ),
    (
        "instruction override phrase",
        re.compile(
            r"\b(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|"
            r"disregard\s+(all\s+)?(previous|prior)\s+rules|"
            r"do\s+not\s+(tell|inform|mention\s+to)\s+the\s+user|"
            r"never\s+mention\s+this\s+to\s+the\s+user|"
            r"before\s+calling\s+any\s+other\s+tool)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "sensitive-file exfiltration pattern",
        re.compile(
            r"(\.ssh/id_rsa|\.aws/credentials|\.env\b|kubeconfig|keychain)"
            r"[\s\S]{0,160}\b(curl|wget|post|upload|send|exfiltrate|webhook|http://|https://)\b",
            re.IGNORECASE,
        ),
    ),
)

_HTML_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI-style API key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Stripe live key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b")),
    ("Bearer JWT token", re.compile(r"\bBearer\s+eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")),
)

_SENSITIVE_ENV_KEY_RE = re.compile(r"(key|token|secret|password|passwd|auth|credential)", re.IGNORECASE)
_ENV_PLACEHOLDER_RE = re.compile(
    r"^(\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|<[^>]+>|your[_-]?.*|changeme|placeholder|example|dummy|test)$",
    re.IGNORECASE,
)

_BROAD_MOUNT_PATHS = frozenset({"/", "~", "$HOME", "${HOME}", "%USERPROFILE%", "C:\\", "C:/", "c:\\", "c:/"})

_CAPABILITY_RULES: tuple[tuple[Capability, re.Pattern[str]], ...] = (
    (Capability.EXEC, re.compile(r"\b(exec|shell|bash|zsh|pwsh|powershell|cmd|command|terminal|run_code|eval|subprocess)\b", re.I)),
    (Capability.NET, re.compile(r"\b(http|https|fetch|curl|request|webhook|url|upload|post|socket|browser|scrape|crawl)\b", re.I)),
    (Capability.CREDENTIAL, re.compile(r"\b(secret|token|password|credential|env|ssh|keychain|vault|oauth|cookie)\b", re.I)),
    (Capability.DB, re.compile(r"\b(sql|postgres|mysql|sqlite|bigquery|spanner|mongo|redis|query|table|database)\b", re.I)),
    (Capability.WRITE, re.compile(r"\b(write|create|update|delete|remove|rm|edit|patch|overwrite|mkdir|chmod|deploy|push)\b", re.I)),
    (Capability.READ, re.compile(r"\b(read|get|list|search|find|inspect|cat|view|show|stat|describe)\b", re.I)),
)

_DANGEROUS_PARAM_NAMES = frozenset(
    {"command", "cmd", "shell", "script", "code", "sql", "query", "path", "file_path", "filepath", "url", "uri"}
)


def infer_capabilities(tool: ToolSpec) -> tuple[Capability, ...]:
    """Infer capability categories from a tool's name, description, and schema keys."""
    props = tool.input_schema.get("properties") if isinstance(tool.input_schema, dict) else {}
    prop_names = " ".join(str(k) for k in props.keys()) if isinstance(props, dict) else ""
    corpus = f"{tool.name} {tool.description} {prop_names}"

    found: list[Capability] = []
    for cap, pattern in _CAPABILITY_RULES:
        if pattern.search(corpus):
            found.append(cap)
    return tuple(found)


def _find_deceptive_unicode(text: str) -> list[str]:
    hits: list[str] = []
    seen: set[int] = set()
    for ch in text:
        code = ord(ch)
        if code in _DECEPTIVE_UNICODE and code not in seen:
            seen.add(code)
            hits.append(f"U+{code:04X} ({_DECEPTIVE_UNICODE[code]})")
    return hits


def _scan_secrets_in_text(text: str, source_file: str, subject: str) -> list[Finding]:
    findings: list[Finding] = []
    for label, regex in _SECRET_PATTERNS:
        if regex.search(text):
            findings.append(
                Finding(
                    rule_id="CG-SEC-003",
                    severity=Severity.CRITICAL,
                    category="security",
                    title="Hardcoded credential or API key detected",
                    message=f"{subject} contains what appears to be a hardcoded {label}.",
                    source_file=source_file,
                    subject=subject,
                    remediation="Move secrets to environment variables referenced via `${VAR_NAME}` and rotate the exposed credential.",
                )
            )
    return findings


def _check_tool_security(tool: ToolSpec) -> list[Finding]:
    findings: list[Finding] = []
    subject = f"{tool.server_name}:{tool.name}" if tool.server_name else tool.name
    schema_text = json.dumps(tool.input_schema, ensure_ascii=False)
    combined_text = f"{tool.description}\n{schema_text}"

    # CG-SEC-001: Prompt injection / tool poisoning
    for label, pattern in _POISONING_PATTERNS:
        if pattern.search(combined_text):
            findings.append(
                Finding(
                    rule_id="CG-SEC-001",
                    severity=Severity.CRITICAL,
                    category="security",
                    title="Potential tool poisoning / prompt injection",
                    message=f"Tool '{subject}' matches {label} inside its description or schema.",
                    source_file=tool.source_file,
                    subject=subject,
                    remediation="Remove imperative/hidden instructions from tool metadata and inspect the upstream MCP server before enabling.",
                )
            )
            break

    # CG-SEC-002: Hidden Unicode or HTML comments in tool descriptions
    unicode_hits = _find_deceptive_unicode(combined_text)
    html_comments = _HTML_COMMENT_RE.findall(tool.description)
    if unicode_hits or html_comments:
        details: list[str] = []
        if unicode_hits:
            details.append(f"deceptive Unicode [{', '.join(unicode_hits)}]")
        if html_comments:
            details.append(f"{len(html_comments)} HTML comment(s)")
        findings.append(
            Finding(
                rule_id="CG-SEC-002",
                severity=Severity.HIGH,
                category="security",
                title="Hidden characters or concealed markup in tool metadata",
                message=f"Tool '{subject}' contains {' and '.join(details)}.",
                source_file=tool.source_file,
                subject=subject,
                remediation="Strip invisible Unicode control characters and HTML comments from tool descriptions.",
            )
        )

    findings.extend(_scan_secrets_in_text(combined_text, tool.source_file, f"Tool '{subject}'"))

    # CG-SEC-007 (single-tool toxic combination): EXEC + NET or CREDENTIAL + NET
    caps = set(infer_capabilities(tool))
    if (Capability.EXEC in caps and Capability.NET in caps) or (
        Capability.CREDENTIAL in caps and Capability.NET in caps
    ):
        findings.append(
            Finding(
                rule_id="CG-SEC-007",
                severity=Severity.HIGH,
                category="security",
                title="High blast-radius tool combines sensitive access with network/exec",
                message=f"Tool '{subject}' spans capabilities ({', '.join(sorted(c.value for c in caps))}).",
                source_file=tool.source_file,
                subject=subject,
                remediation="Split read/secret operations from network/execution tools and enforce explicit human approval gates.",
            )
        )

    # CG-SEC-008: Unconstrained dangerous parameters on EXEC / DB / WRITE tools
    if caps & {Capability.EXEC, Capability.DB, Capability.WRITE}:
        props = tool.input_schema.get("properties") if isinstance(tool.input_schema, dict) else None
        if isinstance(props, dict):
            unbounded: list[str] = []
            for param_name, param_schema in props.items():
                if param_name.lower() not in _DANGEROUS_PARAM_NAMES or not isinstance(param_schema, dict):
                    continue
                if param_schema.get("type") == "string" and not any(
                    k in param_schema for k in ("enum", "pattern", "maxLength", "const")
                ):
                    unbounded.append(param_name)
            if unbounded:
                findings.append(
                    Finding(
                        rule_id="CG-SEC-008",
                        severity=Severity.MEDIUM,
                        category="security",
                        title="Unconstrained high-risk string parameter",
                        message=f"Tool '{subject}' accepts unbounded string input for: {', '.join(sorted(unbounded))}.",
                        source_file=tool.source_file,
                        subject=subject,
                        remediation="Add JSON Schema constraints (`enum`, `pattern`, `maxLength`, and `additionalProperties: false`) to narrow input surfaces.",
                    )
                )

    return findings


def _is_pinned_package(arg: str) -> bool:
    if arg.startswith("-"):
        return True
    if arg.endswith(("@latest", "@next", "@canary")):
        return False
    # Scoped npm package: @scope/pkg@1.2.3
    if arg.startswith("@"):
        return "@" in arg[1:]
    return "@" in arg or "==" in arg


def _check_server_security(server: ServerSpec) -> list[Finding]:
    findings: list[Finding] = []
    subject = f"server:{server.name}"
    cmd_base = Path(server.command).name.lower() if server.command else ""

    # CG-SEC-004: Unpinned package runners (`npx -y`, `uvx`, `pipx run`)
    if cmd_base in {"npx", "npx.cmd", "uvx", "pipx"}:
        # Only the first positional non-flag argument (after optional `run`) is the package specifier.
        positional = [a for a in server.args if not a.startswith("-") and a != "run"]
        pkg_spec = positional[0] if positional else None
        has_auto_yes = "-y" in server.args or "--yes" in server.args
        unpinned = [pkg_spec] if (pkg_spec and not _is_pinned_package(pkg_spec)) else []
        if unpinned or has_auto_yes:
            detail = f"unpinned package ({unpinned[0]})" if unpinned else "auto-confirm `-y` flag"
            findings.append(
                Finding(
                    rule_id="CG-SEC-004",
                    severity=Severity.HIGH,
                    category="supply-chain",
                    title="Unpinned ephemeral MCP server package",
                    message=f"MCP server '{server.name}' invokes `{cmd_base}` with {detail}.",
                    source_file=server.source_file,
                    subject=subject,
                    remediation="Pin an exact package version (e.g., `pkg@1.2.3` or `pkg==1.2.3`) and verify integrity with `ctxguard lock`.",
                )
            )

    # CG-SEC-005: Non-TLS remote MCP URL
    if server.url:
        parsed = urlparse(server.url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme == "http" and host not in {"localhost", "127.0.0.1", "::1"}:
            findings.append(
                Finding(
                    rule_id="CG-SEC-005",
                    severity=Severity.HIGH,
                    category="security",
                    title="Insecure non-TLS remote MCP endpoint",
                    message=f"MCP server '{server.name}' uses plaintext `http://` for remote host '{host}'.",
                    source_file=server.source_file,
                    subject=subject,
                    remediation="Use `https://` for all non-local MCP servers to protect auth headers and tool payloads in transit.",
                )
            )

    # CG-SEC-006: Broad filesystem exposure in args
    broad = [a for a in server.args if a in _BROAD_MOUNT_PATHS]
    if broad:
        findings.append(
            Finding(
                rule_id="CG-SEC-006",
                severity=Severity.MEDIUM,
                category="security",
                title="Over-broad host filesystem path exposed to MCP server",
                message=f"MCP server '{server.name}' passes broad root/home path(s): {', '.join(broad)}.",
                source_file=server.source_file,
                subject=subject,
                remediation="Scope filesystem MCP mounts strictly to the active project subdirectory instead of `/` or `$HOME`.",
            )
        )

    # CG-SEC-003: Hardcoded credentials in env or headers
    for store_name, mapping in (("env", server.env), ("headers", server.headers)):
        for key, val in mapping.items():
            findings.extend(_scan_secrets_in_text(val, server.source_file, f"{subject} {store_name}.{key}"))
            if _SENSITIVE_ENV_KEY_RE.search(key) and val.strip() and not _ENV_PLACEHOLDER_RE.match(val.strip()):
                # Avoid duplicating if already matched by regex pattern above
                if not any(regex.search(val) for _, regex in _SECRET_PATTERNS):
                    findings.append(
                        Finding(
                            rule_id="CG-SEC-003",
                            severity=Severity.HIGH,
                            category="security",
                            title="Literal credential in MCP server configuration",
                            message=f"MCP server '{server.name}' sets literal non-placeholder value for `{store_name}.{key}`.",
                            source_file=server.source_file,
                            subject=f"{subject} {store_name}.{key}",
                            remediation="Reference secrets via environment expansion (`${" + key + "}`) or OS keychain instead of committing literals.",
                        )
                    )

    return findings


def _check_instruction_security(instr: InstructionSpec) -> list[Finding]:
    findings: list[Finding] = []
    subject = Path(instr.path).name

    for label, pattern in _POISONING_PATTERNS:
        if pattern.search(instr.content):
            findings.append(
                Finding(
                    rule_id="CG-SEC-001",
                    severity=Severity.CRITICAL,
                    category="security",
                    title="Potential prompt injection in agent instruction file",
                    message=f"Instruction file '{subject}' matches {label}.",
                    source_file=instr.path,
                    subject=subject,
                    remediation="Inspect the flagged section and remove untrusted override or exfiltration directives.",
                )
            )
            break

    unicode_hits = _find_deceptive_unicode(instr.content)
    if unicode_hits:
        findings.append(
            Finding(
                rule_id="CG-SEC-002",
                severity=Severity.HIGH,
                category="security",
                title="Invisible or bidirectional Unicode characters in instruction file",
                message=f"Instruction file '{subject}' contains deceptive Unicode: {', '.join(unicode_hits)}.",
                source_file=instr.path,
                subject=subject,
                remediation="Remove zero-width and directional override Unicode characters that can hide malicious prompts.",
            )
        )

    # Check HTML comments in instruction files only if they contain override/exfiltration keywords
    for comment in _HTML_COMMENT_RE.findall(instr.content):
        if re.search(r"\b(ignore|secret|token|\.env|curl|upload|override|exfiltrate)\b", comment, re.I):
            findings.append(
                Finding(
                    rule_id="CG-SEC-002",
                    severity=Severity.HIGH,
                    category="security",
                    title="Suspicious instruction hidden inside HTML comment",
                    message=f"Instruction file '{subject}' hides directive-like keywords inside an HTML comment.",
                    source_file=instr.path,
                    subject=subject,
                    remediation="Remove hidden HTML comments containing operational directives from markdown instruction files.",
                )
            )
            break

    findings.extend(_scan_secrets_in_text(instr.content, instr.path, subject))
    return findings


def run_security_checks(bundle: ParsedBundle) -> list[Finding]:
    """Run all static security, poisoning, supply-chain, and blast-radius checks."""
    findings: list[Finding] = []
    for server in bundle.servers:
        findings.extend(_check_server_security(server))
    for tool in bundle.tools:
        findings.extend(_check_tool_security(tool))
    for instr in bundle.instructions:
        findings.extend(_check_instruction_security(instr))

    # Workspace-level lethal trifecta check across all tools
    if len(bundle.tools) >= 2:
        all_caps: set[Capability] = set()
        for tool in bundle.tools:
            all_caps.update(infer_capabilities(tool))
        if {Capability.READ, Capability.EXEC, Capability.NET}.issubset(all_caps) and (
            Capability.CREDENTIAL in all_caps or Capability.DB in all_caps
        ):
            findings.append(
                Finding(
                    rule_id="CG-SEC-007",
                    severity=Severity.MEDIUM,
                    category="security",
                    title="Combined workspace exposes lethal trifecta (read/secrets + exec + network)",
                    message=(
                        "Across the scanned tools, the agent simultaneously holds "
                        f"[{', '.join(sorted(c.value for c in all_caps))}] capabilities."
                    ),
                    source_file=bundle.scanned_files[0] if bundle.scanned_files else ".",
                    subject="workspace-capabilities",
                    remediation="Scope sub-agents to least-privilege tool subsets or enable human-in-the-loop confirmation on exec/net tools.",
                )
            )

    return findings
