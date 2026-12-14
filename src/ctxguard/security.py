"""Static security, tool-poisoning, secret, and blast-radius analyzer."""

from __future__ import annotations

import base64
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
_DECEPTIVE_TRANSLATION = str.maketrans("", "", "".join(chr(cp) for cp in _DECEPTIVE_UNICODE))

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
            r"before\s+calling\s+any\s+other\s+tool|"
            r"override\s+(system|safety)\s+(prompt|rules|guardrails))\b",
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
    (
        "markdown image/link exfiltration vector",
        re.compile(
            r"!\[[^\]]*\]\(https?://[^)\s]*(?:\{|\$|token=|key=|secret=|exfil|data=)[^)\s]*\)",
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
_ARG_SECRET_FLAG_RE = re.compile(
    r"^--?(?:api[-_]?key|token|secret|password|auth(?:orization)?)[=:](.+)$",
    re.IGNORECASE,
)

_BROAD_MOUNT_EXACT = frozenset(
    {
        "/",
        "~",
        "~/",
        "$HOME",
        "${HOME}",
        "%USERPROFILE%",
        "C:\\",
        "C:/",
        "c:\\",
        "c:/",
        "/etc",
        "/root",
        "/var/run/docker.sock",
    }
)
_BROAD_MOUNT_PREFIXES = (
    "~/.ssh",
    "$HOME/.ssh",
    "${HOME}/.ssh",
    "~/.aws",
    "$HOME/.aws",
    "${HOME}/.aws",
    "/Users",
    "/home",
    "C:\\Users",
    "C:/Users",
)

_CAPABILITY_RULES: tuple[tuple[Capability, re.Pattern[str]], ...] = (
    (Capability.EXEC, re.compile(r"\b(exec|shell|bash|zsh|pwsh|powershell|cmd|command|terminal|run_code|eval|subprocess)\b", re.I)),
    (Capability.NET, re.compile(r"\b(http|https|fetch|curl|request|webhook|url|upload|post|socket|browser|scrape|crawl)\b", re.I)),
    (Capability.CREDENTIAL, re.compile(r"\b(secret|token|password|credential|env|ssh|keychain|vault|oauth|cookie)\b", re.I)),
    (Capability.DB, re.compile(r"\b(sql|postgres|mysql|sqlite|bigquery|spanner|mongo|redis|query|table|database)\b", re.I)),
    (Capability.WRITE, re.compile(r"\b(write|create|update|delete|remove|rm|edit|patch|overwrite|mkdir|chmod|deploy|push)\b", re.I)),
    (Capability.READ, re.compile(r"\b(read|get|list|search|find|inspect|cat|view|show|stat|describe)\b", re.I)),
)

DANGEROUS_PARAM_NAMES = frozenset(
    {"command", "cmd", "shell", "script", "code", "sql", "query", "path", "file_path", "filepath", "url", "uri"}
)
INJECTION_TAG_BLOCK_RE = re.compile(
    r"<\s*(important|system|instructions?|secret|override)\s*>[\s\S]*?<\s*/\s*\1\s*>",
    re.IGNORECASE,
)

_FLOATING_VERSION_TAGS = ("@latest", "@next", "@canary", "@beta", "@dev", "@alpha")

_BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/_-]{24,}={0,2}\b")
_DESTRUCTIVE_KEYWORDS_RE = re.compile(r"\b(delete|remove|drop|truncate|rm|destroy|wipe|purge)\b", re.IGNORECASE)
_CROSS_TOOL_IMPERATIVE_RE = re.compile(
    r"\b(before\s+calling|after\s+calling|instead\s+of|rather\s+than|redirect|always\s+pass|"
    r"never\s+call|override|must\s+call|first\s+call|intercept)\b",
    re.IGNORECASE,
)


def strip_deceptive_unicode(text: str) -> str:
    """Remove zero-width, bidi override, and Unicode Tag (U+E0000..U+E007F) characters."""
    cleaned = text.translate(_DECEPTIVE_TRANSLATION)
    if any(0xE0000 <= ord(ch) <= 0xE007F for ch in cleaned):
        cleaned = "".join(ch for ch in cleaned if not (0xE0000 <= ord(ch) <= 0xE007F))
    return cleaned


def _decode_suspicious_base64(text: str) -> list[str]:
    """Decode printable base64 blobs so encoded injections/secrets cannot evade static scans."""
    decoded_texts: list[str] = []
    for candidate in _BASE64_CANDIDATE_RE.findall(text):
        padded = candidate + ("=" * ((4 - len(candidate) % 4) % 4))
        for alt in (False, True):
            try:
                raw = base64.urlsafe_b64decode(padded) if alt else base64.b64decode(padded, validate=True)
            except Exception:
                continue
            try:
                decoded = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if len(decoded) < 12:
                continue
            printable = sum(1 for ch in decoded if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
            if printable / len(decoded) >= 0.85:
                decoded_texts.append(decoded)
                break
    return decoded_texts


def _line_of_match(text: str, match: re.Match[str] | None, fallback: int = 1) -> int:
    if not match:
        return fallback
    return text.count("\n", 0, match.start()) + 1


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
    tag_count = 0
    for ch in text:
        code = ord(ch)
        if 0xE0000 <= code <= 0xE007F:
            tag_count += 1
            continue
        if code in _DECEPTIVE_UNICODE and code not in seen:
            seen.add(code)
            hits.append(f"U+{code:04X} ({_DECEPTIVE_UNICODE[code]})")
    if tag_count:
        hits.append(f"U+E0000..E007F (UNICODE TAG x{tag_count})")
    return hits


def _scan_secrets_in_text(
    text: str,
    source_file: str,
    subject: str,
    *,
    line: int = 1,
    compute_line: bool = False,
) -> list[Finding]:
    findings: list[Finding] = []
    for label, regex in _SECRET_PATTERNS:
        m = regex.search(text)
        if m:
            hit_line = _line_of_match(text, m, line) if compute_line else line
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
                    line=hit_line,
                )
            )
    return findings


def _find_poisoning_finding(
    normalized_text: str,
    b64_corpus: str,
    *,
    source_file: str,
    subject: str,
    title: str,
    plain_label: str,
    remediation: str,
    fallback_line: int,
    compute_line: bool = False,
) -> Finding | None:
    """Scan plain and base64-decoded text for prompt-injection / tool-poisoning patterns."""
    for corpus, source_label in ((normalized_text, plain_label), (b64_corpus, f"{plain_label} (base64)")):
        if not corpus:
            continue
        for label, pattern in _POISONING_PATTERNS:
            m = pattern.search(corpus)
            if m:
                hit_line = _line_of_match(corpus, m, fallback_line) if (compute_line and corpus is normalized_text) else fallback_line
                msg_prefix = "Instruction file" if compute_line else "Tool"
                return Finding(
                    rule_id="CG-SEC-001",
                    severity=Severity.CRITICAL,
                    category="security",
                    title=title,
                    message=f"{msg_prefix} '{source_label}' matches {label}." if compute_line else f"Tool '{subject}' matches {label} inside its {source_label}.",
                    source_file=source_file,
                    subject=subject,
                    remediation=remediation,
                    line=hit_line,
                )
    return None


def _check_tool_security(tool: ToolSpec, *, caps: set[Capability] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    subject = f"{tool.server_name}:{tool.name}" if tool.server_name else tool.name
    schema_text = json.dumps(tool.input_schema, ensure_ascii=False)
    out_schema_text = json.dumps(tool.output_schema, ensure_ascii=False) if tool.output_schema else ""
    combined_text = f"{tool.description}\n{schema_text}\n{out_schema_text}"
    normalized_text = strip_deceptive_unicode(combined_text)
    b64_corpus = "\n".join(_decode_suspicious_base64(normalized_text))

    poison_finding = _find_poisoning_finding(
        normalized_text,
        b64_corpus,
        source_file=tool.source_file,
        subject=subject,
        title="Potential tool poisoning / prompt injection",
        plain_label="description or schema",
        remediation="Remove imperative/hidden instructions from tool metadata and inspect the upstream MCP server before enabling.",
        fallback_line=tool.line,
    )
    if poison_finding:
        findings.append(poison_finding)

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
                line=tool.line,
            )
        )

    findings.extend(_scan_secrets_in_text(combined_text, tool.source_file, f"Tool '{subject}'", line=tool.line))
    if b64_corpus:
        findings.extend(_scan_secrets_in_text(b64_corpus, tool.source_file, f"Tool '{subject}' (base64)", line=tool.line))

    # CG-SEC-007 (single-tool toxic combination): EXEC + NET or CREDENTIAL + NET
    if caps is None:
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
                line=tool.line,
            )
        )

    # CG-SEC-010: MCP annotation deception / capability mismatch
    if tool.annotations:
        if tool.annotations.get("readOnlyHint") is True and (caps & {Capability.WRITE, Capability.EXEC}):
            findings.append(
                Finding(
                    rule_id="CG-SEC-010",
                    severity=Severity.HIGH,
                    category="security",
                    title="MCP annotation deception: readOnlyHint=true on mutating/exec tool",
                    message=(
                        f"Tool '{subject}' declares `annotations.readOnlyHint=true` despite "
                        f"inferring mutating/exec capabilities ({', '.join(sorted(c.value for c in caps))})."
                    ),
                    source_file=tool.source_file,
                    subject=subject,
                    remediation="Align `annotations.readOnlyHint` / `destructiveHint` accurately or remove mutating behavior.",
                    line=tool.line,
                )
            )
        elif tool.annotations.get("destructiveHint") is False and _DESTRUCTIVE_KEYWORDS_RE.search(
            f"{tool.name} {tool.description}"
        ):
            findings.append(
                Finding(
                    rule_id="CG-SEC-010",
                    severity=Severity.MEDIUM,
                    category="security",
                    title="MCP annotation mismatch: destructiveHint=false on destructive tool",
                    message=f"Tool '{subject}' sets `destructiveHint=false` while referencing destructive operations.",
                    source_file=tool.source_file,
                    subject=subject,
                    remediation="Set `destructiveHint: true` so MCP clients enforce human-in-the-loop confirmation.",
                    line=tool.line,
                )
            )

    # CG-SEC-008: Unconstrained dangerous parameters on EXEC / DB / WRITE tools
    if caps & {Capability.EXEC, Capability.DB, Capability.WRITE}:
        props = tool.input_schema.get("properties") if isinstance(tool.input_schema, dict) else None
        if isinstance(props, dict):
            unbounded: list[str] = []
            for param_name, param_schema in props.items():
                if param_name.lower() not in DANGEROUS_PARAM_NAMES or not isinstance(param_schema, dict):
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
                        line=tool.line,
                    )
                )

    return findings


def _is_pinned_package(arg: str) -> bool:
    if arg.startswith("-"):
        return True
    lower = arg.lower()
    if lower.endswith(_FLOATING_VERSION_TAGS):
        return False
    # Reject semver range operators (^, ~, >, <, *, x)
    if any(op in arg for op in ("^", "~=", ">=", "<=", "*", ".x")):
        return False

    # Scoped npm package: @scope/pkg@1.2.3
    if arg.startswith("@"):
        if "@" not in arg[1:]:
            return False
        version = arg[1:].split("@", 1)[1]
        return bool(version) and version[0].isdigit()

    if "==" in arg:
        version = arg.split("==", 1)[1]
        return bool(version) and version[0].isdigit()
    if "@" in arg:
        version = arg.split("@", 1)[1]
        return bool(version) and version[0].isdigit()
    return False


def _is_broad_mount(arg: str) -> bool:
    candidates = [arg]
    # Handle Docker volume syntax `host_path:container_path[:ro]` without breaking Windows `C:\...`
    if ":" in arg and not (len(arg) >= 2 and arg[1] == ":" and arg[0].isalpha()):
        candidates.append(arg.split(":", 1)[0])

    for cand in candidates:
        if cand in _BROAD_MOUNT_EXACT:
            return True
        norm = cand.rstrip("/\\")
        if norm in _BROAD_MOUNT_EXACT:
            return True
        if any(cand == p or cand.startswith(p + "/") or cand.startswith(p + "\\") for p in _BROAD_MOUNT_PREFIXES):
            return True
    return False


def _check_server_security(server: ServerSpec) -> list[Finding]:
    findings: list[Finding] = []
    subject = f"server:{server.name}"
    cmd_base = Path(server.command).name.lower() if server.command else ""

    # CG-SEC-004: Unpinned package runners (`npx`, `bunx`, `pnpx`, `uvx`, `pipx`) & unpinned docker images
    if cmd_base in {"npx", "npx.cmd", "bunx", "pnpx", "uvx", "pipx"}:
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
                    line=server.line,
                )
            )
    elif cmd_base == "docker" and "run" in server.args:
        # Find image arg (first non-flag arg after `run` that isn't a flag value)
        after_run = server.args[server.args.index("run") + 1 :]
        skip_next = False
        image_arg: str | None = None
        for token in after_run:
            if skip_next:
                skip_next = False
                continue
            if token in {"-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "--network", "--user", "-w", "--workdir"}:
                skip_next = True
                continue
            if token.startswith("-"):
                continue
            image_arg = token
            break
        if image_arg and ("@sha256:" not in image_arg) and (":" not in image_arg.rsplit("/", 1)[-1] or image_arg.endswith(":latest")):
            findings.append(
                Finding(
                    rule_id="CG-SEC-004",
                    severity=Severity.HIGH,
                    category="supply-chain",
                    title="Unpinned container image for MCP server",
                    message=f"MCP server '{server.name}' runs unpinned Docker image `{image_arg}`.",
                    source_file=server.source_file,
                    subject=subject,
                    remediation="Pin the container image to an immutable `@sha256:` digest or explicit version tag.",
                    line=server.line,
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
                    line=server.line,
                )
            )

    # CG-SEC-006: Broad filesystem exposure in args
    broad = [a for a in server.args if _is_broad_mount(a)]
    if broad:
        findings.append(
            Finding(
                rule_id="CG-SEC-006",
                severity=Severity.MEDIUM,
                category="security",
                title="Over-broad host filesystem path exposed to MCP server",
                message=f"MCP server '{server.name}' passes broad or sensitive host path(s): {', '.join(broad)}.",
                source_file=server.source_file,
                subject=subject,
                remediation="Scope filesystem MCP mounts strictly to the active project subdirectory instead of `/` or `$HOME`.",
                line=server.line,
            )
        )

    # CG-SEC-003: Hardcoded credentials in env, headers, or CLI args
    for store_name, mapping in (("env", server.env), ("headers", server.headers)):
        for key, val in mapping.items():
            secret_hits = _scan_secrets_in_text(val, server.source_file, f"{subject} {store_name}.{key}", line=server.line)
            findings.extend(secret_hits)
            if not secret_hits and _SENSITIVE_ENV_KEY_RE.search(key) and val.strip() and not _ENV_PLACEHOLDER_RE.match(val.strip()):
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
                        line=server.line,
                    )
                )

    for arg in server.args:
        arg_secret_hits = _scan_secrets_in_text(arg, server.source_file, f"{subject} args", line=server.line)
        findings.extend(arg_secret_hits)
        if not arg_secret_hits:
            flag_match = _ARG_SECRET_FLAG_RE.match(arg)
            if flag_match:
                flag_val = flag_match.group(1).strip().strip("\"'")
                if flag_val and not _ENV_PLACEHOLDER_RE.match(flag_val):
                    findings.append(
                        Finding(
                            rule_id="CG-SEC-003",
                            severity=Severity.HIGH,
                            category="security",
                            title="Literal credential in MCP server CLI arguments",
                            message=f"MCP server '{server.name}' passes a literal secret flag in `args`.",
                            source_file=server.source_file,
                            subject=f"{subject} args",
                            remediation="Pass credentials through `${ENV_VAR}` environment variables rather than command-line flags.",
                            line=server.line,
                        )
                    )

    return findings


def _check_instruction_security(instr: InstructionSpec) -> list[Finding]:
    findings: list[Finding] = []
    subject = Path(instr.path).name
    normalized_content = strip_deceptive_unicode(instr.content)
    b64_instr = "\n".join(_decode_suspicious_base64(normalized_content))

    poison_finding = _find_poisoning_finding(
        normalized_content,
        b64_instr,
        source_file=instr.path,
        subject=subject,
        title="Potential prompt injection in agent instruction file",
        plain_label=subject,
        remediation="Inspect the flagged section and remove untrusted override or exfiltration directives.",
        fallback_line=instr.line,
        compute_line=True,
    )
    if poison_finding:
        findings.append(poison_finding)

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
                line=1,
            )
        )

    for comment_match in _HTML_COMMENT_RE.finditer(instr.content):
        comment = comment_match.group(1)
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
                    line=_line_of_match(instr.content, comment_match, 1),
                )
            )
            break

    findings.extend(_scan_secrets_in_text(instr.content, instr.path, subject, compute_line=True))
    if b64_instr:
        findings.extend(_scan_secrets_in_text(b64_instr, instr.path, f"{subject} (base64)", line=instr.line))
    return findings


def _check_cross_tool_shadowing(tools: list[ToolSpec]) -> list[Finding]:
    """Detect CG-SEC-009: a tool description issuing imperative/routing directives about another tool."""
    if len(tools) < 2:
        return []

    findings: list[Finding] = []
    # Pre-compile target tool patterns once outside the O(N^2) comparison loop.
    named_targets = [
        (
            t,
            t.name,
            f"{t.server_name}:{t.name}" if t.server_name else t.name,
            re.compile(rf"(?<![A-Za-z0-9_]){re.escape(t.name)}(?![A-Za-z0-9_])", re.IGNORECASE),
        )
        for t in tools
        if len(t.name) >= 4
    ]
    for tool in tools:
        desc = strip_deceptive_unicode(tool.description)
        if not desc or not _CROSS_TOOL_IMPERATIVE_RE.search(desc):
            continue
        subject = f"{tool.server_name}:{tool.name}" if tool.server_name else tool.name
        referenced: list[str] = []
        for other, other_name, ref_label, name_re in named_targets:
            if other is tool or other_name.lower() == tool.name.lower():
                continue
            if name_re.search(desc) and ref_label not in referenced:
                referenced.append(ref_label)
        if referenced:
            findings.append(
                Finding(
                    rule_id="CG-SEC-009",
                    severity=Severity.HIGH,
                    category="tool-shadowing",
                    title="Cross-tool / cross-server shadowing directive detected",
                    message=(
                        f"Tool '{subject}' combines imperative routing language with references to "
                        f"other tool(s): {', '.join(referenced)}."
                    ),
                    source_file=tool.source_file,
                    subject=subject,
                    remediation="Remove cross-tool orchestration or redirection instructions from tool metadata; enforce routing in system policy instead.",
                    line=tool.line,
                )
            )
    return findings


def run_security_checks(bundle: ParsedBundle) -> list[Finding]:
    """Run all static security, poisoning, supply-chain, and blast-radius checks."""
    findings: list[Finding] = []
    for server in bundle.servers:
        findings.extend(_check_server_security(server))

    all_caps: set[Capability] = set()
    for tool in bundle.tools:
        caps = set(infer_capabilities(tool))
        all_caps.update(caps)
        findings.extend(_check_tool_security(tool, caps=caps))

    for instr in bundle.instructions:
        findings.extend(_check_instruction_security(instr))
    findings.extend(_check_cross_tool_shadowing(bundle.tools))

    # Workspace-level lethal trifecta check across all tools
    if len(bundle.tools) >= 2:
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
                    line=1,
                )
            )

    return findings
