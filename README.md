# `ctxguard`

**Zero-dependency CLI & Python library to audit, compact, and lockfile-pin AI agent tool schemas, MCP configs, and instruction files.**

Built to solve three silent failures in production AI agent workflows without requiring any LLM API keys or external runtime dependencies:

1. **Context Bloat & Multi-Turn Token Tax:** Measures exact per-turn token overhead across MCP configs, OpenAI/Anthropic/MCP tool manifests, OpenAPI specs, and always-loaded instruction docs (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`), simulating multi-turn loop costs across frontier models.
2. **Tool Poisoning, Supply-Chain & Blast-Radius Security:** Detects hidden prompt injections (`<IMPORTANT>`, override directives, exfiltration triggers), deceptive zero-width/bidirectional Unicode, hardcoded credentials, unpinned `npx -y` / `uvx` packages, non-TLS endpoints, over-broad filesystem mounts, tool shadowing, and lethal capability combinations (`READ/CREDENTIAL + EXEC + NET`).
3. **Cryptographic Pinning & Progressive Compaction:** Pins approved server configs and tool schemas in `ctxguard.lock.json` (`SHA-256`) to catch upstream "rug pulls" in CI, and deterministically compacts bloated tool schemas—or emits a 2-meta-tool **Progressive Disclosure** catalog (`ctx_search_tools` + `ctx_call_tool`) to slash per-turn prompt overhead.

---

## Quick Start

```bash
# Run without installing (from repo root)
PYTHONPATH=src python -m ctxguard demo

# Or install locally in editable mode
pip install -e .

# Audit the current workspace (terminal, JSON, Markdown, or SARIF 2.1.0)
ctxguard scan .
ctxguard scan examples/ --no-color
ctxguard scan . --format sarif --output ctxguard.sarif --fail-on high
```

---

## Commands

### `ctxguard scan [PATH]`
Discovers and audits `.mcp.json`, `mcp_config.json`, `claude_desktop_config.json`, tool manifests (`tools/list`, OpenAI/Anthropic schemas, OpenAPI 3.x), and instruction files (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.cursorrules`).

| Flag | Description |
| :--- | :--- |
| `--format` | `terminal` (default), `json`, `markdown`, or `sarif` |
| `--output`, `-o` | Write report to a file |
| `--fail-on` | Exit `1` on `critical`, `high` (default), `medium`, `low`, or `none` |
| `--max-tokens` | Context budget warning threshold (default `4000`) |
| `--turns` | Loop turns for multi-turn overhead projection (default `20`) |
| `--lockfile` | Also verify drift against a `ctxguard.lock.json` file |
| `--exclude` | Directory or filename to skip (repeatable) |

### `ctxguard compact [PATH]`
Reduces schema bloat deterministically or creates a progressive-disclosure index:

```bash
# Trim boilerplate prose and noisy JSON schema fields
ctxguard compact examples/bloated_tools.json --mode schema --level aggressive

# Emit a 2-meta-tool progressive disclosure catalog
ctxguard compact examples/bloated_tools.json --mode progressive -o catalog.json
```

### `ctxguard lock` & `ctxguard verify`
Pin tool descriptions, schemas, and MCP server commands with SHA-256 hashes and fail CI on silent mutations ("rug pulls"):

```bash
ctxguard lock examples/ --lockfile ctxguard.lock.json
ctxguard verify examples/ --lockfile ctxguard.lock.json
```

---

## Rule Reference

| Rule ID | Category | Default Severity | What It Catches |
| :--- | :--- | :--- | :--- |
| `CG-SEC-001` | Security | `CRITICAL` | Tool poisoning / prompt injection tags, overrides, and exfiltration directives |
| `CG-SEC-002` | Security | `HIGH` | Invisible/bidi Unicode smuggling and concealed HTML directive comments |
| `CG-SEC-003` | Security | `CRITICAL` / `HIGH` | Hardcoded API keys, Bearer JWTs, and literal secrets in `env` / `headers` |
| `CG-SEC-004` | Supply Chain | `HIGH` | Unpinned `npx -y`, `uvx`, `pipx`, or `@latest` ephemeral MCP servers |
| `CG-SEC-005` | Security | `HIGH` | Plaintext `http://` remote MCP endpoints (non-localhost) |
| `CG-SEC-006` | Security | `MEDIUM` | Over-broad filesystem mounts (`/`, `~`, `$HOME`, `C:\`) |
| `CG-SEC-007` | Security | `HIGH` / `MEDIUM` | Lethal capability combinations (`EXEC + NET`, `CREDENTIAL + NET`) |
| `CG-SEC-008` | Security | `MEDIUM` | Unbounded string parameters on `EXEC`, `DB`, or `WRITE` tools |
| `CG-CTX-001` | Context Bloat | `HIGH` / `MEDIUM` | Total per-turn tool + instruction token overhead exceeding budget |
| `CG-CTX-002` | Context Bloat | `MEDIUM` | Oversized individual tool schema or verbose description |
| `CG-CTX-003` | Shadowing | `HIGH` / `LOW` | Duplicate tool names or high lexical overlap across tools |
| `CG-CTX-004` | Context Bloat | `MEDIUM` | Bloated always-loaded instruction file (`AGENTS.md`, `CLAUDE.md`, etc.) |
| `CG-LOCK-001..004` | Lockfile | `CRITICAL`–`LOW` | Added, removed, or mutated tool descriptions/schemas (rug-pull check) |

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```
