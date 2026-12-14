# `ctxguard`

**Zero-dependency CLI & Python library to audit, compact, serve, and lockfile-pin AI agent tool schemas, MCP configs, and instruction files.**

Built to solve three silent failures in production AI agent workflows without requiring any LLM API keys or external runtime dependencies:

1. **Context Bloat & Multi-Turn Token Tax:** Measures exact per-turn token overhead across MCP configs (JSON & `.codex/config.toml`), OpenAI/Anthropic/Gemini/MCP tool manifests (including `outputSchema`), OpenAPI 3.x specs (with `$ref` resolution), and always-loaded instruction docs (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.cursorrules`, `.clinerules`), evaluating budgets per config profile and simulating uncached vs prompt-cached multi-turn loop costs.
2. **Tool Poisoning, Supply-Chain & Blast-Radius Security:** Detects hidden prompt injections (`<IMPORTANT>`, override directives, Markdown exfiltration vectors, base64-encoded payloads, and Unicode Tag `U+E0000..U+E007F` / zero-width smuggling), cross-server tool shadowing (`CG-SEC-009`), MCP annotation deception (`CG-SEC-010`), hardcoded credentials across `env`/`headers`/`args`, unpinned `npx -y` / `bunx` / `pnpx` / `uvx` / `pipx` / `docker` packages, non-TLS endpoints, over-broad filesystem & Docker volume mounts, and lethal capability combinations (`READ/CREDENTIAL + EXEC + NET`).
3. **Cryptographic Pinning, Sanitization & Zero-Trust Progressive Gateway:** Pins approved server configs, tool schemas/annotations, and instruction files in `ctxguard.lock.json` (`SHA-256`) to catch upstream "rug pulls", deterministically compacts or sanitizes/hardens schemas (`ctxguard compact` / `ctxguard sanitize`), and runs a fail-closed 2-meta-tool **Progressive Disclosure** MCP gateway (`ctxguard serve --execute --lockfile ...`) with synonym search and response sanitization.

---

## Quick Start

```bash
# Run without installing (from repo root)
PYTHONPATH=src python -m ctxguard demo

# Or install locally in editable mode
pip install -e .

# Audit the current workspace (terminal, JSON, Markdown, or SARIF 2.1.0 with line numbers)
ctxguard scan .
ctxguard scan examples/ --no-color
ctxguard scan . --format sarif --output ctxguard.sarif --fail-on high

# Opt-in live inspection of configured stdio/HTTP MCP servers (`tools/list`)
ctxguard inspect .mcp.json --timeout 10
```

---

## Commands

### `ctxguard scan [PATH]` & `ctxguard inspect [PATH]`
Discovers and audits `.mcp.json`, `mcp_config.json`, `claude_desktop_config.json`, `.codex/config.toml`, tool manifests (`tools/list`, OpenAI/Anthropic/Gemini schemas, OpenAPI 3.x with `$ref` expansion), and instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.cursorrules`, `.clinerules`). `inspect` (or `scan --live`) also connects to configured MCP servers and audits their live `tools/list` output.

| Flag | Description |
| :--- | :--- |
| `--format` | `terminal` (default), `json`, `markdown`, or `sarif` |
| `--output`, `-o` | Write report to a file |
| `--fail-on` | Exit `1` on `critical`, `high` (default), `medium`, `low`, or `none` |
| `--max-tokens` | Context budget warning threshold (default `4000`) |
| `--turns` | Loop turns for multi-turn overhead projection (default `20`) |
| `--lockfile` | Also verify drift against a `ctxguard.lock.json` file |
| `--config` | Path to `.ctxguard.toml` configuration file |
| `--live` | (`scan`/`lock`/`verify`) Also query configured MCP servers via `tools/list` |
| `--exclude` | Directory, filename, or glob pattern to skip (repeatable) |

### `ctxguard compact`, `ctxguard sanitize`, `ctxguard search`, & `ctxguard serve`
Reduces schema bloat, strips injections/hardens schemas, or runs a zero-trust progressive-disclosure MCP gateway:

```bash
# Trim boilerplate prose and noisy JSON schema fields (optionally preserving OpenAI/Anthropic wrappers)
ctxguard compact examples/bloated_tools.json --mode schema --level aggressive --preserve-format

# Strip poisoning tags / deceptive Unicode and harden parameter schemas
ctxguard sanitize examples/bloated_tools.json --preserve-format -o sanitized_tools.json

# Emit a 2-meta-tool progressive disclosure catalog
ctxguard compact examples/bloated_tools.json --mode progressive -o catalog.json

# Search the lazy catalog (with synonym recall) or serve it as a fail-closed stdio MCP gateway
ctxguard search catalog.json "database" --limit 5
ctxguard serve --catalog catalog.json --backends .mcp.json --lockfile ctxguard.lock.json --execute

# Bootstrap .ctxguard.toml, .ctxguardignore, and ctxguard.lock.json
ctxguard init .
```

### `ctxguard lock` & `ctxguard verify`
Pin tool descriptions, schemas, MCP server commands, and instruction files (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`) with SHA-256 hashes and fail CI on silent mutations ("rug pulls"):

```bash
ctxguard lock examples/ --lockfile ctxguard.lock.json
ctxguard verify examples/ --lockfile ctxguard.lock.json
```

---

## Configuration (`.ctxguard.toml` & `.ctxguardignore`)

Configure budgets, exclusions, and audited rule suppressions in `.ctxguard.toml` (or `[tool.ctxguard]` in `pyproject.toml`):

```toml
max_tokens = 4000
turns = 20
fail_on = "high"
exclude = ["examples"]

[[suppress]]
rule_id = "CG-SEC-006"
subject = "server:local_dev"
reason = "Intentional home-dir mount in local dev profile"
```

---

## Rule Reference

| Rule ID | Category | Default Severity | What It Catches |
| :--- | :--- | :--- | :--- |
| `CG-SEC-001` | Security | `CRITICAL` | Tool poisoning / prompt injection tags, overrides, exfiltration vectors, and base64 payloads |
| `CG-SEC-002` | Security | `HIGH` | Invisible/bidi/Tag (`U+E0000..U+E007F`) Unicode smuggling and concealed HTML directive comments |
| `CG-SEC-003` | Security | `CRITICAL` / `HIGH` | Hardcoded API keys, Bearer JWTs, and literal secrets in `env`, `headers`, or `args` |
| `CG-SEC-004` | Supply Chain | `HIGH` | Unpinned `npx -y`, `bunx`, `pnpx`, `uvx`, `pipx`, or `docker` ephemeral MCP servers |
| `CG-SEC-005` | Security | `HIGH` | Plaintext `http://` remote MCP endpoints (non-localhost) |
| `CG-SEC-006` | Security | `MEDIUM` | Over-broad filesystem or Docker volume mounts (`/`, `~`, `$HOME`, `~/.ssh`, `C:\`) |
| `CG-SEC-007` | Security | `HIGH` / `MEDIUM` | Lethal capability combinations (`EXEC + NET`, `CREDENTIAL + NET`, workspace trifecta) |
| `CG-SEC-008` | Security | `MEDIUM` | Unbounded string parameters on `EXEC`, `DB`, or `WRITE` tools |
| `CG-SEC-009` | Shadowing | `HIGH` | Cross-tool / cross-server shadowing directives targeting another tool |
| `CG-SEC-010` | Security | `HIGH` / `MEDIUM` | MCP annotation deception (`readOnlyHint=true` on mutating/exec tools, `destructiveHint=false`) |
| `CG-CTX-001` | Context Bloat | `HIGH` / `MEDIUM` | Total per-turn tool + instruction token overhead exceeding budget |
| `CG-CTX-002` | Context Bloat | `MEDIUM` | Oversized individual tool schema or verbose description |
| `CG-CTX-003` | Shadowing | `HIGH` / `LOW` | Duplicate tool names or high lexical overlap across tools |
| `CG-CTX-004` | Context Bloat | `MEDIUM` | Bloated always-loaded instruction file (`AGENTS.md`, `CLAUDE.md`, etc.) |
| `CG-LOCK-001..005` | Lockfile | `CRITICAL`–`LOW` | Added, removed, or mutated servers, tools, and instruction files (rug-pull check) |

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```
