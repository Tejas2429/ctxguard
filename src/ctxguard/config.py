"""Configuration and suppression loader for .ctxguard.toml, pyproject.toml, and .ctxguardignore."""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
import tomllib
from typing import Any

from .models import Finding


@dataclass(frozen=True)
class SuppressionRule:
    """Rule-based finding suppression loaded from project configuration."""

    rule_id: str
    subject: str | None = None
    path: str | None = None
    reason: str | None = None

    def matches(self, finding: Finding) -> bool:
        if self.rule_id != "*" and self.rule_id.upper() != finding.rule_id.upper():
            return False
        if self.subject and not fnmatch(finding.subject.lower(), self.subject.lower()):
            return False
        if self.path:
            norm_source = finding.source_file.replace("\\", "/").lower()
            norm_pat = self.path.replace("\\", "/").lower()
            if not (fnmatch(norm_source, norm_pat) or fnmatch(Path(norm_source).name, norm_pat)):
                return False
        return True


@dataclass(frozen=True)
class GuardConfig:
    """Resolved runtime configuration for ctxguard scans."""

    max_tokens: int = 4_000
    high_tokens: int = 12_000
    warn_single_tool_tokens: int = 500
    warn_instruction_tokens: int = 2_500
    turns: int = 20
    fail_on: str = "high"
    lockfile: str | None = None
    exclude: tuple[str, ...] = ()
    suppressions: tuple[SuppressionRule, ...] = field(default_factory=tuple)
    config_path: str | None = None


def _load_ignore_patterns(root: Path) -> list[str]:
    ignore_file = root / ".ctxguardignore"
    if not ignore_file.is_file():
        return []
    patterns: list[str] = []
    for raw_line in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line.rstrip("/\\"))
    return patterns


def _parse_suppressions(raw_list: Any) -> tuple[SuppressionRule, ...]:
    if not isinstance(raw_list, list):
        return ()
    rules: list[SuppressionRule] = []
    for item in raw_list:
        if not isinstance(item, dict) or not item.get("rule_id"):
            continue
        rules.append(
            SuppressionRule(
                rule_id=str(item["rule_id"]),
                subject=str(item["subject"]) if item.get("subject") is not None else None,
                path=str(item["path"]) if item.get("path") is not None else None,
                reason=str(item["reason"]) if item.get("reason") is not None else None,
            )
        )
    return tuple(rules)


def load_config(target: str | Path, config_path: str | Path | None = None) -> GuardConfig:
    """Load GuardConfig from an explicit TOML path or discover .ctxguard.toml / pyproject.toml."""
    target_path = Path(target)
    base_dir = target_path if target_path.is_dir() else target_path.parent

    raw_cfg: dict[str, Any] = {}
    resolved_path: str | None = None

    if config_path is not None:
        explicit = Path(config_path)
        if explicit.is_file():
            raw_cfg = tomllib.loads(explicit.read_text(encoding="utf-8"))
            resolved_path = str(explicit)
    else:
        ctxguard_toml = base_dir / ".ctxguard.toml"
        pyproject_toml = base_dir / "pyproject.toml"
        if ctxguard_toml.is_file():
            raw_cfg = tomllib.loads(ctxguard_toml.read_text(encoding="utf-8"))
            resolved_path = str(ctxguard_toml)
        elif pyproject_toml.is_file():
            py_data = tomllib.loads(pyproject_toml.read_text(encoding="utf-8"))
            tool_section = py_data.get("tool", {})
            if isinstance(tool_section, dict) and isinstance(tool_section.get("ctxguard"), dict):
                raw_cfg = tool_section["ctxguard"]
                resolved_path = str(pyproject_toml)

    ignore_patterns = _load_ignore_patterns(base_dir)
    raw_exclude = raw_cfg.get("exclude") or []
    cfg_exclude = [str(e) for e in raw_exclude] if isinstance(raw_exclude, list) else []
    merged_exclude = tuple(dict.fromkeys([*cfg_exclude, *ignore_patterns]))

    max_tokens = int(raw_cfg.get("max_tokens", 4_000))
    high_tokens = int(raw_cfg.get("high_tokens", max(max_tokens * 3, 12_000)))

    return GuardConfig(
        max_tokens=max_tokens,
        high_tokens=high_tokens,
        warn_single_tool_tokens=int(raw_cfg.get("warn_single_tool_tokens", 500)),
        warn_instruction_tokens=int(raw_cfg.get("warn_instruction_tokens", 2_500)),
        turns=int(raw_cfg.get("turns", 20)),
        fail_on=str(raw_cfg.get("fail_on", "high")),
        lockfile=str(raw_cfg["lockfile"]) if raw_cfg.get("lockfile") else None,
        exclude=merged_exclude,
        suppressions=_parse_suppressions(raw_cfg.get("suppress")),
        config_path=resolved_path,
    )


def filter_findings(
    findings: list[Finding],
    suppressions: tuple[SuppressionRule, ...],
) -> tuple[list[Finding], int]:
    """Return (active_findings, suppressed_count) after applying suppression rules."""
    if not suppressions:
        return findings, 0
    kept: list[Finding] = []
    suppressed = 0
    for finding in findings:
        if any(rule.matches(finding) for rule in suppressions):
            suppressed += 1
        else:
            kept.append(finding)
    return kept, suppressed
