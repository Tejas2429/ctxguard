"""Calibrated pure-Python token estimator and multi-turn cost simulator."""

from __future__ import annotations

import json
import math
import re
from typing import Any

from .models import LoopCostProjection, ToolSpec

# Pattern roughly mirroring BPE pre-tokenization (words, numbers, punctuation, whitespace runs).
_TOKEN_CHUNK_RE = re.compile(
    r"""'s|'t|'re|'ve|'m|'ll|'d| ?[A-Za-z]+| ?[0-9]+| ?[^\sA-Za-z0-9]+|\s+""",
    re.UNICODE,
)
_CAMEL_OR_SNAKE_SPLIT_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z]|$)|[0-9]+")

# Reference model profiles (context window & approximate input USD per 1M tokens).
MODEL_PROFILES: tuple[tuple[str, int, float], ...] = (
    ("Claude Sonnet 4.x", 200_000, 3.00),
    ("Claude Opus 4.x", 200_000, 15.00),
    ("GPT-5 / GPT-4.1", 400_000, 2.50),
    ("Gemini 2.5 Pro", 1_000_000, 1.25),
    ("Gemini 2.5 Flash", 1_000_000, 0.30),
)


def estimate_tokens(text: str) -> int:
    """Estimate BPE token count for prose, markdown, or JSON without external dependencies.

    Splits text into pre-token chunks and adjusts for long identifiers (camelCase/snake_case),
    dense punctuation, and non-ASCII bytes so JSON schemas and markdown match cl100k/o200k
    within a small margin.
    """
    if not text:
        return 0

    total = 0
    for chunk in _TOKEN_CHUNK_RE.findall(text):
        stripped = chunk.strip()
        if not stripped:
            # Repeated newlines/spaces compress heavily in modern BPE tokenizers.
            total += max(1, math.ceil(len(chunk) / 4)) if "\n" in chunk else 0
            continue

        # Non-ASCII characters often encode as 1-3 tokens depending on script/emoji.
        non_ascii = sum(1 for ch in stripped if ord(ch) > 127)
        if non_ascii:
            total += max(1, math.ceil(len(stripped.encode("utf-8")) / 2.2))
            continue

        if stripped.isalpha():
            parts = _CAMEL_OR_SNAKE_SPLIT_RE.findall(stripped)
            if len(parts) > 1:
                total += sum(max(1, math.ceil(len(p) / 5)) for p in parts)
            else:
                total += max(1, math.ceil(len(stripped) / 4.5))
        elif stripped.isdigit():
            total += max(1, math.ceil(len(stripped) / 3))
        else:
            # Punctuation clusters like `": {"` or `"}],` often merge into 1-2 tokens.
            total += max(1, math.ceil(len(stripped) / 2.5))

    return max(1, total)


def estimate_json_tokens(payload: Any) -> int:
    """Estimate tokens for an arbitrary JSON-serializable object using compact formatting."""
    if payload is None or payload == {} or payload == []:
        return 0
    serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return estimate_tokens(serialized)


def estimate_tool_tokens(tool: ToolSpec) -> tuple[int, int, int, int]:
    """Return (name_tokens, description_tokens, schema_tokens, total_tokens) for a ToolSpec."""
    name_t = estimate_tokens(tool.name)
    desc_t = estimate_tokens(tool.description)
    schema_t = estimate_json_tokens(tool.input_schema) + estimate_json_tokens(tool.output_schema)
    # Include slight structural overhead for tool wrapper keys (~6 tokens per tool).
    total_t = name_t + desc_t + schema_t + 6
    return name_t, desc_t, schema_t, total_t


def simulate_loop_costs(tokens_per_turn: int, turns: int = 20) -> list[LoopCostProjection]:
    """Project repeated per-turn schema overhead across popular frontier models."""
    safe_turns = max(1, turns)
    total_tokens = tokens_per_turn * safe_turns
    projections: list[LoopCostProjection] = []
    for model, window, price_per_1m in MODEL_PROFILES:
        pct = round((tokens_per_turn / window) * 100, 2) if window else 0.0
        usd = round((total_tokens / 1_000_000) * price_per_1m, 4)
        # Approximate prompt caching: turn 1 at 100% rate, remaining turns at 10% cached read rate.
        cached_usd = round(((tokens_per_turn + tokens_per_turn * (safe_turns - 1) * 0.10) / 1_000_000) * price_per_1m, 4)
        projections.append(
            LoopCostProjection(
                model=model,
                context_window=window,
                input_usd_per_1m=price_per_1m,
                turns=safe_turns,
                overhead_pct_of_window=pct,
                total_overhead_tokens=total_tokens,
                projected_overhead_usd=usd,
                cached_overhead_usd=cached_usd,
            )
        )
    return projections
