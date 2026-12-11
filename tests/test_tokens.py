"""Unit tests for token estimation and loop cost simulation."""

from __future__ import annotations

import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ctxguard.models import ToolSpec
from ctxguard.tokens import estimate_json_tokens, estimate_tool_tokens, estimate_tokens, simulate_loop_costs


class TestTokens(unittest.TestCase):
    def test_empty_and_basic_text(self) -> None:
        self.assertEqual(estimate_tokens(""), 0)
        self.assertGreater(estimate_tokens("Hello world, this is a simple sentence."), 5)

    def test_camel_case_and_json_scaling(self) -> None:
        small = estimate_json_tokens({"type": "object", "properties": {"id": {"type": "string"}}})
        large = estimate_json_tokens(
            {
                "type": "object",
                "properties": {
                    f"customPropertyName{i}": {"type": "string", "description": "Detailed field description."}
                    for i in range(10)
                },
            }
        )
        self.assertGreater(large, small * 4)

    def test_tool_tokens_breakdown(self) -> None:
        tool = ToolSpec(
            name="search_issues",
            description="Search repository issues by keyword and label.",
            input_schema={"type": "object", "properties": {"query": {"type": "string"}}},
            source_file="tools.json",
        )
        name_t, desc_t, schema_t, total_t = estimate_tool_tokens(tool)
        self.assertGreater(name_t, 0)
        self.assertGreater(desc_t, 0)
        self.assertGreater(schema_t, 0)
        self.assertEqual(total_t, name_t + desc_t + schema_t + 6)

    def test_loop_cost_simulation(self) -> None:
        projections = simulate_loop_costs(10_000, turns=20)
        self.assertGreaterEqual(len(projections), 4)
        for p in projections:
            self.assertEqual(p.total_overhead_tokens, 200_000)
            self.assertGreater(p.projected_overhead_usd, 0.0)


if __name__ == "__main__":
    unittest.main()
