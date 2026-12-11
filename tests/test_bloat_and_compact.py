"""Unit tests for context bloat analysis, tool shadowing, and schema compaction."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ctxguard.bloat import analyze_bloat
from ctxguard.compact import build_progressive_catalog, compact_tools
from ctxguard.models import ParsedBundle, ToolSpec


class TestBloatAndCompact(unittest.TestCase):
    def _make_verbose_tools(self, count: int = 4) -> list[ToolSpec]:
        tools: list[ToolSpec] = []
        for i in range(count):
            tools.append(
                ToolSpec(
                    name=f"analytics_query_tool_{i}",
                    description=(
                        "This tool allows you to run comprehensive analytical SQL queries over enterprise warehouse tables. "
                        "Please note that you should carefully format filters, timestamps, and pagination cursors. " * 4
                    ),
                    input_schema={
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "properties": {
                            "query": {
                                "type": "string",
                                "title": "Query",
                                "description": "Full SQL query string to run against the warehouse cluster. " * 4,
                                "examples": ["SELECT * FROM events LIMIT 10", "SELECT count(*) FROM users"],
                            }
                        },
                    },
                    source_file="tools.json",
                    server_name="warehouse",
                )
            )
        return tools

    def test_detects_bloat_and_duplicate_tool_name(self) -> None:
        t1 = ToolSpec(name="search_docs", description="Search documentation.", input_schema={}, source_file="a.json", server_name="srv1")
        t2 = ToolSpec(name="search_docs", description="Search project docs.", input_schema={}, source_file="b.json", server_name="srv2")
        bundle = ParsedBundle(tools=[t1, t2, *self._make_verbose_tools(3)], scanned_files=["a.json"])
        _, _, findings = analyze_bloat(bundle, warn_total_tokens=200, high_total_tokens=500, warn_single_tool_tokens=80)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("CG-CTX-001", rule_ids)
        self.assertIn("CG-CTX-002", rule_ids)
        self.assertIn("CG-CTX-003", rule_ids)

    def test_schema_compaction_reduces_tokens(self) -> None:
        tools = self._make_verbose_tools(5)
        compacted = compact_tools(tools, level="aggressive")
        stats = compacted["stats"]
        self.assertLess(stats["after_tokens"], stats["before_tokens"])
        self.assertGreater(stats["reduction_pct"], 25.0)
        self.assertNotIn("$schema", compacted["tools"][0]["inputSchema"])

    def test_progressive_catalog_slashes_active_prompt_tokens(self) -> None:
        tools = self._make_verbose_tools(10)
        catalog = build_progressive_catalog(tools)
        self.assertEqual(len(catalog["active_meta_tools"]), 2)
        self.assertEqual(len(catalog["lazy_catalog"]), 10)
        self.assertGreater(catalog["stats"]["reduction_pct"], 50.0)


if __name__ == "__main__":
    unittest.main()
