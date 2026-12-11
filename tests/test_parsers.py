"""Unit tests for MCP, OpenAI, OpenAPI, and instruction file parsers."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ctxguard.parsers import parse_target


class TestParsers(unittest.TestCase):
    def test_parses_mcp_openai_openapi_and_instructions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".mcp.json").write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "fs": {"command": "npx", "args": ["-y", "@mcp/fs@1.0.0", "./docs"]},
                            "api": {"url": "https://mcp.example.com/sse"},
                        }
                    }
                ),
                encoding="utf-8",
            )
            (root / "openai_tools.json").write_text(
                json.dumps(
                    [
                        {
                            "type": "function",
                            "function": {
                                "name": "get_weather",
                                "description": "Get forecast for a city.",
                                "parameters": {"type": "object", "properties": {"city": {"type": "string"}}},
                            },
                        }
                    ]
                ),
                encoding="utf-8",
            )
            (root / "openapi_spec.json").write_text(
                json.dumps(
                    {
                        "openapi": "3.0.3",
                        "info": {"title": "Orders API"},
                        "paths": {
                            "/orders/{id}": {
                                "get": {
                                    "operationId": "getOrder",
                                    "summary": "Fetch order by ID",
                                    "parameters": [
                                        {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}
                                    ],
                                }
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            (root / "AGENTS.md").write_text("# Rules\nBe concise.\n", encoding="utf-8")

            bundle = parse_target(root)
            self.assertEqual(len(bundle.servers), 2)
            self.assertEqual({t.name for t in bundle.tools}, {"get_weather", "getOrder"})
            self.assertEqual(len(bundle.instructions), 1)
            self.assertEqual(bundle.parse_errors, [])

    def test_exclude_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ex = root / "examples"
            ex.mkdir()
            (ex / "mcp.json").write_text('{"mcpServers": {"a": {"command": "npx"}}}', encoding="utf-8")
            (root / "AGENTS.md").write_text("Clean instructions.", encoding="utf-8")

            bundle = parse_target(root, exclude=("examples",))
            self.assertEqual(len(bundle.servers), 0)
            self.assertEqual(len(bundle.instructions), 1)


if __name__ == "__main__":
    unittest.main()
