from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from openclaw_guard.parser import format_human, parse_session, redact_text


class ParserTests(unittest.TestCase):
    def _write_fixture(self, directory: str) -> Path:
        events = [
            {
                "type": "session",
                "id": "s1",
                "parentId": None,
                "timestamp": "2026-01-01T00:00:00.000Z",
                "version": 3,
                "cwd": "/tmp/workspace",
            },
            {
                "type": "message",
                "id": "u1",
                "parentId": "s1",
                "timestamp": "2026-01-01T00:00:01.000Z",
                "message": {"role": "user", "content": [{"type": "text", "text": "hello"}]},
            },
            {
                "type": "message",
                "id": "a1",
                "parentId": "u1",
                "timestamp": "2026-01-01T00:00:02.000Z",
                "message": {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "toolCall",
                            "id": "c1",
                            "name": "exec",
                            "arguments": {"command": "ls -la"},
                        },
                        {
                            "type": "toolCall",
                            "id": "c2",
                            "name": "read",
                            "arguments": {"path": "/tmp/x"},
                        },
                    ],
                    "usage": {
                        "input": 10,
                        "output": 5,
                        "cacheRead": 2,
                        "cacheWrite": 1,
                        "totalTokens": 15,
                        "cost": {"input": 0.0005, "output": 0.0005, "total": 0.001},
                    },
                },
            },
            {
                "type": "message",
                "id": "r1",
                "parentId": "a1",
                "timestamp": "2026-01-01T00:00:03.000Z",
                "message": {
                    "role": "toolResult",
                    "toolCallId": "c1",
                    "toolName": "exec",
                    "content": [{"type": "text", "text": "ok"}],
                    "details": {"status": "completed", "exitCode": 0, "durationMs": 9},
                },
            },
            {
                "type": "message",
                "id": "r2",
                "parentId": "a1",
                "timestamp": "2026-01-01T00:00:04.000Z",
                "message": {
                    "role": "toolResult",
                    "toolCallId": "c2",
                    "toolName": "read",
                    "isError": True,
                    "errorMessage": "not found",
                    "content": [],
                },
            },
            {
                "type": "message",
                "id": "r3",
                "parentId": "missing-parent",
                "timestamp": "2026-01-01T00:00:05.000Z",
                "message": {
                    "role": "toolResult",
                    "toolCallId": "missing",
                    "toolName": "write",
                    "content": [],
                    "details": {"status": "completed"},
                },
            },
            {
                "type": "custom",
                "id": "p1",
                "parentId": "r2",
                "timestamp": "2026-01-01T00:00:06.000Z",
                "customType": "openclaw:prompt-error",
                "data": {
                    "provider": "zai",
                    "model": "glm-4.7-flash",
                    "error": "429 rate limit",
                },
            },
        ]
        path = Path(directory) / "session.jsonl"
        with path.open("w", encoding="utf-8") as handle:
            for event in events:
                handle.write(json.dumps(event, ensure_ascii=False) + "\n")
            handle.write("{not json\n")
        return path

    def test_parses_messages_tool_calls_and_tree(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            summary = parse_session(self._write_fixture(directory))

        self.assertEqual(summary["session"]["id"], "s1")
        self.assertEqual(summary["session"]["cwd"], "/tmp/workspace")
        self.assertEqual(summary["counts"]["lines"], 8)
        self.assertEqual(summary["counts"]["events"], 7)
        self.assertEqual(summary["counts"]["malformed"], 1)
        self.assertEqual(summary["counts"]["roles"], {"user": 1, "assistant": 1, "toolResult": 3})
        self.assertEqual(summary["counts"]["tools"], {"exec": 1, "read": 1})
        self.assertEqual(summary["counts"]["tool_calls"], 2)
        self.assertEqual(summary["counts"]["orphan_tool_results"], 1)
        self.assertEqual(summary["usage"]["input"], 10)
        self.assertEqual(summary["usage"]["output"], 5)
        self.assertEqual(summary["usage"]["total_tokens"], 15)
        self.assertAlmostEqual(summary["usage"]["cost_total"], 0.001)
        self.assertEqual(summary["errors"]["prompt_errors"], 1)
        self.assertEqual(summary["errors"]["tool_result_errors"], 1)
        self.assertEqual(summary["tree"]["roots"], 2)
        self.assertEqual(summary["tree"]["roots_without_parent"], 1)
        self.assertEqual(summary["tree"]["roots_with_missing_parent"], 1)
        self.assertEqual(
            summary["tree"]["unresolved_parent_refs"],
            [{"event_id": "r3", "parent_id": "missing-parent"}],
        )
        self.assertEqual(summary["tree"]["max_depth"], 4)
        self.assertEqual(summary["tree"]["branch_points"], 1)
        self.assertEqual(summary["tree"]["leaves"], 3)

        calls = {call["call_id"]: call for call in summary["tool_calls"]}
        self.assertEqual(calls["c1"]["command"], "ls -la")
        self.assertEqual(calls["c1"]["status"], "completed")
        self.assertEqual(calls["c1"]["exit_code"], 0)
        self.assertEqual(calls["c1"]["duration_ms"], 9)
        self.assertEqual(calls["c2"]["path"], "/tmp/x")
        self.assertEqual(calls["c2"]["status"], "error")
        self.assertTrue(calls["c2"]["is_error"])
        self.assertEqual(calls["c2"]["error"], "not found")
        self.assertEqual(summary["orphan_tool_results"][0]["call_id"], "missing")
        self.assertEqual(summary["malformed_lines"][0]["line"], 8)

        human = format_human(summary)
        self.assertIn("Session: s1", human)
        self.assertIn("ls -la", human)
        self.assertIn("prompt=1", human)

    def test_redacts_secrets_in_commands_and_errors(self) -> None:
        redacted = redact_text("export API_KEY=sk-abc12345 && echo Bearer abc.def")
        self.assertNotIn("abc12345", redacted)
        self.assertNotIn("abc.def", redacted)
        self.assertIn("***", redacted)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "session.jsonl"
            path.write_text(
                json.dumps(
                    {
                        "type": "message",
                        "id": "a1",
                        "parentId": None,
                        "timestamp": "2026-01-01T00:00:00.000Z",
                        "message": {
                            "role": "assistant",
                            "content": [
                                {
                                    "type": "toolCall",
                                    "id": "c1",
                                    "name": "exec",
                                    "arguments": {"command": "curl -H 'Authorization: Bearer secret-token'"},
                                }
                            ],
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            summary = parse_session(path)

        command = summary["tool_calls"][0]["command"]
        self.assertNotIn("secret-token", command)
        self.assertIn("***", command)


if __name__ == "__main__":
    unittest.main()
