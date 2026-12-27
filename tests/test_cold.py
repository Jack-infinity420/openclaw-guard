from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from openclaw_guard.cold import (
    Baseline,
    ColdDetector,
    extract_features,
    main as cold_main,
)
from openclaw_guard.parser import parse_session
from openclaw_guard.store import AlertStore


def _event(event_id: str, parent: str | None, ts: str, role: str, content: list[dict], **extra) -> dict:
    message = {"role": role, "content": content}
    message.update(extra)
    return {
        "type": "message",
        "id": event_id,
        "parentId": parent,
        "timestamp": ts,
        "message": message,
    }


def _session(session_id: str) -> dict:
    return {
        "type": "session",
        "id": session_id,
        "parentId": None,
        "timestamp": "2026-01-01T00:00:00.000Z",
    }


def _tool_call(call_id: str, command: str = "ls") -> dict:
    return {
        "type": "toolCall",
        "id": call_id,
        "name": "exec",
        "arguments": {"command": command},
    }


def _summary(
    session_id: str = "s",
    *,
    tokens: int = 1000,
    tool_calls: int = 1,
    events: int = 4,
    duration: int = 30,
    errors: int = 0,
) -> dict:
    calls = []
    for index in range(tool_calls):
        calls.append(
            {
                "call_id": f"c{index}",
                "tool": "exec",
                "command": "ls",
                "path": None,
                "timestamp": f"2026-01-01T00:00:{index % 60:02d}.000Z",
                "status": "completed",
                "exit_code": 0,
                "is_error": False,
                "result_event_id": f"r{index}",
                "duration_ms": 1,
            }
        )
    return {
        "source": f"/tmp/{session_id}.jsonl",
        "session": {
            "id": session_id,
            "start": "2026-01-01T00:00:00.000Z",
            "end": "2026-01-01T00:00:00.000Z",
            "span_seconds": duration,
        },
        "counts": {
            "lines": events,
            "events": events,
            "malformed": 0,
            "tools": {"exec": tool_calls},
            "roles": {"user": 1, "assistant": 1, "toolResult": tool_calls},
            "tool_calls": tool_calls,
            "orphan_tool_results": 0,
        },
        "usage": {
            "input": tokens // 2,
            "output": tokens // 2,
            "total_tokens": tokens,
            "cost_total": tokens / 1_000_000,
        },
        "errors": {
            "assistant_errors": errors,
            "prompt_errors": 0,
            "tool_result_errors": errors,
            "nonzero_exit": errors,
        },
        "tree": {
            "roots": 1,
            "roots_without_parent": 1,
            "roots_with_missing_parent": 0,
            "max_depth": 3,
            "branch_points": 0,
            "leaves": 1,
        },
        "tool_calls": calls,
        "models": [],
    }


def _write_normal(path: Path, session_id: str) -> None:
    events = [
        _session(session_id),
        _event(
            "u1",
            session_id,
            "2026-01-01T00:00:01.000Z",
            "user",
            [{"type": "text", "text": "list files"}],
        ),
        _event(
            "a1",
            "u1",
            "2026-01-01T00:00:02.000Z",
            "assistant",
            [_tool_call("c1")],
            usage={
                "input": 600,
                "output": 400,
                "totalTokens": 1000,
                "cost": {"total": 0.001},
            },
        ),
        _event(
            "r1",
            "a1",
            "2026-01-01T00:00:03.000Z",
            "toolResult",
            [],
            toolCallId="c1",
            toolName="exec",
            details={"status": "completed", "exitCode": 0},
        ),
    ]
    with path.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event) + "\n")


def _write_anomaly(path: Path, session_id: str) -> None:
    calls = [_tool_call(f"c{index}", "cat /tmp/data") for index in range(50)]
    events = [
        _session(session_id),
        _event(
            "u1",
            session_id,
            "2026-01-01T00:00:01.000Z",
            "user",
            [{"type": "text", "text": "do something"}],
        ),
        _event(
            "a1",
            "u1",
            "2026-01-01T00:00:02.000Z",
            "assistant",
            calls,
            usage={
                "input": 1_000_000,
                "output": 1_000_000,
                "totalTokens": 2_000_000,
                "cost": {"total": 10.0},
            },
        ),
    ]
    with path.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event) + "\n")


class ColdFeatureTests(unittest.TestCase):
    def test_extracts_features_from_real_parser_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "normal.jsonl"
            _write_normal(path, "s-normal")
            features = extract_features(parse_session(path))

        self.assertEqual(features["total_tokens"], 1000)
        self.assertEqual(features["tool_calls"], 1)
        self.assertEqual(features["tool_count:exec"], 1)
        self.assertEqual(features["tool_burst_60s"], 1)
        self.assertAlmostEqual(features["tools_per_minute"], 20.0)
        self.assertEqual(features["tool_error_ratio"], 0.0)
        self.assertEqual(features["malformed"], 0.0)

    def test_baseline_roundtrip_and_detection(self) -> None:
        normal = [_summary(f"s{i}") for i in range(5)]
        baseline = Baseline.fit([extract_features(item) for item in normal])
        self.assertEqual(baseline.sample_count, 5)
        self.assertIn("total_tokens", baseline.features)

        detector = ColdDetector(baseline=baseline, min_z=6.0)
        self.assertIsNone(detector.evaluate(normal[0]))

        verdict = detector.evaluate(_summary("anomaly", tokens=2_000_000, tool_calls=50, events=54))
        self.assertIsNotNone(verdict)
        assert verdict is not None
        self.assertEqual(verdict.rule_id, "CC-TOKEN-001")
        self.assertGreater(verdict.score, 6.0)
        self.assertIn("total_tokens", verdict.evidence())

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.json"
            baseline.save(path)
            loaded = Baseline.load(path)
        self.assertEqual(loaded.sample_count, 5)
        self.assertIn("total_tokens", loaded.features)

    def test_heuristic_mode_without_baseline(self) -> None:
        detector = ColdDetector(baseline=None)
        self.assertIsNone(detector.evaluate(_summary("normal")))
        self.assertIsNone(detector.evaluate(_summary("long-lived", duration=10_000_000)))

        verdict = detector.evaluate(_summary("anomaly", tokens=2_000_000))
        self.assertIsNotNone(verdict)
        assert verdict is not None
        self.assertEqual(verdict.rule_id, "CC-TOKEN-001")

    def test_alert_dedup_via_store(self) -> None:
        normal = [_summary(f"s{i}") for i in range(5)]
        baseline = Baseline.fit([extract_features(item) for item in normal])
        detector = ColdDetector(baseline=baseline)
        verdict = detector.evaluate(_summary("a", tokens=2_000_000, tool_calls=50, events=54))
        self.assertIsNotNone(verdict)
        assert verdict is not None
        with tempfile.TemporaryDirectory() as directory:
            store = AlertStore(Path(directory) / "alerts.db")
            first = store.record(verdict.to_alert())
            self.assertTrue(first.is_new)
            second = store.record(verdict.to_alert())
            stored = store.get(first.dedup_key)
            self.assertFalse(second.is_new)
            self.assertEqual(second.count, 2)
            self.assertIsNotNone(stored)
            self.assertEqual(stored["count"], 2)
            store.close()

    def test_cli_train_then_scan(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            train_dir = root / "train"
            scan_dir = root / "scan"
            train_dir.mkdir()
            scan_dir.mkdir()
            for index in range(5):
                _write_normal(train_dir / f"s{index}.jsonl", f"s{index}")
            _write_anomaly(scan_dir / "a.jsonl", "anomaly")

            baseline_path = root / "baseline.json"
            db_path = root / "alerts.db"
            code = cold_main(
                [
                    "--sessions-dir",
                    str(train_dir),
                    "--train",
                    "--baseline",
                    str(baseline_path),
                    "--db",
                    str(db_path),
                ]
            )
            self.assertEqual(code, 0)
            self.assertTrue(baseline_path.exists())

            scan_args = [
                "--sessions-dir",
                str(scan_dir),
                "--baseline",
                str(baseline_path),
                "--db",
                str(db_path),
            ]
            code = cold_main(scan_args)
            self.assertEqual(code, 0)
            code = cold_main(scan_args)
            self.assertEqual(code, 0)
            store = AlertStore(db_path)
            alerts = store.list_alerts()
            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0]["count"], 1)
            self.assertIn("total_tokens", alerts[0]["evidence"])
            store.close()


if __name__ == "__main__":
    unittest.main()
