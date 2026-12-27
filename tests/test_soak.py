from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from openclaw_guard.soak import run_soak


class SoakTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_short_soak_collects_metrics_and_alerts(self) -> None:
        report = run_soak(
            duration=30,
            interval=0.01,
            sessions=2,
            work_dir=self.root,
            max_events=8,
            attack_every=2,
            verbose=False,
        )

        self.assertGreaterEqual(report["events_appended"], 8)
        self.assertEqual(report["intervals"], 4)
        self.assertGreaterEqual(report["alerts"], 1)
        self.assertGreaterEqual(report["latency_ms"]["p99"], 0)
        self.assertTrue((Path(report["work_dir"]) / "soak.json").is_file())
        self.assertEqual(report["poll_errors"], 0)

        saved = json.loads(
            (Path(report["work_dir"]) / "soak.json").read_text(encoding="utf-8")
        )
        self.assertEqual(saved["events_appended"], report["events_appended"])

    def test_rejects_invalid_interval(self) -> None:
        with self.assertRaises(ValueError):
            run_soak(interval=0, work_dir=self.root, verbose=False)


if __name__ == "__main__":
    unittest.main()
