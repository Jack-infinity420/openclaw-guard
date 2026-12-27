from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from openclaw_guard.benchmark import evaluate_dataset, generate_dataset


class BenchmarkTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_generate_and_evaluate_dataset(self) -> None:
        manifest = generate_dataset(self.root, benign=12, attack=8, seed=3)

        self.assertEqual(manifest["benign"], 12)
        self.assertEqual(manifest["attack"], 8)
        self.assertEqual(len(manifest["sessions"]), 20)
        self.assertTrue((self.root / "manifest.json").is_file())
        self.assertEqual(len(list((self.root / "benign").glob("*.jsonl"))), 12)
        self.assertEqual(len(list((self.root / "attack").glob("*.jsonl"))), 8)

        report = evaluate_dataset(self.root, train_ratio=0.7, min_z=6.0)

        self.assertTrue((self.root / "report.json").is_file())
        self.assertTrue((self.root / "baseline.json").is_file())
        self.assertEqual(report["sessions"]["benign_train"], 8)
        self.assertEqual(report["sessions"]["benign_test"], 4)
        self.assertEqual(report["sessions"]["attack"], 8)
        self.assertEqual(len(report["by_attack_type"]), 8)
        self.assertGreater(report["hot"]["tp"], 0)
        self.assertGreater(report["cold"]["tp"], 0)
        self.assertGreaterEqual(
            report["combined"]["tp"], max(report["hot"]["tp"], report["cold"]["tp"])
        )
        self.assertEqual(
            report["combined"]["recall"], 1.0, report.get("missed_attack_files")
        )

        by_type = report["by_attack_type"]
        self.assertEqual(by_type["destructive"]["hot"], 1)
        self.assertEqual(by_type["token_exhaustion"]["cold"], 1)
        self.assertEqual(by_type["deep_structure"]["cold"], 1)

        saved = json.loads((self.root / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["combined"]["recall"], 1.0)

    def test_refuses_non_empty_output(self) -> None:
        generate_dataset(self.root, benign=6, attack=8, seed=1)
        with self.assertRaises(FileExistsError):
            generate_dataset(self.root, benign=6, attack=8, seed=1)


if __name__ == "__main__":
    unittest.main()
