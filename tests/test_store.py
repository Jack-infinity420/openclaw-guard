from __future__ import annotations

import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from openclaw_guard.rules import Alert
from openclaw_guard.store import AlertStore


def _alert(index: int) -> Alert:
    return Alert(
        rule_id="HC-RM-001",
        rule_name="递归强制删除系统或用户目录",
        severity="critical",
        category="destructive",
        session_id="session-concurrent",
        event_id=f"event-{index}",
        timestamp="2026-01-01T00:00:00.000Z",
        tool="exec",
        command="rm -rf /",
        path=None,
        evidence=f"match-{index}",
        tags=("T1485",),
        dedup_key=f"concurrent-{index}",
    )


class AuditChainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp.name) / "alerts.db"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_concurrent_store_instances_keep_linear_chain(self) -> None:
        stores = [AlertStore(self.db_path) for _ in range(4)]

        def write_range(offset: int) -> None:
            store = stores[offset]
            for index in range(offset * 20, offset * 20 + 20):
                store.record(_alert(index))

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(write_range, range(4)))

        result = AlertStore(self.db_path).verify_chain()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["entries"], 80)


if __name__ == "__main__":
    unittest.main()
