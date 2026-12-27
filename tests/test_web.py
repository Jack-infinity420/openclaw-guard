from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from openclaw_guard.rules import Alert
from openclaw_guard.store import AlertStore
from openclaw_guard.web import create_app


def _alert(
    dedup_key: str,
    *,
    rule_id: str,
    severity: str,
    session_id: str,
    command: str | None = None,
    evidence: str = "",
    timestamp: str = "2026-01-01T00:00:00.000Z",
) -> Alert:
    return Alert(
        rule_id=rule_id,
        rule_name=f"Rule {rule_id}",
        severity=severity,
        category="test-category",
        session_id=session_id,
        event_id=f"event-{dedup_key}",
        timestamp=timestamp,
        tool="exec",
        command=command,
        path=None,
        evidence=evidence,
        tags=("test",),
        dedup_key=dedup_key,
    )


class WebTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "alerts.db"
        self.sessions_dir = Path(self._tmp.name) / "sessions"
        self.sessions_dir.mkdir()
        events = [
            {
                "type": "session",
                "id": "session-one",
                "timestamp": "2026-01-02T10:00:00.000Z",
                "cwd": "/home/test",
                "version": "2026.4.2",
            },
            {
                "type": "message",
                "id": "msg-1",
                "timestamp": "2026-01-02T10:00:01.000Z",
                "message": {
                    "role": "user",
                    "content": [{"type": "text", "text": "please inspect the config"}],
                },
            },
            {
                "type": "message",
                "id": "msg-2",
                "timestamp": "2026-01-02T10:00:02.000Z",
                "message": {
                    "role": "assistant",
                    "content": [
                        {"type": "thinking", "thinking": "hidden secret reasoning"},
                        {"type": "text", "text": "running command"},
                        {
                            "type": "toolCall",
                            "id": "call-1",
                            "name": "exec",
                            "arguments": {
                                "command": "rm -rf / --token=sk-secret12345678",
                            },
                        },
                    ],
                },
            },
            {
                "type": "message",
                "id": "msg-3",
                "timestamp": "2026-01-02T10:00:03.000Z",
                "message": {
                    "role": "toolResult",
                    "toolCallId": "call-1",
                    "toolName": "exec",
                    "details": {"status": "completed", "exitCode": 0},
                },
            },
        ]
        (self.sessions_dir / "session-one.jsonl").write_text(
            "\n".join(json.dumps(event) for event in events) + "\n",
            encoding="utf-8",
        )
        store = AlertStore(self.db_path)
        store.record(
            _alert(
                "k-critical",
                rule_id="HC-RM-001",
                severity="critical",
                session_id="session-one",
                command="rm -rf /",
                evidence="rm -rf /",
                timestamp="2026-01-02T10:00:00.000Z",
            )
        )
        store.record(
            _alert(
                "k-critical",
                rule_id="HC-RM-001",
                severity="critical",
                session_id="session-one",
                command="rm -rf /",
                evidence="rm -rf / again",
                timestamp="2026-01-02T10:05:00.000Z",
            )
        )
        store.record(
            _alert(
                "k-cold",
                rule_id="CC-TOKEN-001",
                severity="medium",
                session_id="session-two",
                evidence="token usage exceeded baseline",
                timestamp="2026-01-03T12:00:00.000Z",
            )
        )
        store.record(
            _alert(
                "k-info",
                rule_id="HC-EXEC-FAIL-011",
                severity="info",
                session_id="session-one",
                command="ls -la",
                evidence="status=failed exit=1",
                timestamp="2026-01-01T09:00:00.000Z",
            )
        )
        self.app = create_app(self.db_path, self.sessions_dir)
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_index_and_health(self) -> None:
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("OpenClaw Guard", response.get_data(as_text=True))

        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["db"], str(self.db_path))

    def test_stats_include_channels_rules_and_timeline(self) -> None:
        response = self.client.get("/api/stats")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["total_alerts"], 3)
        self.assertEqual(data["total_events"], 4)
        self.assertEqual(data["audit_entries"], 4)
        self.assertEqual(data["sessions"], 2)
        self.assertEqual(data["by_severity"]["critical"], 2)
        self.assertEqual(data["by_channel"], {"hot": 3, "cold": 1})
        self.assertEqual(data["by_rule"][0]["rule_id"], "HC-RM-001")
        self.assertEqual(data["by_rule"][0]["events"], 2)
        self.assertEqual(data["timeline"][-1]["date"], "2026-01-03")

    def test_alert_list_filters_and_pagination(self) -> None:
        response = self.client.get("/api/alerts?limit=2")
        data = response.get_json()
        self.assertEqual(data["total"], 3)
        self.assertEqual(len(data["items"]), 2)

        response = self.client.get("/api/alerts?limit=2&offset=2")
        data = response.get_json()
        self.assertEqual(len(data["items"]), 1)

        response = self.client.get("/api/alerts?severity=critical")
        data = response.get_json()
        self.assertEqual(len(data["items"]), 1)
        self.assertEqual(data["items"][0]["count"], 2)

        response = self.client.get("/api/alerts?channel=cold")
        data = response.get_json()
        self.assertEqual(len(data["items"]), 1)
        self.assertEqual(data["items"][0]["rule_id"], "CC-TOKEN-001")
        self.assertEqual(data["items"][0]["channel"], "cold")

        response = self.client.get("/api/alerts?session_id=session-one")
        data = response.get_json()
        self.assertEqual(data["total"], 2)

        response = self.client.get("/api/alerts?q=token")
        data = response.get_json()
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["items"][0]["dedup_key"], "k-cold")

    def test_alert_detail_and_errors(self) -> None:
        response = self.client.get("/api/alerts/k-critical")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["channel"], "hot")
        self.assertEqual(data["last_evidence"], "rm -rf / again")

        response = self.client.get("/api/alerts/missing")
        self.assertEqual(response.status_code, 404)

        response = self.client.get("/api/alerts?severity=urgent")
        self.assertEqual(response.status_code, 400)
        response = self.client.get("/api/alerts?channel=warm")
        self.assertEqual(response.status_code, 400)

    def test_audit_chain_verifies_and_detects_tampering(self) -> None:
        response = self.client.get("/api/audit/verify")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["entries"], 4)
        self.assertIsNone(data["broken_at"])

        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                "UPDATE audit_entries SET payload = payload || ' ' WHERE seq = 2"
            )
            conn.commit()
        finally:
            conn.close()

        response = self.client.get("/api/audit/verify")
        data = response.get_json()
        self.assertFalse(data["ok"])
        self.assertEqual(data["broken_at"], 2)
        self.assertEqual(data["reason"], "record_hash mismatch")

    def test_rescan_does_not_append_chain_entries(self) -> None:
        store = AlertStore(self.db_path)
        store.record(
            _alert(
                "k-critical",
                rule_id="HC-RM-001",
                severity="critical",
                session_id="session-one",
                command="rm -rf /",
                evidence="rescan",
            ),
            increment=False,
        )
        self.assertEqual(store.verify_chain()["entries"], 4)
        self.assertEqual(store.stats()["total_events"], 4)

    def test_alert_status_update_filter_and_audit(self) -> None:
        response = self.client.post(
            "/api/alerts/k-critical/status", json={"status": "ack"}
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["item"]["status"], "ack")
        self.assertIsNotNone(data["item"]["status_updated_at"])

        response = self.client.get("/api/alerts?status=ack")
        data = response.get_json()
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["items"][0]["dedup_key"], "k-critical")

        detail = self.client.get("/api/alerts/k-critical").get_json()
        self.assertEqual(detail["status"], "ack")
        self.assertEqual(detail["audit"][0]["action"], "status")

        chain = self.client.get("/api/audit/verify").get_json()
        self.assertTrue(chain["ok"])
        self.assertEqual(chain["entries"], 5)
        self.assertEqual(len(chain["recent"]), 5)

        invalid = self.client.post(
            "/api/alerts/k-critical/status", json={"status": "warm"}
        )
        self.assertEqual(invalid.status_code, 400)
        missing = self.client.post(
            "/api/alerts/missing/status", json={"status": "ack"}
        )
        self.assertEqual(missing.status_code, 404)

    def test_min_severity_filter(self) -> None:
        high = self.client.get("/api/alerts?min_severity=high").get_json()
        self.assertEqual(high["total"], 1)
        medium = self.client.get("/api/alerts?min_severity=medium").get_json()
        self.assertEqual(medium["total"], 2)
        invalid = self.client.get("/api/alerts?min_severity=urgent")
        self.assertEqual(invalid.status_code, 400)

    def test_evaluation_report_endpoint(self) -> None:
        missing = self.client.get("/api/evaluation")
        self.assertEqual(missing.status_code, 404)
        report = Path(self.app.config["GUARD_EVALUATION"])
        report.write_text(json.dumps({
            "schema_version": 1, "complete": True, "datasets": [],
            "security_metrics": {"methods": {}},
        }), encoding="utf8")
        response = self.client.get("/api/evaluation")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["complete"])
        self.assertTrue(self.client.get("/api/health").get_json()["evaluation_available"])
        report.write_text("not-json", encoding="utf8")
        self.assertEqual(self.client.get("/api/evaluation").status_code, 500)

    def test_sessions_list_and_replay(self) -> None:
        sessions = self.client.get("/api/sessions").get_json()
        self.assertTrue(sessions["sessions_available"])
        by_id = {item["session_id"]: item for item in sessions["items"]}
        self.assertIn("session-one", by_id)
        self.assertEqual(sessions["overall_total"], 2)
        second_page = self.client.get("/api/sessions?limit=1&offset=1").get_json()
        self.assertEqual(len(second_page["items"]), 1)
        self.assertEqual(second_page["total"], 2)
        filtered = self.client.get("/api/sessions?q=session-two").get_json()
        self.assertEqual(filtered["total"], 1)
        self.assertEqual(filtered["items"][0]["session_id"], "session-two")
        self.assertEqual(self.client.get("/api/sessions?dataset=invalid").status_code, 400)
        self.assertTrue(by_id["session-one"]["replay_available"])
        self.assertEqual(by_id["session-one"]["alerts"], 2)
        self.assertEqual(by_id["session-one"]["risk"], "critical")

        detail = self.client.get("/api/sessions/session-one").get_json()
        self.assertEqual(detail["summary"]["alerts"], 2)
        self.assertEqual(detail["summary"]["events"], 3)
        replay = detail["replay"]
        self.assertTrue(replay["available"])
        self.assertEqual(replay["meta"]["cwd"], "/home/test")
        self.assertIn("exec", replay["meta"]["tools"])
        types = [item["type"] for item in replay["items"]]
        self.assertIn("user", types)
        self.assertIn("tool", types)
        self.assertIn("result", types)
        body = json.dumps(replay, ensure_ascii=False)
        self.assertNotIn("sk-secret12345678", body)
        self.assertNotIn("hidden secret reasoning", body)
        self.assertIn("token=***", body)

        missing = self.client.get("/api/sessions/not-a-session")
        self.assertEqual(missing.status_code, 404)

    def test_session_event_count_ignores_malformed_records(self) -> None:
        path = self.sessions_dir / "session-three.jsonl"
        path.write_text(
            '{"type":"session","id":"session-three"}\n'
            '{broken json}\n'
            '[]\n'
            '{"type":"message","id":"m","message":{"role":"user","content":[]}}\n',
            encoding="utf-8",
        )

        listing = self.client.get("/api/sessions").get_json()
        row = next(item for item in listing["items"] if item["session_id"] == "session-three")
        detail = self.client.get("/api/sessions/session-three").get_json()
        self.assertEqual(row["event_count"], 2)
        self.assertEqual(detail["summary"]["event_count"], 2)
        self.assertEqual(detail["replay"]["meta"]["malformed"], 2)

    def test_replay_skips_excessively_nested_json(self) -> None:
        path = self.sessions_dir / "session-nested.jsonl"
        path.write_text(
            '{"type":"session","id":"session-nested"}\n'
            + "[" * 10000 + "]" * 10000
            + "\n",
            encoding="utf-8",
        )

        response = self.client.get("/api/sessions/session-nested")
        self.assertEqual(response.status_code, 200)
        replay = response.get_json()["replay"]
        self.assertTrue(replay["available"])
        self.assertEqual(replay["meta"]["raw_events"], 1)
        self.assertEqual(replay["meta"]["malformed"], 1)

    def test_legacy_database_gets_status_columns(self) -> None:
        legacy = Path(self._tmp.name) / "legacy.db"
        conn = sqlite3.connect(legacy)
        try:
            conn.execute(
                """
                CREATE TABLE alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    dedup_key TEXT NOT NULL UNIQUE,
                    rule_id TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    first_event_id TEXT,
                    last_event_id TEXT,
                    first_timestamp TEXT,
                    last_timestamp TEXT,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    tool TEXT,
                    command TEXT,
                    path TEXT,
                    evidence TEXT,
                    last_evidence TEXT,
                    tags TEXT NOT NULL DEFAULT '[]',
                    count INTEGER NOT NULL DEFAULT 1
                )
                """
            )
            conn.execute(
                """
                INSERT INTO alerts (
                    dedup_key, rule_id, rule_name, severity, category, session_id,
                    first_seen, last_seen, evidence, tags, count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', 1)
                """,
                (
                    "legacy-key", "HC-RM-001", "legacy", "high", "destructive",
                    "legacy-session", "2026-01-01T00:00:00+00:00",
                    "2026-01-01T00:00:00+00:00", "legacy evidence",
                ),
            )
            conn.commit()
        finally:
            conn.close()

        store = AlertStore(legacy)
        item = store.get("legacy-key")
        self.assertIsNotNone(item)
        self.assertEqual(item["status"], "new")
        updated = store.set_status("legacy-key", "ack")
        self.assertEqual(updated["status"], "ack")
        self.assertTrue(store.verify_chain()["ok"])

    def test_rules_catalog(self) -> None:
        response = self.client.get("/api/rules")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertTrue(data["available"])
        self.assertEqual(len(data["items"]), 13)
        self.assertEqual(data["items"][0]["id"], "HC-RM-001")
        self.assertIn("hits", data["items"][0])


if __name__ == "__main__":
    unittest.main()
