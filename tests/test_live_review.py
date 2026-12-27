from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import os

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from openclaw_guard.hot import HotEngine
from openclaw_guard.monitor import CountOnly, Observer, publish, probe, read_status, utc
from openclaw_guard.prepare_demo import prepare, public_excerpt
from openclaw_guard.sessions import change_summary
from openclaw_guard.web import create_app


class ReviewTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)
        prepare(self.out)
        self.auth = ("review", "only-test-data")
        env = patch.dict(os.environ, {
            "GUARD_REVIEW": "1",
            "GUARD_REVIEW_SHA256": hashlib.sha256(self.auth[1].encode()).hexdigest(),
            "GUARD_LIVE_STATUS": str(self.out / "live.json"),
        })
        env.start()
        self.addCleanup(env.stop)
        self.client = create_app(self.out / "review.db", self.out / "samples").test_client()

    def test_access_boundary(self):
        for path in ("/", "/static/app.js", "/api/sessions", "/api/health", "/api/live", "/api/stats"):
            self.assertEqual(401, self.client.get(path).status_code)
        self.assertEqual(401, self.client.get("/", auth=("review", "wrong")).status_code)
        self.assertEqual(403, self.client.post("/api/alerts/whatever/status", auth=self.auth,
                                               json={"status": "ack"}).status_code)
        self.assertEqual(403, self.client.post("/api/cases/normal-session/run",
                         auth=self.auth, headers={"Origin":"https://foreign.example"}).status_code)
        for path in ("/", "/api/health", "/api/rules", "/api/alerts", "/api/live",
                     "/api/sessions/fixture-normal-session"):
            res = self.client.get(path, auth=self.auth)
            self.assertEqual(200, res.status_code)
            self.assertNotIn(self.out.name, res.get_data(as_text=True))

    def test_configurable_username(self):
        with patch.dict(os.environ, {"GUARD_REVIEW_USERNAME": "reviewer-a"}):
            client = create_app(self.out / "review.db", self.out / "samples").test_client()
        self.assertEqual(401, client.get("/", auth=self.auth).status_code)
        self.assertEqual(200, client.get("/", auth=("reviewer-a", self.auth[1])).status_code)

    def test_extra_review_users(self):
        extra = {"test-user-2": hashlib.sha256(b"second-test-password").hexdigest()}
        with patch.dict(os.environ, {"GUARD_REVIEW_EXTRA_USERS_JSON": json.dumps(extra)}):
            client = create_app(self.out / "review.db", self.out / "samples").test_client()
        self.assertEqual(200, client.get("/", auth=self.auth).status_code)
        self.assertEqual(200, client.get("/", auth=("test-user-2", "second-test-password")).status_code)
        self.assertEqual(401, client.get("/", auth=("test-user-2", "wrong")).status_code)
        self.assertEqual(401, client.get("/", auth=("unknown", "second-test-password")).status_code)
        self.assertEqual(403, client.post("/api/alerts/whatever/status", auth=("test-user-2", "second-test-password"), json={"status": "ack"}).status_code)
        self.assertEqual(200, client.post("/api/cases/normal-session/run", auth=("test-user-2", "second-test-password")).status_code)
        with self.assertRaises(ValueError), patch.dict(os.environ, {"GUARD_REVIEW_EXTRA_USERS_JSON": "not-json"}):
            create_app(self.out / "review.db", self.out / "samples")

    def test_requires_designated_demo_directory(self):
        with self.assertRaises(ValueError):
            create_app(self.out / "review.db", self.out)
        with self.assertRaises(ValueError), patch.dict(os.environ, {"GUARD_REVIEW_SHA256": ""}):
            create_app(self.out / "review.db", self.out / "samples")

    def test_consistency_and_isolation(self):
        result = self.client.get("/api/sessions", auth=self.auth).json
        self.assertEqual(result["total"], 4)
        self.assertEqual({x["session_id"]:x["alerts"] for x in result["items"]}, {
            "fixture-normal-session": 0, "fixture-policy-risk": 1,
            "fixture-evidence-dedup": 1, "fixture-statistical-anomaly": 1})
        original = self.client.get("/api/stats", auth=self.auth).json
        for row in result["items"]:
            detail = self.client.get("/api/sessions/" + row["session_id"], auth=self.auth).json
            self.assertEqual(len(detail["alerts"]), row["alerts"])
            self.assertTrue(detail["replay"]["available"])
            self.assertEqual("sample", detail["replay"]["source"])
            self.assertEqual(row["events"], detail["summary"]["events"])
        for case in self.client.get("/api/cases", auth=self.auth).json["cases"]:
            res = self.client.post("/api/cases/" + case["id"] + "/run", auth=self.auth)
            self.assertEqual(res.status_code, 200)
        self.assertEqual(self.client.get("/api/stats", auth=self.auth).json, original)

    def test_live_timeout(self):
        path = self.out / "live.json"
        self.assertIsNone(read_status(path)["gateway"]["ready"])
        self.assertEqual("offline", read_status(None)["mode"])
        now = datetime.now(timezone.utc).timestamp()
        publish(path, {"checked_at":utc(now), "gateway":{"live":True, "ready":False,
                 "token":"hidden"}, "collector":{"state":"idle"}, "sessions":{"total":42}})
        result = self.client.get("/api/live", auth=self.auth).json
        self.assertFalse(result["gateway"]["ready"])
        self.assertNotIn("token", result["gateway"])
        self.assertEqual(result["sessions"]["total"], 42)
        self.assertIsNone(read_status(path, now+20)["gateway"]["live"])
        path.write_text("{broken")
        self.assertEqual(read_status(path)["collector"]["state"], "unknown")

    def test_review_requires_existing_db_and_authentic_marker(self):
        marker = self.out / ".review-only"
        original = marker.read_text(encoding="utf8")
        marker.write_text("unrelated marker\n", encoding="utf8")
        with self.assertRaises(ValueError):
            create_app(self.out / "review.db", self.out / "samples")

        marker.write_text(original, encoding="utf8")
        (self.out / "review.db").rename(self.out / "missing.db")
        with self.assertRaises(ValueError):
            create_app(self.out / "review.db", self.out / "samples")

    def test_unavailable_gateway_without_json_is_offline(self):
        with patch("openclaw_guard.monitor.http.client.HTTPConnection") as client:
            response = client.return_value.getresponse.return_value
            response.status = 503
            response.read.return_value = b"temporarily unavailable"
            self.assertEqual(probe(1), {"live": False, "ready": False})

    def test_future_mtime_is_not_current_activity(self):
        folder = self.out / "future"
        folder.mkdir()
        path = folder / "future.jsonl"
        path.write_text('{"type":"session","id":"future"}\n', encoding="utf8")
        now = datetime.now(timezone.utc).timestamp()
        future = now + 3600
        os.utime(path, (future, future))
        reader = Observer(folder, HotEngine([], CountOnly()))
        with patch("openclaw_guard.monitor.time.time", return_value=now):
            result = reader.poll()
        self.assertEqual(result["collector"]["state"], "idle")
        self.assertEqual(result["sessions"]["updated_24h"], 0)

    def test_native_and_sidecars_and_rotation(self):
        folder = self.out / "native"
        folder.mkdir()
        session_uuid = "-".join(("01234567", "89ab", "cdef", "0123", "456789abcdef"))
        path = folder / f"{session_uuid}-topic-12.jsonl"
        path.write_text('{"type":"session","id":"private"}\n')
        (folder / "attachment.jsonl").write_text('{"type":"session.started"}\n')
        (folder / f"{session_uuid}.jsonl").write_text('{"type":"other"}\n')
        reader = Observer(folder, HotEngine([], CountOnly()), native_names=True)
        first = reader.poll()
        self.assertEqual(1, first["sessions"]["total"])
        self.assertEqual(2, first["sessions"]["other_files"])
        self.assertNotIn("private", json.dumps(first))
        with path.open("a") as f:
            f.write('{"type":"mes')
        self.assertEqual(1, reader.poll()["collector"]["events"])
        with path.open("a") as f:
            f.write('sage"}\n')
        self.assertEqual(2, reader.poll()["collector"]["events"])
        self.assertEqual(2, reader.poll()["collector"]["events"])
        path.unlink()
        self.assertEqual(0, reader.poll()["sessions"]["total"])
        self.assertFalse(reader.engine._tailers)

    def test_upstream_failures(self):
        with patch("openclaw_guard.monitor.http.client.HTTPConnection") as client:
            client.return_value.request.side_effect = TimeoutError()
            self.assertEqual(probe(1), {"live":None, "ready":None})
            client.return_value.request.side_effect = ConnectionRefusedError()
            self.assertEqual(probe(1), {"live":False, "ready":False})

    def test_safe_diff_and_public_excerpt(self):
        self.assertEqual("新增 2 行 · 删除 1 行", change_summary("--- a\n+++ b\n+one\n+two\n-private"))
        p = self.out / "samples/fixture-normal-session.jsonl"
        events = json.dumps(public_excerpt(p, "public-test"), ensure_ascii=False)
        for text in ("guide.txt","演示工作区","fixture-normal-session"):
            self.assertNotIn(text, events)
