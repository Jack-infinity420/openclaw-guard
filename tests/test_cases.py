from concurrent.futures import ThreadPoolExecutor
import sys
from pathlib import Path

import pytest
from flask import Flask

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from openclaw_guard import cases
from openclaw_guard.store import AlertStore


@pytest.fixture
def app(tmp_path):
    app = Flask(__name__)
    app.config["TESTING"] = True
    app.extensions["guard_store"] = AlertStore(tmp_path / "production.db")
    cases.register_cases(app)
    return app


def test_lists_fixed_cases(app):
    response = app.test_client().get("/api/cases")

    assert response.status_code == 200
    assert response.json["fixture_source"] == "bundled_synthetic"
    assert {item["id"]: item["expected_outcome"] for item in response.json["cases"]} == {
        "normal-session": "clear",
        "policy-risk": "alert",
        "statistical-anomaly": "anomaly",
        "evidence-dedup": "alert",
    }


@pytest.mark.parametrize(
    ("case_id", "outcome", "hot_alerts", "cold_anomalies", "deduplicated"),
    [
        ("normal-session", "clear", 0, 0, 0),
        ("policy-risk", "alert", 1, 0, 0),
        ("statistical-anomaly", "anomaly", 0, 1, 0),
        ("evidence-dedup", "alert", 1, 0, 1),
    ],
)
def test_replays_fixed_cases(app, case_id, outcome, hot_alerts, cold_anomalies, deduplicated):
    response = app.test_client().post(f"/api/cases/{case_id}/run")

    assert response.status_code == 200
    result = response.json
    assert result["passed"] is True
    assert result["outcome"] == outcome
    assert result["case"]["id"] == case_id
    assert result["summary"] == {
        "events": 7 if deduplicated else 5,
        "hot_alerts": hot_alerts,
        "cold_anomalies": cold_anomalies,
        "deduplicated": deduplicated,
    }
    assert result["isolation"] == {
        "fixture_source": "bundled_synthetic",
        "production_writes": False,
        "action_execution": False,
        "external_delivery": False,
    }
    times = [step["time"] for step in result["timeline"]]
    assert times == sorted(times)
    assert "fixture/.env" not in response.get_data(as_text=True)
    assert all("command" not in finding and "path" not in finding for finding in result["findings"])
    assert app.extensions["guard_store"].count_alerts() == 0


def test_cold_finding_reports_observed_value_and_baseline(app):
    result = app.test_client().post("/api/cases/statistical-anomaly/run").json
    finding, = result["findings"]
    evidence = {item["label"]: item["value"] for item in finding["evidence"]}

    assert finding["rule_id"] == "CC-TOKEN-001"
    assert float(evidence["观测值"].replace(",", "")) > float(evidence["基线 P99"])
    assert float(evidence["稳健 Z 分数"]) >= float(evidence["Z 分数阈值"])
    assert evidence["合成基线会话数"] == "5"


def test_replay_uses_live_detection_result(app, monkeypatch):
    monkeypatch.setattr(cases, "_default_rules", lambda: ())

    response = app.test_client().post("/api/cases/policy-risk/run")

    assert response.status_code == 200
    assert response.json["passed"] is False
    assert response.json["outcome"] == "clear"
    assert response.json["findings"] == []


@pytest.mark.parametrize(
    ("url", "options", "status"),
    [
        ("/api/cases/unknown/run", {}, 404),
        ("/api/cases/normal-session/run?path=other.jsonl", {}, 400),
        ("/api/cases/normal-session/run", {"json": {}}, 400),
        ("/api/cases/normal-session/run", {"data": "other.jsonl"}, 400),
    ],
)
def test_rejects_inputs_before_running_case(app, monkeypatch, url, options, status):
    def unexpected_run(case):
        pytest.fail(f"Rejected input reached case evaluation for {case.id}")

    monkeypatch.setattr(cases, "run_case", unexpected_run)

    assert app.test_client().post(url, **options).status_code == status


def test_concurrent_replays_keep_dedup_counts_separate(app):
    def replay(_):
        return app.test_client().post("/api/cases/evidence-dedup/run")

    with ThreadPoolExecutor(max_workers=4) as executor:
        responses = list(executor.map(replay, range(8)))

    for response in responses:
        assert response.status_code == 200
        assert response.json == responses[0].json
        assert response.json["passed"] is True
        findings = response.json["findings"]
        assert [finding["status"] for finding in findings] == ["detected", "deduplicated"]
        assert [finding["evidence"][-1]["value"] for finding in findings] == ["1", "2"]
    assert app.extensions["guard_store"].stats()["audit_entries"] == 0
