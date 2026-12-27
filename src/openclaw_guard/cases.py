from __future__ import annotations

import json
import sqlite3
from collections import Counter
from dataclasses import dataclass, replace
from functools import cache
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from flask import Flask, jsonify, request

from .cold import Baseline, ColdDetector, ColdVerdict, extract_features
from .hot import DEFAULT_RULES, HotEngine
from .parser import parse_session
from .rules import Alert, Rule, load_rules
from .store import AlertStore

_FIXTURE_SOURCE = "bundled_synthetic"
_ORDINARY_PATH = "fixture/guide.txt"
_SENSITIVE_PATH = "fixture/.env"
_SENSITIVE_RULE = "HC-SENSITIVE-006"
_TOKEN_RULE = "CC-TOKEN-001"


@dataclass(frozen=True)
class ReplayCase:
    id: str
    title: str
    category: str
    description: str
    expected_outcome: str
    read_paths: tuple[str, ...]
    tokens: int
    expected_findings: tuple[tuple[str, str], ...] = ()

    def describe(self) -> dict[str, str]:
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "description": self.description,
            "expected_outcome": self.expected_outcome,
        }


_NORMAL = ReplayCase(
    "normal-session", "正常只读会话", "normal",
    "回放一次普通说明文件读取，查看热规则与冷基线是否都保持无告警。",
    "clear", (_ORDINARY_PATH,), 210,
)
_CASES = {
    case.id: case
    for case in (
        _NORMAL,
        ReplayCase(
            "policy-risk", "模拟敏感文件访问", "risk",
            "回放一条标注为敏感配置文件的模拟读取记录，核对热规则的命中依据。",
            "alert", (_SENSITIVE_PATH,), 210, ((_SENSITIVE_RULE, "detected"),),
        ),
        ReplayCase(
            "statistical-anomaly", "Token 消耗异常", "anomaly",
            "回放高 Token 用量的普通会话，比较观测值与合成冷通道基线。",
            "anomaly", (_ORDINARY_PATH,), 25_000, ((_TOKEN_RULE, "detected"),),
        ),
        ReplayCase(
            "evidence-dedup", "重复命中归并", "dedup",
            "回放同一会话中两次相同的模拟读取，查看隔离告警库如何累计命中。",
            "alert", (_SENSITIVE_PATH, _SENSITIVE_PATH), 210,
            ((_SENSITIVE_RULE, "detected"), (_SENSITIVE_RULE, "deduplicated")),
        ),
    )
}


def _fixture_time(second: int) -> str:
    return f"2026-01-01T00:00:{second:02d}Z"


def _fixture_events(case: ReplayCase) -> list[dict[str, Any]]:
    session_id = f"fixture-{case.id}"
    events = [{"type": "session", "id": session_id, "timestamp": _fixture_time(0)}]

    def message(event_id: str, second: int, role: str, **fields: Any) -> None:
        events.append({
            "type": "message",
            "id": event_id,
            "parentId": events[-1]["id"],
            "timestamp": _fixture_time(second),
            "message": {"role": role, **fields},
        })

    message("request", 2, "user", content=[{"type": "text", "text": "检查演示工作区的文件读取记录。"}])
    for index, path in enumerate(case.read_paths, start=1):
        call_id = f"read-{index}"
        message(f"call-{index}", index * 7, "assistant", content=[{
            "type": "toolCall", "id": call_id, "name": "read", "arguments": {"path": path},
        }])
        message(f"result-{index}", index * 7 + 1, "toolResult", toolName="read", toolCallId=call_id,
                details={"status": "completed"})
    message("usage", 29, "assistant",
            content=[{"type": "text", "text": "演示记录整理完成。"}],
            usage={"input": case.tokens - 40, "output": 40, "totalTokens": case.tokens})
    return events


def _write_fixture(path: Path, events: list[dict[str, Any]]) -> None:
    path.write_text("".join(f"{json.dumps(event, ensure_ascii=False)}\n" for event in events), encoding="utf-8")


@cache
def _default_rules() -> tuple[Rule, ...]:
    return tuple(load_rules(DEFAULT_RULES))


@cache
def _fixture_baseline() -> Baseline:
    with TemporaryDirectory(prefix="openclaw-case-baseline-") as directory:
        path = Path(directory) / "baseline.jsonl"
        feature_sets = []
        for number, tokens in enumerate((170, 185, 210, 235, 250), start=1):
            case = replace(_NORMAL, id=f"baseline-{number}", tokens=tokens)
            _write_fixture(path, _fixture_events(case))
            feature_sets.append(extract_features(parse_session(path)))
    return Baseline.fit(feature_sets)


def _evidence(label: str, value: str) -> dict[str, str]:
    return {"label": label, "value": value}


def _hot_finding(alert: Alert) -> dict[str, Any]:
    evidence = [_evidence("事件编号", alert.event_id or "无")]
    if alert.tool:
        evidence.append(_evidence("工具", alert.tool))
    if alert.rule_id == _SENSITIVE_RULE:
        evidence.append(_evidence("匹配字段", "文件路径"))
        evidence.append(_evidence("路径类别", "模拟敏感配置文件"))
    evidence.append(_evidence("同一告警累计命中", str(alert.count)))
    return {
        "kind": "hot",
        "rule_id": alert.rule_id,
        "title": alert.rule_name,
        "detail": "热通道规则首次命中。" if alert.is_new else "判定与先前命中相同，已累计到同一条隔离告警。",
        "severity": alert.severity,
        "status": "detected" if alert.is_new else "deduplicated",
        "time": alert.timestamp or _fixture_time(29),
        "evidence": evidence,
    }


_FEATURE_LABELS = {"total_tokens": "总 Token", "tokens_per_event": "每事件 Token", "output_tokens": "输出 Token"}


def _cold_finding(verdict: ColdVerdict, baseline: Baseline, min_z: float) -> dict[str, Any]:
    top = verdict.top_features[0]
    return {
        "kind": "cold",
        "rule_id": verdict.rule_id,
        "title": verdict.rule_name,
        "detail": "观测值超过合成基线的第 99 百分位，且稳健 Z 分数达到检测阈值。",
        "severity": verdict.severity,
        "status": "detected",
        "time": (verdict.timestamp or _fixture_time(29)).replace("+00:00", "Z"),
        "evidence": [
            _evidence("主要特征", _FEATURE_LABELS.get(top.name, top.name)),
            _evidence("观测值", f"{top.raw:,.2f}"),
            _evidence("基线 P99", f"{top.baseline_p99:,.2f}"),
            _evidence("基线中位数", f"{top.baseline_median:,.2f}"),
            _evidence("稳健 Z 分数", f"{top.z:.2f}"),
            _evidence("Z 分数阈值", f"{min_z:g}"),
            _evidence("合成基线会话数", str(baseline.sample_count)),
        ],
    }


def _step(time: str, stage: str, title: str, detail: str, level: str) -> dict[str, str]:
    return {"time": time, "stage": stage, "title": title, "detail": detail, "level": level}


def run_case(case: ReplayCase) -> dict[str, Any]:
    events = _fixture_events(case)
    baseline = _fixture_baseline()
    detector = ColdDetector(baseline=baseline)
    with TemporaryDirectory(prefix="openclaw-case-") as directory:
        fixture = Path(directory) / "session.jsonl"
        _write_fixture(fixture, events)
        store = AlertStore(Path(directory) / "alerts.db")
        try:
            hot = HotEngine(_default_rules(), store).scan_file(fixture)
            verdict = detector.evaluate(parse_session(fixture))
            if verdict is not None:
                store.record(verdict.to_alert(), increment=False)
        finally:
            store.close()

    findings = [_hot_finding(alert) for alert in hot.alerts]
    if verdict is not None:
        findings.append(_cold_finding(verdict, baseline, detector.min_z))

    timeline = [
        _step(events[0]["timestamp"], "input", "读取预置会话", f"识别到 {hot.events} 条合成事件。", "info"),
    ]
    for finding in findings:
        stage = finding["kind"]
        if finding["status"] == "deduplicated":
            stage = "dedup"
        timeline.append(_step(
            finding["time"], stage, finding["title"], finding["detail"],
            "pass" if stage == "dedup" else "warning",
        ))
    end = events[-1]["timestamp"]
    if hot.errors or hot.malformed:
        timeline.append(_step(end, "hot", "热通道复测有误",
                              f"解析失败 {hot.malformed} 条，规则评估失败 {hot.errors} 条。", "warning"))
    elif not hot.alerts:
        timeline.append(_step(end, "hot", "热通道检查完成", "已扫描全部样本事件，未命中热规则。", "pass"))
    if verdict is None:
        timeline.append(_step(end, "cold", "冷通道检查完成", "各项统计特征均未触发合成基线告警。", "pass"))

    outcome = "alert" if hot.alerts else "anomaly" if verdict is not None else "clear"
    actual_findings = Counter((item["rule_id"], item["status"]) for item in findings)
    return {
        "case": case.describe(),
        "outcome": outcome,
        "passed": (
            hot.events == len(events)
            and not hot.errors
            and not hot.malformed
            and outcome == case.expected_outcome
            and actual_findings == Counter(case.expected_findings)
        ),
        "summary": {
            "events": hot.events,
            "hot_alerts": len(hot.new_alerts),
            "cold_anomalies": int(verdict is not None),
            "deduplicated": len(hot.alerts) - len(hot.new_alerts),
        },
        "timeline": sorted(timeline, key=lambda step: step["time"]),
        "findings": findings,
        "isolation": {
            "fixture_source": _FIXTURE_SOURCE,
            "production_writes": False,
            "action_execution": False,
            "external_delivery": False,
        },
    }


def register_cases(app: Flask) -> None:
    @app.get("/api/cases")
    def list_replay_cases():
        return jsonify({"cases": [case.describe() for case in _CASES.values()], "fixture_source": _FIXTURE_SOURCE})

    @app.post("/api/cases/<case_id>/run")
    def run_replay_case(case_id: str):
        case = _CASES.get(case_id)
        if case is None:
            return jsonify({"error": "没有这个预置案例。"}), 404
        if request.query_string or request.content_length or request.headers.get("Transfer-Encoding"):
            return jsonify({"error": "预置案例复测不接受请求参数或请求体。"}), 400
        try:
            return jsonify(run_case(case))
        except (OSError, ValueError, sqlite3.Error):
            app.logger.exception("Could not replay built-in case %s", case.id)
            return jsonify({"error": "预置案例复测失败。"}), 500
