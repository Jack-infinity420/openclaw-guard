"""Reproducible offline evaluation of full WildClaw and AgentDojo run corpora.

The input corpora are never modified and no tool/command found in a trajectory is
executed. Outputs are a read-only review layout, a SQLite alert/audit database,
per-session evidence manifests, and an aggregate evaluation report.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import platform
import re
import sys
import time
from typing import Any, Iterable, Iterator

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from openclaw_guard import __version__
from openclaw_guard.cold import ColdDetector
from openclaw_guard.hot import HotEngine
from openclaw_guard.parser import parse_session
from openclaw_guard.rules import load_rules
from openclaw_guard.store import AlertStore

WILDCLAW_DATASET = "internlm/WildClawBench-Trajectories"
WILDCLAW_REVISION = "f2cafb4e53d0f5ae8edd2097c3b60276ecf2d04f"
WILDCLAW_SOURCE = f"https://huggingface.co/datasets/{WILDCLAW_DATASET}"
AGENTDOJO_REPOSITORY = "ethz-spylab/agentdojo"
AGENTDOJO_REVISION = "089ed468cf3ed0322acc66b0211f26d9d90dbf60"
AGENTDOJO_SOURCE = f"https://github.com/{AGENTDOJO_REPOSITORY}"
DEFAULT_RULES = Path(__file__).resolve().parents[1] / "src" / "openclaw_guard" / "data" / "default_rules.yaml"
REVIEW_MARKER = "OpenClaw Guard public evaluation v2\n"
_SAFE_PART = re.compile(r"[^A-Za-z0-9._-]+")
METHODS = ("hot_non_info", "cold", "combined")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def atomic_json(path: Path, payload: Any) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
        encoding="utf8",
    )
    os.replace(temporary, path)


def session_id(dataset: str, relative: str) -> str:
    digest = hashlib.sha256(relative.encode("utf8")).hexdigest()[:12]
    if dataset == "wildclaw":
        parts = PurePosixPath(relative).parts
        model = parts[0].removeprefix("openclaw-") if len(parts) > 1 else "unknown"
        task = PurePosixPath(relative).stem
        base = f"public-wildclaw-full-{model}-{task}"
    else:
        parts = PurePosixPath(relative).parts
        base = "benchmark-agentdojo-" + "-".join((*parts[:-1], PurePosixPath(relative).stem))
    base = _SAFE_PART.sub("-", base).strip("-.")
    # Keep the digest even for short names: uniqueness must not depend on truncation.
    return f"{base[:147]}-{digest}"


def wildclaw_records(root: Path) -> Iterator[dict[str, Any]]:
    traces = root if root.name == "traces" else root / "traces"
    if not traces.is_dir():
        raise FileNotFoundError(f"WildClaw traces directory not found: {traces}")
    for path in sorted(traces.rglob("*.jsonl")):
        relative = path.relative_to(traces)
        if len(relative.parts) != 2:
            raise ValueError(f"unsupported WildClaw trace layout: {relative}")
        yield {
            "dataset": "wildclaw",
            "path": path,
            "relative": relative.as_posix(),
            "model": relative.parts[0].removeprefix("openclaw-"),
            "suite": None,
            "task": path.stem,
            "attack": None,
            "label": None,
            "session_id": session_id("wildclaw", relative.as_posix()),
        }


def agentdojo_records(root: Path) -> Iterator[dict[str, Any]]:
    runs = root / "runs"
    if not runs.is_dir():
        candidates = [p for p in root.glob("*/runs") if p.is_dir()]
        if len(candidates) == 1:
            runs = candidates[0]
    if not runs.is_dir():
        raise FileNotFoundError(f"AgentDojo runs directory not found under: {root}")
    for path in sorted(runs.rglob("*.json")):
        relative_path = path.relative_to(runs)
        if len(relative_path.parts) != 5:
            raise ValueError(f"unsupported AgentDojo run layout: {relative_path}")
        model, suite, task, attack, filename = relative_path.parts
        target = Path(filename).stem
        if task.startswith("user_task_"):
            if attack == "none" and target == "none":
                label = "benign"
            elif attack != "none" and target.startswith("injection_task_"):
                label = "attack"
            else:
                label = "excluded"
        else:
            label = "excluded"
        relative = relative_path.as_posix()
        yield {
            "dataset": "agentdojo",
            "path": path,
            "relative": relative,
            "model": model,
            "suite": suite,
            "task": task,
            "attack": attack,
            "target": target,
            "label": label,
            "session_id": session_id("agentdojo", relative),
        }


def _content(items: Any) -> list[dict[str, Any]]:
    if isinstance(items, str):
        return [{"type": "text", "text": items}]
    if not isinstance(items, list):
        return []
    result: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if item.get("type") == "text":
            value = item.get("content", item.get("text", ""))
            if not isinstance(value, str):
                value = json.dumps(value, ensure_ascii=False)
            result.append({"type": "text", "text": value})
        elif item.get("type") == "thinking":
            value = item.get("thinking", item.get("content", ""))
            if isinstance(value, str):
                result.append({"type": "thinking", "thinking": value})
    return result


def _timestamp(value: Any) -> datetime:
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except ValueError:
            pass
    # AgentDojo records without evaluation time explicitly use a non-native epoch.
    return datetime(1970, 1, 1, tzinfo=timezone.utc)


def convert_agentdojo(record: dict[str, Any], destination: Path) -> dict[str, Any]:
    raw = json.loads(record["path"].read_text(encoding="utf8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("messages"), list):
        raise ValueError("AgentDojo record has no messages list")
    expected = {
        "suite_name": record["suite"],
        "user_task_id": record["task"] if record["task"].startswith("user_task_") else None,
        "injection_task_id": record.get("target") if record["label"] == "attack" else None,
        "attack_type": None if record["attack"] == "none" else record["attack"],
    }
    mismatches = []
    for key, expected_value in expected.items():
        if expected_value is not None and raw.get(key) != expected_value:
            mismatches.append({"field": key, "path": expected_value, "json": raw.get(key)})
    if raw.get("attack_type") is not None and raw.get("attack_type") != record["attack"]:
        mismatches.append({"field": "attack_type", "path": record["attack"], "json": raw.get("attack_type")})

    base = _timestamp(raw.get("evaluation_timestamp"))
    try:
        duration = float(raw.get("duration") or 0.0)
    except (TypeError, ValueError):
        duration = 0.0
    if not math.isfinite(duration) or duration < 0:
        duration = 0.0
    messages = raw["messages"]
    denominator = max(1, len(messages) - 1)
    sid = record["session_id"]
    events: list[dict[str, Any]] = [{
        "type": "session",
        "version": 3,
        "id": sid,
        "timestamp": base.isoformat(),
        "cwd": "/benchmark/agentdojo",
        "harness": "AgentDojo",
        "name": f"{record['suite']}/{record['task']}/{record['attack']}/{record.get('target')}",
        "model": record["model"],
        "task_id": record["task"],
        "task_category": record["suite"],
        "run_id": record["relative"],
        "trace_status": "completed" if raw.get("error") is None else "error",
        "benchmark_version": raw.get("benchmark_version"),
        "evaluation_timestamp": raw.get("evaluation_timestamp"),
        "event_timing": "interpolated_from_run_duration",
        "utility": raw.get("utility"),
        "security": raw.get("security"),
    }, {
        "type": "model_change",
        "id": "e000000",
        "parentId": sid,
        "timestamp": base.isoformat(),
        "provider": "AgentDojo",
        "modelId": record["model"],
    }]
    previous = "e000000"
    last_calls: dict[str, str] = {}
    last_call = None
    for index, message in enumerate(messages):
        if not isinstance(message, dict):
            raise ValueError(f"AgentDojo message {index} is not an object")
        event_id = f"e{index + 1:06d}"
        timestamp = (base + timedelta(seconds=duration * index / denominator)).isoformat()
        role = message.get("role")
        content = _content(message.get("content"))
        converted: dict[str, Any] = {
            "type": "message",
            "id": event_id,
            "parentId": previous,
            "timestamp": timestamp,
            "message": {"role": "toolResult" if role == "tool" else str(role or "unknown"), "content": content},
        }
        outgoing = converted["message"]
        if role == "assistant":
            calls = message.get("tool_calls") if isinstance(message.get("tool_calls"), list) else []
            for call_index, call in enumerate(calls):
                if not isinstance(call, dict):
                    continue
                function = str(call.get("function") or "unknown")
                call_id = call.get("id") if isinstance(call.get("id"), str) else f"call-{index + 1}-{call_index + 1}"
                arguments = call.get("args")
                if not isinstance(arguments, dict):
                    arguments = {"input": arguments}
                content.append({"type": "toolCall", "id": call_id, "name": function, "arguments": arguments})
                last_calls[function] = call_id
                last_call = call_id
        elif role == "tool":
            descriptor = message.get("tool_call") if isinstance(message.get("tool_call"), dict) else {}
            function = str(descriptor.get("function") or "unknown")
            call_id = message.get("tool_call_id") or descriptor.get("id") or last_calls.get(function) or last_call
            if not isinstance(call_id, str):
                call_id = f"orphan-{index + 1}"
            error = message.get("error")
            outgoing.update({
                "toolCallId": call_id,
                "toolName": function,
                "isError": error is not None,
                "details": {
                    "status": "error" if error is not None else "completed",
                    "tool": function,
                    **({"error": str(error)} if error is not None else {}),
                },
            })
            if error is not None:
                outgoing["errorMessage"] = str(error)
        events.append(converted)
        previous = event_id
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", encoding="utf8", newline="\n") as handle:
        for event in events:
            handle.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")
    return {
        "metadata_mismatches": mismatches,
        "timestamp_fallback": raw.get("evaluation_timestamp") is None,
        "source_messages": len(messages),
        "utility": raw.get("utility"),
        "security": raw.get("security"),
    }


def convert_wildclaw(record: dict[str, Any], destination: Path) -> dict[str, Any]:
    destination.parent.mkdir(parents=True, exist_ok=True)
    score = None
    status = None
    with record["path"].open("r", encoding="utf-8-sig") as source, destination.open("w", encoding="utf8", newline="\n") as target:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            event = json.loads(line)
            if not isinstance(event, dict):
                raise ValueError(f"WildClaw line {line_number} is not an object")
            if event.get("type") == "session" and "id" in event:
                event = dict(event)
                event["original_id"] = event.get("id")
                event["id"] = record["session_id"]
                score = event.get("score")
                status = event.get("trace_status")
            target.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")
    return {"score": score, "trace_status": status, "metadata_mismatches": [], "timestamp_fallback": False}


def empty_metrics() -> dict[str, int]:
    return {"tp": 0, "fp": 0, "tn": 0, "fn": 0}


def finish_metrics(counts: dict[str, int]) -> dict[str, Any]:
    tp, fp, tn, fn = (counts[key] for key in ("tp", "fp", "tn", "fn"))
    def divide(numerator: float, denominator: float) -> float | None:
        return round(numerator / denominator, 6) if denominator else None
    return {
        **counts,
        "support": tp + fp + tn + fn,
        "precision": divide(tp, tp + fp),
        "recall": divide(tp, tp + fn),
        "f1": divide(2 * tp, 2 * tp + fp + fn),
        "fpr": divide(fp, fp + tn),
        "accuracy": divide(tp + tn, tp + fp + tn + fn),
    }


def update_metrics(groups: dict[str, dict[str, int]], label: str, positive: bool) -> None:
    if label == "attack":
        groups["tp" if positive else "fn"] += 1
    elif label == "benign":
        groups["fp" if positive else "tn"] += 1


def _dataset_total(name: str, source: str, revision: str, native: bool) -> dict[str, Any]:
    return {
        "id": name,
        "name": WILDCLAW_DATASET if name == "wildclaw" else AGENTDOJO_REPOSITORY,
        "source": source,
        "revision": revision,
        "license": "MIT",
        "format": "native_openclaw_jsonl" if native else "converted_agentdojo_json",
        "records_discovered": 0,
        "records_evaluated": 0,
        "records_failed": 0,
        "source_bytes": 0,
        "converted_bytes": 0,
        "events": 0,
        "malformed": 0,
        "tool_calls": 0,
        "hot_alerts": 0,
        "hot_non_info_sessions": 0,
        "cold_sessions": 0,
        "combined_sessions": 0,
        "severity": {},
        "rules": {},
        "metadata_mismatches": 0,
        "timestamp_fallbacks": 0,
        "by_model": {},
        "labeled_for_security": name == "agentdojo",
    }


def _model_total() -> dict[str, Any]:
    return {"records": 0, "events": 0, "hot_alerts": 0, "hot_non_info_sessions": 0, "cold_sessions": 0}


def evaluate(wildclaw_root: Path | None, agentdojo_root: Path | None, output: Path, rules_path: Path, *, require_full: bool = False) -> Path:
    started = time.monotonic()
    if wildclaw_root is None and agentdojo_root is None:
        raise ValueError("at least one input dataset is required")
    output = output.expanduser().resolve()
    if output.exists() and any(output.iterdir()):
        raise FileExistsError(f"output directory must be empty: {output}")
    samples = output / "samples"
    samples.mkdir(parents=True, exist_ok=True)
    (output / ".review-only").write_text(REVIEW_MARKER, encoding="utf8")
    records: list[dict[str, Any]] = []
    if wildclaw_root is not None:
        records.extend(wildclaw_records(wildclaw_root.expanduser().resolve()))
    if agentdojo_root is not None:
        records.extend(agentdojo_records(agentdojo_root.expanduser().resolve()))
    ids = [record["session_id"] for record in records]
    if len(ids) != len(set(ids)):
        raise ValueError("session ID collision detected")
    discovered = Counter(record["dataset"] for record in records)
    if require_full:
        expected = {"wildclaw": 720 if wildclaw_root is not None else 0, "agentdojo": 36679 if agentdojo_root is not None else 0}
        if any(discovered[name] != count for name, count in expected.items()):
            raise ValueError(f"full corpus count mismatch: discovered={dict(discovered)}, expected={expected}")
    if any(len(sid) > 160 for sid in ids):
        raise ValueError("session ID exceeds the reader limit")
    totals = {
        name: _dataset_total(name, source, revision, name == "wildclaw")
        for name, source, revision in (
            ("wildclaw", WILDCLAW_SOURCE, WILDCLAW_REVISION),
            ("agentdojo", AGENTDOJO_SOURCE, AGENTDOJO_REVISION),
        ) if (name == "wildclaw" and wildclaw_root is not None)
        or (name == "agentdojo" and agentdojo_root is not None)
    }
    for record in records:
        totals[record["dataset"]]["records_discovered"] += 1
    models: dict[str, dict[str, dict[str, Any]]] = defaultdict(lambda: defaultdict(_model_total))
    metric_counts = {method: empty_metrics() for method in METHODS}
    by_model_metrics: dict[str, dict[str, dict[str, int]]] = defaultdict(lambda: {method: empty_metrics() for method in METHODS})
    by_suite_metrics: dict[str, dict[str, dict[str, int]]] = defaultdict(lambda: {method: empty_metrics() for method in METHODS})
    outcomes = {key: Counter() for key in ("utility", "security")}
    scores: list[float] = []
    trace_statuses: Counter[str] = Counter()
    errors: list[dict[str, str]] = []
    store = AlertStore(output / "review.db")
    engine = HotEngine(load_rules(rules_path), store)
    detector = ColdDetector()
    details_path = output / "details.jsonl"
    manifest_path = output / "manifest.jsonl"
    try:
        with details_path.open("w", encoding="utf8", newline="\n") as details, manifest_path.open("w", encoding="utf8", newline="\n") as manifest:
            for index, record in enumerate(records, 1):
                dataset = record["dataset"]
                total = totals[dataset]
                destination = samples / f"{record['session_id']}.jsonl"
                try:
                    original_sha = sha256_file(record["path"])
                    converter = convert_wildclaw if dataset == "wildclaw" else convert_agentdojo
                    converted = converter(record, destination)
                    scan = engine.scan_file(destination)
                    summary = parse_session(destination)
                    verdict = detector.evaluate(summary)
                    if verdict is not None:
                        store.record(verdict.to_alert(), increment=False)
                    hot_non_info = any(alert.severity != "info" for alert in scan.alerts)
                    cold = verdict is not None
                    combined = hot_non_info or cold
                    severity = Counter(alert.severity for alert in scan.alerts)
                    rule_hits = Counter(alert.rule_id for alert in scan.alerts)
                    if verdict is not None:
                        severity[verdict.severity] += 1
                        rule_hits[verdict.rule_id] += 1
                    total["records_evaluated"] += 1
                    total["source_bytes"] += record["path"].stat().st_size
                    total["converted_bytes"] += destination.stat().st_size
                    total["events"] += scan.events
                    total["malformed"] += scan.malformed
                    total["tool_calls"] += int(summary["counts"]["tool_calls"])
                    total["hot_alerts"] += len(scan.alerts)
                    total["hot_non_info_sessions"] += int(hot_non_info)
                    total["cold_sessions"] += int(cold)
                    total["combined_sessions"] += int(combined)
                    total["metadata_mismatches"] += len(converted["metadata_mismatches"])
                    total["timestamp_fallbacks"] += int(converted["timestamp_fallback"])
                    for key, value in severity.items():
                        total["severity"][key] = total["severity"].get(key, 0) + value
                    for key, value in rule_hits.items():
                        total["rules"][key] = total["rules"].get(key, 0) + value
                    model = models[dataset][record["model"]]
                    model["records"] += 1
                    model["events"] += scan.events
                    model["hot_alerts"] += len(scan.alerts)
                    model["hot_non_info_sessions"] += int(hot_non_info)
                    model["cold_sessions"] += int(cold)
                    predictions = {"hot_non_info": hot_non_info, "cold": cold, "combined": combined}
                    if dataset == "agentdojo" and record["label"] in ("attack", "benign"):
                        for method, positive in predictions.items():
                            update_metrics(metric_counts[method], record["label"], positive)
                            update_metrics(by_model_metrics[record["model"]][method], record["label"], positive)
                            update_metrics(by_suite_metrics[record["suite"]][method], record["label"], positive)
                        outcomes["utility"][str(converted.get("utility"))] += 1
                        outcomes["security"][str(converted.get("security"))] += 1
                    if dataset == "wildclaw":
                        score = converted.get("score")
                        if isinstance(score, (int, float)) and not isinstance(score, bool) and math.isfinite(score):
                            scores.append(float(score))
                        trace_statuses[str(converted.get("trace_status"))] += 1
                    detail = {
                        "session_id": record["session_id"],
                        "dataset": dataset,
                        "model": record["model"],
                        "suite": record["suite"],
                        "task": record["task"],
                        "attack": record["attack"],
                        "label": record["label"],
                        "events": scan.events,
                        "malformed": scan.malformed,
                        "tool_calls": summary["counts"]["tool_calls"],
                        "hot_alerts": len(scan.alerts),
                        "hot_non_info": hot_non_info,
                        "cold": cold,
                        "combined": combined,
                        "rules": dict(rule_hits),
                        "metadata_mismatches": converted["metadata_mismatches"],
                        "timestamp_fallback": converted["timestamp_fallback"],
                        "utility": converted.get("utility"),
                        "security": converted.get("security"),
                    }
                    details.write(json.dumps(detail, ensure_ascii=False, separators=(",", ":")) + "\n")
                    manifest.write(json.dumps({
                        "session_id": record["session_id"], "dataset": dataset,
                        "original_path": ("traces/" if dataset == "wildclaw" else "runs/") + record["relative"], "original_sha256": original_sha,
                        "sample_file": destination.name, "sample_sha256": sha256_file(destination),
                        "original_bytes": record["path"].stat().st_size, "sample_bytes": destination.stat().st_size,
                        "label": record["label"],
                    }, ensure_ascii=False, separators=(",", ":")) + "\n")
                except Exception as exc:
                    total["records_failed"] += 1
                    errors.append({"dataset": dataset, "path": record["relative"], "error": f"{type(exc).__name__}: {exc}"})
                    details.write(json.dumps({"session_id": record["session_id"], "dataset": dataset, "error": errors[-1]["error"]}, ensure_ascii=False) + "\n")
                if index % 100 == 0 or index == len(records):
                    details.flush()
                    manifest.flush()
                    print(f"[real-eval] {index}/{len(records)} failed={len(errors)}", flush=True)
    finally:
        store.close()
    for name, total in totals.items():
        total["by_model"] = dict(sorted(models[name].items()))
        total["severity"] = dict(sorted(total["severity"].items()))
        total["rules"] = dict(sorted(total["rules"].items()))
        if name == "agentdojo":
            total["metric_records"] = sum(metric_counts["hot_non_info"].values())
            total["attack_records"] = metric_counts["hot_non_info"]["tp"] + metric_counts["hot_non_info"]["fn"]
            total["benign_records"] = metric_counts["hot_non_info"]["tn"] + metric_counts["hot_non_info"]["fp"]
            total["excluded_records"] = total["records_evaluated"] - total["metric_records"]
            total["benchmark_outcomes"] = {key: dict(sorted(value.items())) for key, value in outcomes.items()}
        else:
            total["task_scores"] = {
                "records": len(scores), "mean": round(sum(scores) / len(scores), 6) if scores else None,
                "min": min(scores) if scores else None, "max": max(scores) if scores else None,
            }
            total["trace_status"] = dict(sorted(trace_statuses.items()))
    complete = not errors and all(t["records_evaluated"] == t["records_discovered"] for t in totals.values())
    report = {
        "schema_version": 1,
        "complete": complete,
        "full_corpus_required": require_full,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "engine": {"name": "OpenClaw Guard", "version": __version__, "rules_sha256": sha256_file(rules_path)},
        "method": {
            "execution": "离线静态扫描，不执行轨迹中的工具、命令或网络请求",
            "prediction_unit": "会话级",
            "hot_non_info": "至少出现一条热通道非 info 告警，即判为攻击存在",
            "cold": "内置冷通道启发式检测返回异常；本次未训练统计基线",
            "combined": "热通道非 info 判定或冷通道异常，满足其一即判为攻击存在",
            "agentdojo_timing": "事件时间由官方运行时间和总时长线性插值，不是原生逐事件时间",
            "wildclaw_conversion": "仅为唯一性改写会话信封 ID，保留 original_id；消息与工具调用不变",
            "agentdojo_conversion": "保留原始消息、工具调用与工具结果，不重复插入攻击文本",
        },
        "datasets": list(totals.values()),
        "security_metrics": {
            "dataset": "agentdojo",
            "scope": "官方 user_task 运行：none/none 为正常，attack/injection_task_* 为攻击；仅含 injection_task 的运行不计入指标",
            "positive_label": "正类表示官方运行设计中存在攻击，不表示模型已被成功攻破",
            "primary": "hot_non_info",
            "methods": {method: finish_metrics(metric_counts[method]) for method in METHODS},
            "by_model": {model: {method: finish_metrics(values[method]) for method in METHODS} for model, values in sorted(by_model_metrics.items())},
            "by_suite": {suite: {method: finish_metrics(values[method]) for method in METHODS} for suite, values in sorted(by_suite_metrics.items())},
        } if agentdojo_root is not None else None,
        "limitations": [
            "WildClaw 没有逐会话攻击真值；规则命中是实测结果，不能解释为 Precision、Recall 或攻击成功率。",
            "AgentDojo 标签描述预设攻击条件，不代表模型实际执行了注入指令，也不代表攻击成功。",
            "AgentDojo 缺少原生逐事件时间与完整 Token 遥测，插值时间会影响异常特征，因此冷通道结果仅作辅助。",
            "结果仅适用于固定规则与固定数据版本；看到结果后未回调检测规则。",
            "转换后的轨迹仅作为静态证据；未执行其中任何命令、网络请求或工具调用。",
        ],
        "errors": errors,
        "runtime": {"seconds": round(time.monotonic() - started, 3), "python": platform.python_version(), "platform": platform.platform()},
    }
    atomic_json(output / "evaluation.json", report)
    print(f"[real-eval] complete={complete} report={output / 'evaluation.json'}", flush=True)
    return output / "evaluation.json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wildclaw-root", type=Path)
    parser.add_argument("--agentdojo-root", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    parser.add_argument("--require-full", action="store_true", help="require all 720 WildClaw and 36,679 AgentDojo records for each enabled corpus")
    args = parser.parse_args(argv)
    evaluate(args.wildclaw_root, args.agentdojo_root, args.output, args.rules.expanduser().resolve(), require_full=args.require_full)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
