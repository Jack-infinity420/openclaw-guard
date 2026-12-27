from __future__ import annotations

import argparse
import fnmatch
import json
import math
import statistics
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .notify import NotifyConfigError, deliver_alert, load_notifier
from .parser import parse_session, redact_text
from .rules import Alert, make_dedup_key
from .store import AlertStore

DEFAULT_BASELINE = Path.home() / ".openclaw-guard" / "baseline.json"
DEFAULT_DB = Path.home() / ".openclaw-guard" / "alerts.db"

RULE_NAMES = {
    "CC-TOKEN-001": "Token 消耗异常",
    "CC-TOOL-002": "工具调用量异常",
    "CC-ERROR-003": "错误率异常",
    "CC-STRUCT-004": "会话结构异常",
}
RULE_CATEGORIES = {
    "CC-TOKEN-001": "cold_anomaly",
    "CC-TOOL-002": "cold_anomaly",
    "CC-ERROR-003": "cold_anomaly",
    "CC-STRUCT-004": "cold_anomaly",
}


@dataclass(frozen=True)
class FeatureSpec:
    name: str
    log: bool
    min_abs: float
    rule_id: str


def feature_spec(name: str) -> FeatureSpec:
    if name.startswith("tool_count:"):
        return FeatureSpec(name=name, log=True, min_abs=3.0, rule_id="CC-TOOL-002")
    fixed = {
        "total_tokens": (True, 1000.0, "CC-TOKEN-001"),
        "output_tokens": (True, 100.0, "CC-TOKEN-001"),
        "cost_total": (True, 0.001, "CC-TOKEN-001"),
        "tokens_per_event": (True, 100.0, "CC-TOKEN-001"),
        "tool_calls": (True, 3.0, "CC-TOOL-002"),
        "tools_per_minute": (True, 10.0, "CC-TOOL-002"),
        "tool_burst_60s": (True, 5.0, "CC-TOOL-002"),
        "events": (True, 10.0, "CC-TOOL-002"),
        "messages": (True, 20.0, "CC-TOOL-002"),
        "events_per_minute": (True, 20.0, "CC-TOOL-002"),
        "unique_tools": (True, 3.0, "CC-TOOL-002"),
        "tool_error_ratio": (False, 0.2, "CC-ERROR-003"),
        "error_ratio": (False, 0.2, "CC-ERROR-003"),
        "malformed": (True, 2.0, "CC-ERROR-003"),
        "malformed_ratio": (False, 0.05, "CC-ERROR-003"),
        "tree_max_depth": (True, 20.0, "CC-STRUCT-004"),
        "branch_points": (True, 5.0, "CC-STRUCT-004"),
        "orphan_tool_results": (True, 2.0, "CC-STRUCT-004"),
    }
    log, min_abs, rule_id = fixed.get(name, (True, 1.0, "CC-TOOL-002"))
    return FeatureSpec(name=name, log=log, min_abs=min_abs, rule_id=rule_id)


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _max_burst(times: list[datetime], window_seconds: int = 60) -> int:
    if not times:
        return 0
    times.sort()
    best = 0
    start = 0
    for end, current in enumerate(times):
        while (current - times[start]).total_seconds() > window_seconds:
            start += 1
        best = max(best, end - start + 1)
    return best


def extract_features(summary: dict[str, Any]) -> dict[str, float]:
    session = summary.get("session") or {}
    counts = summary.get("counts") or {}
    usage = summary.get("usage") or {}
    errors = summary.get("errors") or {}
    tree = summary.get("tree") or {}
    tool_calls = summary.get("tool_calls") or []
    tools = counts.get("tools") or {}
    roles = counts.get("roles") or {}

    events = int(counts.get("events") or 0)
    lines = int(counts.get("lines") or 0)
    call_count = int(counts.get("tool_calls") or 0)
    duration = float(session.get("span_seconds") or 0.0)
    total_tokens = float(usage.get("total_tokens") or 0.0)
    tool_errors = float(errors.get("tool_result_errors") or 0.0)
    malformed = float(counts.get("malformed") or 0.0)

    times: list[datetime] = []
    for call in tool_calls:
        parsed = _timestamp(call.get("timestamp"))
        if parsed is not None:
            times.append(parsed)

    minutes = duration / 60.0 if duration > 0 else 0.0
    features: dict[str, float] = {
        "events": float(events),
        "tool_calls": float(call_count),
        "total_tokens": total_tokens,
        "output_tokens": float(usage.get("output") or 0.0),
        "cost_total": float(usage.get("cost_total") or 0.0),
        "tokens_per_event": total_tokens / events if events else 0.0,
        "tools_per_minute": call_count / minutes if minutes else 0.0,
        "events_per_minute": events / minutes if minutes else 0.0,
        "tool_burst_60s": float(_max_burst(times)),
        "unique_tools": float(len(tools)),
        "tool_error_ratio": tool_errors / call_count if call_count else 0.0,
        "error_ratio": tool_errors / events if events else 0.0,
        "malformed": malformed,
        "malformed_ratio": malformed / lines if lines else 0.0,
        "tree_max_depth": float(tree.get("max_depth") or 0),
        "branch_points": float(tree.get("branch_points") or 0),
        "orphan_tool_results": float(counts.get("orphan_tool_results") or 0),
        "messages": float(
            int(roles.get("user") or 0)
            + int(roles.get("assistant") or 0)
            + int(roles.get("toolResult") or 0)
        ),
    }
    for tool, count in tools.items():
        features[f"tool_count:{tool}"] = float(count)
    return features


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * pct / 100.0
    low = math.floor(position)
    high = math.ceil(position)
    if low == high:
        return ordered[low]
    fraction = position - low
    return ordered[low] * (1.0 - fraction) + ordered[high] * fraction


@dataclass
class FeatureStats:
    median_t: float
    scale_t: float
    median_raw: float
    p95_raw: float
    p99_raw: float
    min_raw: float
    max_raw: float
    mean_raw: float
    std_raw: float
    count: int
    log: bool

    @classmethod
    def from_values(cls, values: list[float], spec: FeatureSpec) -> "FeatureStats":
        transformed = [math.log1p(value) if spec.log and value >= 0 else value for value in values]
        median_t = statistics.median(transformed)
        mad = statistics.median(abs(value - median_t) for value in transformed)
        scale = 1.4826 * mad
        if scale <= 1e-9:
            scale = (_percentile(transformed, 75) - _percentile(transformed, 25)) / 1.349
        if scale <= 1e-9:
            scale = max(abs(median_t) * 0.05, 0.25 if spec.log else 0.01)
        return cls(
            median_t=median_t,
            scale_t=scale,
            median_raw=statistics.median(values),
            p95_raw=_percentile(values, 95),
            p99_raw=_percentile(values, 99),
            min_raw=min(values),
            max_raw=max(values),
            mean_raw=statistics.fmean(values),
            std_raw=statistics.pstdev(values),
            count=len(values),
            log=spec.log,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "median_t": self.median_t,
            "scale_t": self.scale_t,
            "median_raw": self.median_raw,
            "p95_raw": self.p95_raw,
            "p99_raw": self.p99_raw,
            "min_raw": self.min_raw,
            "max_raw": self.max_raw,
            "mean_raw": self.mean_raw,
            "std_raw": self.std_raw,
            "count": self.count,
            "log": self.log,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FeatureStats":
        return cls(
            median_t=float(data["median_t"]),
            scale_t=float(data["scale_t"]),
            median_raw=float(data["median_raw"]),
            p95_raw=float(data["p95_raw"]),
            p99_raw=float(data["p99_raw"]),
            min_raw=float(data["min_raw"]),
            max_raw=float(data["max_raw"]),
            mean_raw=float(data["mean_raw"]),
            std_raw=float(data["std_raw"]),
            count=int(data["count"]),
            log=bool(data["log"]),
        )


@dataclass
class FeatureHit:
    name: str
    raw: float
    baseline_p99: float
    baseline_median: float
    z: float
    rule_id: str


@dataclass
class Baseline:
    version: int
    created_at: str
    sample_count: int
    features: dict[str, FeatureStats]

    @classmethod
    def fit(cls, feature_sets: list[dict[str, float]]) -> "Baseline":
        if not feature_sets:
            raise ValueError("baseline requires at least one session")
        names = sorted({name for features in feature_sets for name in features})
        stats: dict[str, FeatureStats] = {}
        for name in names:
            spec = feature_spec(name)
            values = [float(features.get(name, 0.0)) for features in feature_sets]
            stats[name] = FeatureStats.from_values(values, spec)
        return cls(
            version=1,
            created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            sample_count=len(feature_sets),
            features=stats,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "created_at": self.created_at,
            "sample_count": self.sample_count,
            "features": {name: stats.to_dict() for name, stats in self.features.items()},
        }

    def save(self, path: str | Path) -> None:
        target = Path(path).expanduser().resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".tmp")
        with tmp.open("w", encoding="utf-8") as handle:
            json.dump(self.to_dict(), handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        tmp.replace(target)

    @classmethod
    def load(cls, path: str | Path) -> "Baseline":
        with Path(path).expanduser().open(encoding="utf-8") as handle:
            data = json.load(handle)
        return cls(
            version=int(data.get("version", 1)),
            created_at=str(data.get("created_at") or ""),
            sample_count=int(data.get("sample_count") or 0),
            features={
                name: FeatureStats.from_dict(item)
                for name, item in (data.get("features") or {}).items()
            },
        )


@dataclass
class ColdVerdict:
    session_id: str
    rule_id: str
    rule_name: str
    severity: str
    score: float
    timestamp: str | None
    top_features: list[FeatureHit]
    baseline_created_at: str | None
    session_summary: dict[str, Any] = field(default_factory=dict)

    def evidence(self) -> str:
        payload = {
            "score": round(self.score, 2),
            "baseline": self.baseline_created_at,
            "top": [
                {
                    "feature": hit.name,
                    "value": round(hit.raw, 4),
                    "baseline_p99": round(hit.baseline_p99, 4),
                    "baseline_median": round(hit.baseline_median, 4),
                    "z": round(hit.z, 2),
                }
                for hit in self.top_features[:5]
            ],
        }
        return redact_text(json.dumps(payload, ensure_ascii=False), 1500) or ""

    def to_alert(self) -> Alert:
        material = self.baseline_created_at or "heuristic-v1"
        return Alert(
            rule_id=self.rule_id,
            rule_name=self.rule_name,
            severity=self.severity,
            category=RULE_CATEGORIES.get(self.rule_id, "cold_anomaly"),
            session_id=self.session_id,
            event_id=None,
            timestamp=self.timestamp,
            tool=None,
            command=None,
            path=None,
            evidence=self.evidence(),
            tags=("cold-channel", "baseline" if self.baseline_created_at else "heuristic"),
            dedup_key=make_dedup_key(self.rule_id, self.session_id, material),
        )


class ColdDetector:
    def __init__(self, baseline: Baseline | None = None, min_z: float = 6.0) -> None:
        self.baseline = baseline
        self.min_z = min_z

    def evaluate(self, summary: dict[str, Any]) -> ColdVerdict | None:
        features = extract_features(summary)
        if self.baseline is not None:
            return self._evaluate_baseline(summary, features)
        return _heuristic(summary, features)

    def _evaluate_baseline(
        self, summary: dict[str, Any], features: dict[str, float]
    ) -> ColdVerdict | None:
        assert self.baseline is not None
        hits: list[FeatureHit] = []
        for name, stats in self.baseline.features.items():
            raw = features.get(name)
            if raw is None:
                continue
            spec = feature_spec(name)
            if raw < spec.min_abs or raw <= stats.p99_raw:
                continue
            transformed = math.log1p(raw) if stats.log and raw >= 0 else raw
            z = (transformed - stats.median_t) / stats.scale_t if stats.scale_t else 0.0
            if z < self.min_z:
                continue
            hits.append(
                FeatureHit(
                    name=name,
                    raw=raw,
                    baseline_p99=stats.p99_raw,
                    baseline_median=stats.median_raw,
                    z=z,
                    rule_id=spec.rule_id,
                )
            )
        if not hits:
            return None
        hits.sort(key=lambda item: item.z, reverse=True)
        top = hits[0]
        severity = "high" if top.z >= 12 else "medium" if top.z >= 8 else "low"
        return ColdVerdict(
            session_id=_session_id(summary),
            rule_id=top.rule_id,
            rule_name=RULE_NAMES[top.rule_id],
            severity=severity,
            score=top.z,
            timestamp=_session_end(summary),
            top_features=hits,
            baseline_created_at=self.baseline.created_at or None,
            session_summary=_summary_counts(summary),
        )


def _session_id(summary: dict[str, Any]) -> str:
    session = summary.get("session") or {}
    if session.get("id"):
        return str(session["id"])
    return Path(str(summary.get("source") or "unknown")).stem


def _session_end(summary: dict[str, Any]) -> str | None:
    session = summary.get("session") or {}
    return session.get("end") or session.get("start")


def _summary_counts(summary: dict[str, Any]) -> dict[str, Any]:
    counts = summary.get("counts") or {}
    usage = summary.get("usage") or {}
    errors = summary.get("errors") or {}
    return {
        "events": counts.get("events"),
        "tool_calls": counts.get("tool_calls"),
        "total_tokens": usage.get("total_tokens"),
        "assistant_errors": errors.get("assistant_errors"),
        "prompt_errors": errors.get("prompt_errors"),
        "tool_result_errors": errors.get("tool_result_errors"),
    }


def _heuristic(summary: dict[str, Any], features: dict[str, float]) -> ColdVerdict | None:
    candidates: list[tuple[float, str, str, str, str]] = []

    def add(score: float, rule_id: str, feature: str, reason: str) -> None:
        candidates.append((score, rule_id, feature, reason, "high" if score >= 12 else "medium"))

    total_tokens = features["total_tokens"]
    if total_tokens >= 1_000_000:
        add(min(20.0, 6.0 + total_tokens / 1_000_000), "CC-TOKEN-001", "total_tokens", "超过 1,000,000 tokens")
    if features["tokens_per_event"] >= 10_000:
        add(8.0, "CC-TOKEN-001", "tokens_per_event", "单事件 token 超过 10,000")
    if features["tool_calls"] >= 200:
        add(min(20.0, 6.0 + features["tool_calls"] / 100), "CC-TOOL-002", "tool_calls", "工具调用超过 200 次")
    if features["tool_burst_60s"] >= 30:
        add(10.0, "CC-TOOL-002", "tool_burst_60s", "60 秒内工具调用超过 30 次")
    if features["tool_calls"] >= 5 and features["tool_error_ratio"] >= 0.5:
        add(10.0, "CC-ERROR-003", "tool_error_ratio", "工具错误率超过 50%")
    if features["malformed"] >= 20:
        add(10.0, "CC-ERROR-003", "malformed", "malformed 行超过 20")
    if features["branch_points"] >= 50:
        add(8.0, "CC-STRUCT-004", "branch_points", "会话树分支数超过 50")

    if not candidates:
        return None
    score, rule_id, feature, reason, severity = max(candidates, key=lambda item: item[0])
    hit = FeatureHit(
        name=feature,
        raw=features.get(feature, 0.0),
        baseline_p99=0.0,
        baseline_median=0.0,
        z=score,
        rule_id=rule_id,
    )
    return ColdVerdict(
        session_id=_session_id(summary),
        rule_id=rule_id,
        rule_name=RULE_NAMES[rule_id],
        severity=severity,
        score=score,
        timestamp=_session_end(summary),
        top_features=[hit],
        baseline_created_at=None,
        session_summary=_session_counts(summary, reason),
    )


def _session_counts(summary: dict[str, Any], reason: str) -> dict[str, Any]:
    data = _summary_counts(summary)
    data["reason"] = reason
    return data


def _discover(sessions_dir: str | Path, excludes: Iterable[str]) -> list[Path]:
    root = Path(sessions_dir).expanduser().resolve()
    if root.is_file():
        candidates = [root]
    elif root.is_dir():
        candidates = sorted(root.rglob("*.jsonl"))
    else:
        raise FileNotFoundError(f"sessions directory not found: {root}")
    patterns = [pattern for pattern in excludes if pattern]
    if not patterns:
        return candidates
    return [
        path
        for path in candidates
        if not any(
            fnmatch.fnmatch(path.name, pattern) or fnmatch.fnmatch(str(path), pattern)
            for pattern in patterns
        )
    ]


def _emit_alert(alert: Alert, output_json: bool, verbose: bool) -> None:
    if not alert.is_new and not verbose:
        return
    if output_json:
        print(json.dumps(alert.to_dict(), ensure_ascii=False), flush=True)
        return
    status = "NEW" if alert.is_new else f"DEDUP x{alert.count}"
    evidence = " ".join((alert.evidence or "").split())
    if len(evidence) > 220:
        evidence = evidence[:217] + "..."
    print(
        f"[{status}] [{alert.severity}] {alert.rule_id} {alert.rule_name} "
        f"session={alert.session_id} score={evidence}",
        flush=True,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="OpenClaw Session 冷通道基线异常检测")
    parser.add_argument("--sessions-dir", required=True, help="会话目录或单个 JSONL 文件")
    parser.add_argument("--baseline", default=str(DEFAULT_BASELINE), help="基线 JSON 路径")
    parser.add_argument("--train", action="store_true", help="训练并写入基线后退出")
    parser.add_argument("--min-samples", type=int, default=5, help="训练基线的最少会话数")
    parser.add_argument("--min-z", type=float, default=6.0, help="触发异常的最小 robust z 分数")
    parser.add_argument("--exclude", action="append", default=[], help="排除文件 glob，可重复")
    parser.add_argument("--db", default=str(DEFAULT_DB), help="告警 SQLite 路径")
    parser.add_argument(
        "--notify-config",
        help="告警外发 YAML 配置，仅发送首次出现的新告警",
    )
    parser.add_argument("--json", action="store_true", help="以 JSON Lines 输出告警")
    parser.add_argument("--verbose", action="store_true", help="同时输出去重后的告警计数")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    notifier = None
    if args.notify_config:
        try:
            notifier = load_notifier(args.notify_config)
        except (OSError, NotifyConfigError) as exc:
            parser.error(f"通知配置无效: {exc}")
        if not notifier.enabled:
            print("[notify] 配置中没有启用的通道", file=sys.stderr, flush=True)
    try:
        paths = _discover(args.sessions_dir, args.exclude)
    except FileNotFoundError as exc:
        parser.error(str(exc))
    if not paths:
        parser.error("没有找到 JSONL 会话文件")

    summaries: list[dict[str, Any]] = []
    parse_errors = 0
    for path in paths:
        try:
            summaries.append(parse_session(path))
        except OSError as exc:
            parse_errors += 1
            print(f"[cold] parse failed {path}: {exc}", file=sys.stderr)

    baseline_path = Path(args.baseline).expanduser()
    store = AlertStore(args.db)
    if args.train:
        if len(summaries) < args.min_samples:
            parser.error(f"训练会话数不足：{len(summaries)} < {args.min_samples}")
        feature_sets = [extract_features(summary) for summary in summaries]
        baseline = Baseline.fit(feature_sets)
        baseline.save(baseline_path)
        print(
            f"[cold] baseline written path={baseline_path} sessions={baseline.sample_count} "
            f"features={len(baseline.features)} parse_errors={parse_errors}",
            flush=True,
        )
        return 0

    baseline = None
    if baseline_path.exists():
        try:
            baseline = Baseline.load(baseline_path)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"[cold] baseline load failed {baseline_path}: {exc}", file=sys.stderr)
    else:
        print(f"[cold] baseline not found, using heuristic mode: {baseline_path}", file=sys.stderr)

    detector = ColdDetector(baseline=baseline, min_z=args.min_z)
    alert_count = 0
    new_count = 0
    for summary in summaries:
        verdict = detector.evaluate(summary)
        if verdict is None:
            continue
        alert = store.record(verdict.to_alert(), increment=False)
        alert_count += 1
        if alert.is_new:
            new_count += 1
            if notifier is not None:
                deliver_alert(notifier, alert)
        _emit_alert(alert, args.json, args.verbose)

    summary = {
        "sessions": len(summaries),
        "alerts": alert_count,
        "new_alerts": new_count,
        "parse_errors": parse_errors,
        "baseline": str(baseline_path) if baseline is not None else None,
        "store": store.stats(),
    }
    if args.json:
        print(json.dumps(summary, ensure_ascii=False), file=sys.stderr, flush=True)
    else:
        print(
            f"[cold] sessions={summary['sessions']} alerts={summary['alerts']} "
            f"new={summary['new_alerts']} parse_errors={summary['parse_errors']} "
            f"baseline={'yes' if baseline else 'heuristic'} total={summary['store']['total_events']}",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
