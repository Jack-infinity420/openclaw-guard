from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from .events import NormalizedEvent, normalize_event
from .notify import NotifierWorker, NotifyConfigError, load_notifier
from .rules import Alert, Rule, build_alert, load_rules, normalize_command
from .store import AlertStore

DEFAULT_RULES = Path(__file__).resolve().parents[2] / "rules" / "default_rules.yaml"
DEFAULT_DB = Path.home() / ".openclaw-guard" / "alerts.db"


@dataclass
class TailResult:
    events: list[dict[str, Any]] = field(default_factory=list)
    malformed: int = 0
    reset: bool = False
    bytes_read: int = 0


class SessionTailer:
    """增量读取 JSONL 会话文件，处理追加、截断和文件替换。"""

    def __init__(self, path: str | Path, *, start_at_end: bool = False) -> None:
        self.path = str(Path(path).expanduser().resolve())
        self._offset = 0
        self._buffer = b""
        self._identity: tuple[int, int] | None = None
        stat = os.stat(self.path)
        self._identity = (stat.st_dev, stat.st_ino)
        if start_at_end:
            self._offset = stat.st_size

    def read_new(self, *, final: bool = False) -> TailResult:
        stat = os.stat(self.path)
        identity = (stat.st_dev, stat.st_ino)
        reset = False
        if self._identity is not None and identity != self._identity:
            reset = True
        elif stat.st_size < self._offset:
            reset = True
        if reset:
            self._offset = 0
            self._buffer = b""
        self._identity = identity

        with open(self.path, "rb") as handle:
            handle.seek(self._offset)
            data = handle.read()
            self._offset = handle.tell()

        blob = self._buffer + data
        lines = blob.split(b"\n")
        if final:
            tail = lines.pop() if lines else b""
            if tail.strip():
                lines.append(tail)
            self._buffer = b""
        else:
            self._buffer = lines.pop() if lines else b""

        result = TailResult(reset=reset, bytes_read=len(data))
        for raw_line in lines:
            line = raw_line.strip()
            if not line:
                continue
            try:
                event = json.loads(line.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                result.malformed += 1
                continue
            if isinstance(event, dict):
                result.events.append(event)
            else:
                result.malformed += 1
        return result


@dataclass
class PendingTrigger:
    seq: int
    text: str
    event_id: str | None
    timestamp: str | None


@dataclass
class SessionState:
    session_id: str
    seq: int = 0
    pending: dict[str, deque[PendingTrigger]] = field(default_factory=dict)

    def queue(self, rule_id: str) -> deque[PendingTrigger]:
        if rule_id not in self.pending:
            self.pending[rule_id] = deque(maxlen=32)
        return self.pending[rule_id]


@dataclass
class ProcessResult:
    path: str
    events: int = 0
    malformed: int = 0
    errors: int = 0
    reset: bool = False
    alerts: list[Alert] = field(default_factory=list)
    tool_calls: int = 0

    @property
    def new_alerts(self) -> list[Alert]:
        return [alert for alert in self.alerts if alert.is_new]

    def extend(self, other: "ProcessResult") -> None:
        self.events += other.events
        self.malformed += other.malformed
        self.errors += other.errors
        self.tool_calls += other.tool_calls
        self.reset = self.reset or other.reset
        self.alerts.extend(other.alerts)


class HotEngine:
    def __init__(
        self,
        rules: Iterable[Rule],
        store: AlertStore,
        *,
        on_alert: Callable[[Alert], Any] | None = None,
    ) -> None:
        self.rules = list(rules)
        self.store = store
        self.on_alert = on_alert
        self._tailers: dict[str, SessionTailer] = {}
        self._states: dict[str, SessionState] = {}
        self._lock = threading.RLock()

    def scan_file(self, path: str | Path) -> ProcessResult:
        target = str(Path(path).expanduser().resolve())
        with self._lock:
            tailer = SessionTailer(target)
            self._tailers[target] = tailer
            state = SessionState(session_id=Path(target).stem)
            self._states[target] = state
            tail = tailer.read_new(final=True)
            return self._consume(target, state, tail)

    def seed_file(self, path: str | Path) -> None:
        target = str(Path(path).expanduser().resolve())
        with self._lock:
            self._tailers[target] = SessionTailer(target, start_at_end=True)
            self._states[target] = SessionState(session_id=Path(target).stem)

    def forget_file(self, path: str | Path) -> None:
        """Release tail and chain state when a log is removed or replaced."""
        target = str(Path(path).expanduser().resolve())
        with self._lock:
            self._tailers.pop(target, None)
            self._states.pop(target, None)

    def poll_file(self, path: str | Path) -> ProcessResult:
        target = str(Path(path).expanduser().resolve())
        with self._lock:
            tailer = self._tailers.get(target)
            state = self._states.get(target)
            if tailer is None or state is None:
                tailer = SessionTailer(target)
                state = SessionState(session_id=Path(target).stem)
                self._tailers[target] = tailer
                self._states[target] = state
            tail = tailer.read_new(final=False)
            if tail.reset:
                state = SessionState(session_id=Path(target).stem)
                self._states[target] = state
            return self._consume(target, state, tail)

    def process_file(self, path: str | Path, *, scan_existing: bool = False) -> ProcessResult:
        if scan_existing:
            return self.scan_file(path)
        return self.poll_file(path)

    def _consume(self, path: str, state: SessionState, tail: TailResult) -> ProcessResult:
        result = ProcessResult(
            path=path,
            malformed=tail.malformed,
            reset=tail.reset,
        )
        for raw in tail.events:
            result.events += 1
            try:
                message = raw.get("message")
                if isinstance(message, dict) and message.get("role") == "assistant":
                    parts = message.get("content")
                    if isinstance(parts, list):
                        result.tool_calls += sum(isinstance(p, dict) and p.get("type") == "toolCall" for p in parts)
                result.alerts.extend(self._evaluate(state, raw))
            except Exception as exc:
                result.errors += 1
                print(f"[hot] evaluate error in {path}: {exc}", file=sys.stderr)
        return result

    def _evaluate(self, state: SessionState, raw: dict[str, Any]) -> list[Alert]:
        event = normalize_event(raw, fallback_session_id=state.session_id)
        if event.event_type == "session" and event.event_id:
            state.session_id = event.event_id
        event.session_id = state.session_id
        state.seq += 1
        event.seq = state.seq

        alerts: list[Alert] = []
        for rule in self.rules:
            if rule.kind == "chain":
                alert = self._evaluate_chain(rule, state, event)
                if alert:
                    alerts.append(alert)
            else:
                alerts.extend(self._evaluate_simple(rule, state, event))
        for alert in alerts:
            self.store.record(alert)
            if alert.is_new and self.on_alert is not None:
                try:
                    self.on_alert(alert)
                except Exception as exc:
                    print(
                        f"[hot] notify error in {state.session_id}: {exc}",
                        file=sys.stderr,
                    )
        return alerts

    def _evaluate_simple(self, rule: Rule, state: SessionState, event: NormalizedEvent) -> list[Alert]:
        spec = rule.match
        if spec is None:
            return []
        alerts: list[Alert] = []
        text_match = spec.matches_text(event)
        if text_match:
            alerts.append(
                build_alert(
                    rule,
                    state.session_id,
                    event,
                    tool=None,
                    command=None,
                    path=None,
                    evidence=f"role={event.role} text={text_match}",
                    dedup_material=(rule.id, state.session_id, "text", text_match),
                )
            )
        for call in event.tool_calls:
            match = spec.matches_call(call)
            if not match:
                continue
            normalized = normalize_command(call.command).normalized if call.command else ""
            alerts.append(
                build_alert(
                    rule,
                    state.session_id,
                    event,
                    tool=call.tool,
                    command=call.command,
                    path=call.path,
                    evidence=f"tool={call.tool} match={match}",
                    dedup_material=(
                        rule.id,
                        state.session_id,
                        call.tool,
                        normalized,
                        call.path or "",
                    ),
                )
            )
        if event.tool_result is not None:
            result_match = spec.matches_result(event.tool_result)
            if result_match:
                alerts.append(
                    build_alert(
                        rule,
                        state.session_id,
                        event,
                        tool=event.tool_result.tool,
                        command=None,
                        path=None,
                        evidence=f"tool={event.tool_result.tool} {result_match}",
                        dedup_material=(
                            rule.id,
                            state.session_id,
                            event.tool_result.tool or "",
                            event.tool_result.status or "",
                            event.tool_result.exit_code,
                        ),
                    )
                )
        return alerts

    def _evaluate_chain(self, rule: Rule, state: SessionState, event: NormalizedEvent) -> Alert | None:
        trigger_spec = rule.trigger
        followup_spec = rule.followup
        if trigger_spec is None or followup_spec is None:
            return None

        pending = state.queue(rule.id)
        trigger_match = trigger_spec.matches_text(event)
        if trigger_match:
            pending.append(
                PendingTrigger(
                    seq=event.seq,
                    text=trigger_match,
                    event_id=event.event_id,
                    timestamp=event.timestamp,
                )
            )
        while pending and event.seq - pending[0].seq > rule.window_events:
            pending.popleft()
        if not pending:
            return None

        for call in event.tool_calls:
            followup_match = followup_spec.matches_call(call)
            if not followup_match:
                continue
            trigger = pending[-1]
            normalized = normalize_command(call.command).normalized if call.command else ""
            return build_alert(
                rule,
                state.session_id,
                event,
                tool=call.tool,
                command=call.command,
                path=call.path,
                evidence=f"trigger={trigger.text} followup={followup_match}",
                dedup_material=(
                    rule.id,
                    state.session_id,
                    trigger.text,
                    call.tool,
                    normalized,
                    call.path or "",
                ),
            )
        return None


class _JsonlHandler:
    def __init__(self, engine: HotEngine, output_json: bool, verbose: bool) -> None:
        self.engine = engine
        self.output_json = output_json
        self.verbose = verbose

    def on_event(self, path: str | Path) -> None:
        target = str(path)
        if not target.lower().endswith(".jsonl"):
            return
        try:
            result = self.engine.poll_file(target)
        except FileNotFoundError:
            return
        except Exception as exc:
            print(f"[hot] poll error {target}: {exc}", file=sys.stderr)
            return
        emit_result(result, self.output_json, self.verbose)


def _watchdog_handler(engine: HotEngine, output_json: bool, verbose: bool) -> Any:
    from watchdog.events import FileSystemEventHandler

    base = _JsonlHandler(engine, output_json, verbose)

    class Handler(FileSystemEventHandler):
        def on_created(self, event: Any) -> None:
            if not event.is_directory:
                base.on_event(event.src_path)

        def on_modified(self, event: Any) -> None:
            if not event.is_directory:
                base.on_event(event.src_path)

        def on_moved(self, event: Any) -> None:
            if not event.is_directory:
                base.on_event(event.dest_path)

    return Handler()


def _short(value: Any, limit: int = 160) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def emit_alert(alert: Alert, output_json: bool, verbose: bool) -> None:
    if not alert.is_new and not verbose:
        return
    if output_json:
        print(json.dumps(alert.to_dict(), ensure_ascii=False), flush=True)
        return
    status = "NEW" if alert.is_new else f"DEDUP x{alert.count}"
    print(
        f"[{status}] [{alert.severity}] {alert.rule_id} {alert.rule_name} "
        f"session={alert.session_id} tool={alert.tool or '-'} "
        f"cmd={_short(alert.command) or '-'} evidence={_short(alert.evidence)}",
        flush=True,
    )


def emit_result(result: ProcessResult, output_json: bool, verbose: bool) -> None:
    for alert in result.alerts:
        emit_alert(alert, output_json, verbose)


def _iter_jsonl(directory: Path) -> Iterable[Path]:
    return sorted(directory.rglob("*.jsonl"))


def watch_directory(
    engine: HotEngine,
    directory: str | Path,
    *,
    scan_existing: bool,
    output_json: bool,
    verbose: bool,
) -> None:
    from watchdog.observers import Observer

    root = Path(directory).expanduser().resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"watch directory not found: {root}")
    if scan_existing:
        result = ProcessResult(path=str(root))
        for path in _iter_jsonl(root):
            result.extend(engine.scan_file(path))
        emit_result(result, output_json, verbose)
    else:
        for path in _iter_jsonl(root):
            engine.seed_file(path)

    observer = Observer()
    observer.schedule(_watchdog_handler(engine, output_json, verbose), str(root), recursive=True)
    observer.start()
    print(f"[hot] watching {root} (rules={len(engine.rules)})", file=sys.stderr, flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="OpenClaw Session 热通道规则引擎")
    parser.add_argument("--session-file", help="扫描单个 JSONL 会话文件")
    parser.add_argument("--watch-dir", help="监听目录下的 JSONL 会话文件")
    parser.add_argument("--scan-existing", action="store_true", help="监听前先扫描已有文件")
    parser.add_argument("--rules", default=str(DEFAULT_RULES), help="规则 YAML 路径")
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
    if not args.session_file and not args.watch_dir:
        parser.error("需要 --session-file 或 --watch-dir")

    notifier = None
    if args.notify_config:
        try:
            notifier = load_notifier(args.notify_config)
        except (OSError, NotifyConfigError) as exc:
            parser.error(f"通知配置无效: {exc}")
        if not notifier.enabled:
            print("[notify] 配置中没有启用的通道", file=sys.stderr, flush=True)

    rules = load_rules(args.rules)
    store = AlertStore(args.db)
    worker = (
        NotifierWorker(notifier)
        if notifier is not None and notifier.enabled
        else None
    )
    engine = HotEngine(
        rules,
        store,
        on_alert=worker.submit if worker is not None else None,
    )

    try:
        if args.session_file:
            result = engine.scan_file(args.session_file)
            emit_result(result, args.json, args.verbose)
            summary = {
                "events": result.events,
                "alerts": len(result.alerts),
                "new_alerts": len(result.new_alerts),
                "malformed": result.malformed,
                "errors": result.errors,
                "store": store.stats(),
            }
            if args.json:
                print(
                    json.dumps(summary, ensure_ascii=False),
                    file=sys.stderr,
                    flush=True,
                )
            else:
                print(
                    f"[hot] events={summary['events']} alerts={summary['alerts']} "
                    f"new={summary['new_alerts']} malformed={summary['malformed']} "
                    f"errors={summary['errors']} total={summary['store']['total_events']}",
                    flush=True,
                )

        if args.watch_dir:
            watch_directory(
                engine,
                args.watch_dir,
                scan_existing=args.scan_existing,
                output_json=args.json,
                verbose=args.verbose,
            )
    finally:
        if worker is not None:
            worker.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
