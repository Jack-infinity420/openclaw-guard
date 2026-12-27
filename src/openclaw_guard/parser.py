from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SECRET_PATTERNS = (
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/-]+=*"), r"\1***"),
    (re.compile(r"(?i)\b(sk-[A-Za-z0-9_-]{8,})"), "***"),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|token|password|passwd|secret)\s*([=:]\s*)[^\s,;]+"
        ),
        r"\1\2***",
    ),
    (re.compile(r"(?i)\b(authorization\s*:\s*)\S+"), r"\1***"),
)


def redact_text(value: Any, limit: int = 300) -> str | None:
    if value is None:
        return None
    text = str(value)
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    text = text.replace("\r", " ").replace("\n", "\\n")
    if len(text) > limit:
        text = text[:limit] + "..."
    return text


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.fromtimestamp(value / 1000, tz=timezone.utc)
    if isinstance(value, str) and value.strip():
        raw = value.strip()
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    return None


def _number(value: Any) -> int | float:
    if isinstance(value, bool):
        return 0
    if isinstance(value, (int, float)):
        return value
    return 0


def _content_items(message: dict[str, Any]) -> list[dict[str, Any]]:
    content = message.get("content")
    if not isinstance(content, list):
        return []
    return [item for item in content if isinstance(item, dict)]


def _tool_result(message: dict[str, Any], event_id: Any) -> dict[str, Any]:
    details = message.get("details")
    if not isinstance(details, dict):
        details = {}
    status = details.get("status")
    is_error = bool(message.get("isError")) or status == "error"
    return {
        "call_id": message.get("toolCallId"),
        "tool": message.get("toolName") or details.get("tool"),
        "status": status,
        "exit_code": details.get("exitCode"),
        "duration_ms": details.get("durationMs"),
        "is_error": is_error,
        "error": redact_text(message.get("errorMessage") or details.get("error")),
        "result_event_id": event_id,
    }


def _add_usage(totals: dict[str, float], usage: Any) -> None:
    if not isinstance(usage, dict):
        return
    totals["input"] += _number(usage.get("input"))
    totals["output"] += _number(usage.get("output"))
    totals["cache_read"] += _number(usage.get("cacheRead"))
    totals["cache_write"] += _number(usage.get("cacheWrite"))
    totals["total_tokens"] += _number(usage.get("totalTokens"))
    cost = usage.get("cost")
    if isinstance(cost, dict):
        total = cost.get("total")
        if not isinstance(total, (int, float)) or isinstance(total, bool):
            total = sum(
                _number(cost.get(key))
                for key in ("input", "output", "cacheRead", "cacheWrite")
            )
        totals["cost_total"] += _number(total)
    else:
        totals["cost_total"] += _number(cost)


def _depth(event_id: str, parent_map: dict[str, str | None], event_ids: set[str]) -> int:
    depth = 0
    current = event_id
    seen: set[str] = set()
    while True:
        parent = parent_map.get(current)
        if not isinstance(parent, str) or parent not in event_ids:
            return depth
        if parent in seen:
            return depth
        seen.add(current)
        current = parent
        depth += 1


def parse_session(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    event_ids: set[str] = set()
    parent_map: dict[str, str | None] = {}
    children: dict[str, list[str]] = defaultdict(list)
    event_types: Counter[str] = Counter()
    roles: Counter[str] = Counter()
    tool_counts: Counter[str] = Counter()
    statuses: Counter[str] = Counter()
    usage_totals = {
        "input": 0,
        "output": 0,
        "cache_read": 0,
        "cache_write": 0,
        "total_tokens": 0,
        "cost_total": 0,
    }
    session: dict[str, Any] = {}
    models: dict[tuple[str | None, str | None], dict[str, Any]] = {}
    timestamps: list[datetime] = []
    tool_calls: list[dict[str, Any]] = []
    calls_by_id: dict[str, dict[str, Any]] = {}
    orphan_results: list[dict[str, Any]] = []
    assistant_errors: list[dict[str, Any]] = []
    prompt_errors: list[dict[str, Any]] = []
    malformed: list[dict[str, Any]] = []
    tool_result_errors = 0
    nonzero_exit = 0
    parsed_events = 0
    line_no = 0

    with source.open(encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                if len(malformed) < 20:
                    malformed.append({"line": line_no, "error": redact_text(str(exc))})
                continue
            if not isinstance(event, dict):
                if len(malformed) < 20:
                    malformed.append({"line": line_no, "error": "top-level value is not an object"})
                continue

            parsed_events += 1
            event_id = event.get("id")
            if isinstance(event_id, str):
                event_ids.add(event_id)
            parent_id = event.get("parentId")
            parent_map[event_id if isinstance(event_id, str) else f"line:{line_no}"] = (
                parent_id if isinstance(parent_id, str) else None
            )

            event_type = str(event.get("type") or "unknown")
            event_types[event_type] += 1
            event_time = _parse_time(event.get("timestamp"))
            if event_time is not None:
                timestamps.append(event_time)

            if event_type == "session":
                session = {
                    "id": event.get("id"),
                    "cwd": event.get("cwd"),
                    "version": event.get("version"),
                }
            elif event_type == "model_change":
                provider = event.get("provider")
                model_id = event.get("modelId")
                models[(provider, model_id)] = {
                    "provider": provider,
                    "model": model_id,
                    "source": "model_change",
                }
            elif event_type == "custom":
                custom_type = event.get("customType")
                data = event.get("data")
                if not isinstance(data, dict):
                    data = {}
                if custom_type == "model-snapshot":
                    provider = data.get("provider")
                    model_id = data.get("modelId")
                    models[(provider, model_id)] = {
                        "provider": provider,
                        "model": model_id,
                        "source": "model-snapshot",
                    }
                elif custom_type == "openclaw:prompt-error":
                    prompt_errors.append(
                        {
                            "timestamp": event.get("timestamp"),
                            "provider": data.get("provider"),
                            "model": data.get("model"),
                            "error": redact_text(data.get("error")),
                        }
                    )
            elif event_type == "message":
                message = event.get("message")
                if not isinstance(message, dict):
                    message = {}
                role = str(message.get("role") or "unknown")
                roles[role] += 1

                if role == "assistant":
                    _add_usage(usage_totals, message.get("usage"))
                    error_message = message.get("errorMessage")
                    if error_message:
                        assistant_errors.append(
                            {
                                "timestamp": event.get("timestamp"),
                                "stop_reason": message.get("stopReason"),
                                "error": redact_text(error_message),
                            }
                        )
                    for item in _content_items(message):
                        if item.get("type") != "toolCall":
                            continue
                        arguments = item.get("arguments")
                        if not isinstance(arguments, dict):
                            arguments = {}
                        call_id = item.get("id")
                        if not isinstance(call_id, str):
                            call_id = f"line:{line_no}:{len(tool_calls)}"
                        tool_name = str(item.get("name") or "unknown")
                        tool_counts[tool_name] += 1
                        call = {
                            "call_id": call_id,
                            "tool": tool_name,
                            "command": redact_text(arguments.get("command")),
                            "path": redact_text(arguments.get("path")),
                            "arguments_keys": sorted(arguments.keys()),
                            "parent_event_id": event_id,
                            "timestamp": event.get("timestamp"),
                            "status": "no_result",
                            "exit_code": None,
                            "duration_ms": None,
                            "is_error": False,
                            "error": None,
                            "result_event_id": None,
                        }
                        tool_calls.append(call)
                        calls_by_id[call_id] = call

                elif role == "toolResult":
                    result = _tool_result(message, event_id)
                    if result["is_error"]:
                        tool_result_errors += 1
                    exit_code = result["exit_code"]
                    if isinstance(exit_code, int) and not isinstance(exit_code, bool) and exit_code != 0:
                        nonzero_exit += 1
                    call_id = result["call_id"]
                    call = calls_by_id.get(call_id) if isinstance(call_id, str) else None
                    if call is None:
                        orphan_results.append(result)
                    else:
                        call.update(
                            {
                                key: value
                                for key, value in result.items()
                                if key not in ("call_id", "tool")
                            }
                        )
                        if call.get("tool") in (None, "unknown") and result.get("tool"):
                            call["tool"] = result["tool"]

    for event_id in event_ids:
        parent = parent_map.get(event_id)
        if isinstance(parent, str) and parent in event_ids:
            children[parent].append(event_id)

    for call in tool_calls:
        status = call.get("status")
        if not status:
            if call.get("is_error"):
                status = "error"
            elif call.get("result_event_id"):
                status = "completed"
            else:
                status = "no_result"
            call["status"] = status
        statuses[status] += 1

    roots_without_parent = 0
    roots_with_missing_parent = 0
    unresolved_parent_refs: list[dict[str, Any]] = []
    for event_id in event_ids:
        parent = parent_map.get(event_id)
        if parent is None:
            roots_without_parent += 1
        elif parent not in event_ids:
            roots_with_missing_parent += 1
            if len(unresolved_parent_refs) < 20:
                unresolved_parent_refs.append(
                    {"event_id": event_id, "parent_id": parent}
                )
    roots = roots_without_parent + roots_with_missing_parent
    max_depth = max((_depth(event_id, parent_map, event_ids) for event_id in event_ids), default=0)
    branch_points = sum(1 for values in children.values() if len(values) > 1)
    leaves = sum(1 for event_id in event_ids if not children.get(event_id))
    start = min(timestamps) if timestamps else None
    end = max(timestamps) if timestamps else None
    span_seconds = (end - start).total_seconds() if start and end else None

    return {
        "source": str(source),
        "session": {
            **session,
            "start": start.isoformat() if start else None,
            "end": end.isoformat() if end else None,
            "span_seconds": span_seconds,
        },
        "counts": {
            "lines": line_no,
            "events": parsed_events,
            "malformed": len(malformed),
            "event_types": dict(event_types),
            "roles": dict(roles),
            "tools": dict(tool_counts),
            "statuses": dict(statuses),
            "tool_calls": len(tool_calls),
            "orphan_tool_results": len(orphan_results),
        },
        "usage": {
            **usage_totals,
            "cost_total": round(usage_totals["cost_total"], 8),
        },
        "errors": {
            "assistant_errors": len(assistant_errors),
            "prompt_errors": len(prompt_errors),
            "tool_result_errors": tool_result_errors,
            "nonzero_exit": nonzero_exit,
            "samples": (prompt_errors + assistant_errors)[:5],
        },
        "tree": {
            "roots": roots,
            "roots_without_parent": roots_without_parent,
            "roots_with_missing_parent": roots_with_missing_parent,
            "unresolved_parent_refs": unresolved_parent_refs,
            "max_depth": max_depth,
            "branch_points": branch_points,
            "leaves": leaves,
        },
        "models": list(models.values()),
        "tool_calls": tool_calls,
        "orphan_tool_results": orphan_results,
        "malformed_lines": malformed,
    }


def _format_span(seconds: float | None) -> str:
    if seconds is None:
        return "n/a"
    if seconds < 60:
        return f"{seconds:.0f}s"
    if seconds < 3600:
        return f"{seconds / 60:.1f}m"
    if seconds < 86400:
        return f"{seconds / 3600:.1f}h"
    return f"{seconds / 86400:.1f}d"


def format_human(summary: dict[str, Any], max_calls: int = 50) -> str:
    session = summary["session"]
    counts = summary["counts"]
    usage = summary["usage"]
    errors = summary["errors"]
    tree = summary["tree"]
    lines = [
        f"Session: {session.get('id')}  version={session.get('version')}",
        f"CWD: {session.get('cwd')}",
        f"Events: {counts['lines']} lines / {counts['events']} parsed / {counts['malformed']} malformed",
        f"Types: {json.dumps(counts['event_types'], ensure_ascii=False, sort_keys=True)}",
        f"Roles: {json.dumps(counts['roles'], ensure_ascii=False, sort_keys=True)}",
        f"Tools: {json.dumps(counts['tools'], ensure_ascii=False, sort_keys=True)}",
        f"Tokens: input={usage['input']} output={usage['output']} total={usage['total_tokens']} cost={usage['cost_total']:.8f}",
        f"Errors: assistant={errors['assistant_errors']} prompt={errors['prompt_errors']} tool_results={errors['tool_result_errors']} nonzero_exit={errors['nonzero_exit']}",
        f"Tree: roots={tree['roots']} (no_parent={tree['roots_without_parent']}, missing_parent={tree['roots_with_missing_parent']}) max_depth={tree['max_depth']} branches={tree['branch_points']} leaves={tree['leaves']}",
    ]
    if session.get("start"):
        lines.append(
            f"Time: {session['start']} -> {session['end']} ({_format_span(session['span_seconds'])})"
        )
    if summary["models"]:
        model_text = ", ".join(
            f"{item.get('provider')}/{item.get('model')}" for item in summary["models"]
        )
        lines.append(f"Models: {model_text}")
    if errors["samples"]:
        lines.append("Error samples:")
        for sample in errors["samples"]:
            lines.append(f"  - {sample.get('error')}")
    calls = summary["tool_calls"]
    if calls:
        lines.append("Tool calls:")
        for call in calls[:max_calls]:
            parts = [str(call.get("tool"))]
            if call.get("command"):
                parts.append(str(call["command"]))
            elif call.get("path"):
                parts.append(str(call["path"]))
            parts.append(f"status={call.get('status')}")
            if call.get("exit_code") is not None:
                parts.append(f"exit={call['exit_code']}")
            if call.get("duration_ms") is not None:
                parts.append(f"{call['duration_ms']}ms")
            if call.get("is_error"):
                parts.append("is_error=true")
            lines.append("  - " + "  ".join(parts))
        if len(calls) > max_calls:
            lines.append(f"  ... {len(calls) - max_calls} more")
    if summary["orphan_tool_results"]:
        lines.append(f"Orphan tool results: {len(summary['orphan_tool_results'])}")
    if summary["malformed_lines"]:
        lines.append("Malformed lines:")
        for item in summary["malformed_lines"][:5]:
            lines.append(f"  - line {item['line']}: {item['error']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Parse an OpenClaw Session JSONL file into a normalized audit summary."
    )
    parser.add_argument("session", help="Path to the Session JSONL file")
    parser.add_argument("--json", action="store_true", help="Print the full summary as JSON")
    parser.add_argument(
        "--max-calls",
        type=int,
        default=50,
        help="Maximum tool calls to print in human-readable mode",
    )
    args = parser.parse_args(argv)

    try:
        summary = parse_session(args.session)
    except OSError as exc:
        parser.error(str(exc))

    if args.json:
        json.dump(summary, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        print(format_human(summary, args.max_calls))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
