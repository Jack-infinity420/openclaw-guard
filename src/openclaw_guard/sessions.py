from __future__ import annotations

import json
import re
import time
from functools import lru_cache
from datetime import datetime, timezone
from collections import Counter, deque
from pathlib import Path
from typing import Any

from .events import normalize_event
from .parser import redact_text

_SAFE_SESSION_ID = re.compile(r"^[A-Za-z0-9._-]{1,160}$")
_INDEX_TTL_SECONDS = 2.0


@lru_cache(maxsize=1024)
def _event_count(path: Path, identity: tuple[int, int, int, int]) -> int:
    # Match read(): only valid JSON objects are events; bad lines are not counted.
    count = 0
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except (json.JSONDecodeError, RecursionError):
                continue
            count += isinstance(event, dict)
    return count


def change_summary(diff) -> str | None:
    """Adapted from openclaw-session-audit/src/format.ts parseDiffStats (MIT).
    See docs/LICENSE.openclaw-session-audit. Never expose the changed file contents.
    """
    if not isinstance(diff, str):
        return None
    added = removed = 0
    for line in diff.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            added += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed += 1
    return f"新增 {added} 行 · 删除 {removed} 行" if added or removed else None


class SessionReader:
    """只读扫描 OpenClaw Session JSONL，生成脱敏的回放事件流。"""

    def __init__(self, root: str | Path | None = None) -> None:
        self.root = Path(root).expanduser() if root else None
        self._index: dict[str, Path] | None = None
        self._index_at = 0.0
        self._activity: dict[str, str] = {}

    @property
    def configured(self) -> bool:
        return self.root is not None

    def available(self) -> bool:
        return self.root is not None and self.root.is_dir()

    def _build_index(self) -> None:
        index: dict[str, Path] = {}
        activity = {}
        if self.available():
            assert self.root is not None
            for path in sorted(self.root.rglob("*.jsonl")):
                if not _SAFE_SESSION_ID.fullmatch(path.stem) or path.is_symlink():
                    continue
                try:
                    if not path.is_file() or not path.resolve().is_relative_to(self.root.resolve()):
                        continue
                    with path.open("rb") as handle:
                        head = json.loads(handle.readline(65536))
                    if not isinstance(head, dict) or head.get("type") != "session":
                        continue
                    stamp = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(timespec="seconds")
                except (OSError, ValueError, OverflowError, RecursionError):
                    continue
                if path.stem not in index or stamp > activity[path.stem]:
                    index[path.stem] = path
                    activity[path.stem] = stamp
        self._activity = activity
        self._index = index
        self._index_at = time.monotonic()

    def find(self, session_id: str) -> Path | None:
        if not session_id or not _SAFE_SESSION_ID.match(session_id):
            return None
        if not self.available():
            return None
        if self._index is None or time.monotonic() - self._index_at > _INDEX_TTL_SECONDS:
            self._build_index()
        assert self._index is not None
        result = self._index.get(session_id)
        if result is not None and not result.is_symlink() and result.is_file():
            return result
        return None

    def inventory(self) -> dict[str, str]:
        if self._index is None or time.monotonic() - self._index_at > _INDEX_TTL_SECONDS:
            self._build_index()
        return self._activity.copy()

    def event_count(self, session_id: str) -> int | None:
        path = self.find(session_id)
        if path is None:
            return None
        try:
            st = path.stat()
            return _event_count(path, (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns))
        except (OSError, UnicodeError):
            return None

    def read(self, session_id: str, limit: int = 300) -> dict[str, Any]:
        limit = max(20, min(int(limit), 800))
        if not self.configured:
            return {
                "available": False,
                "reason": "sessions_dir_not_configured",
                "message": "未配置 OPENCLAW_SESSIONS_DIR，只能查看告警上下文。",
                "session_id": session_id,
                "items": [],
                "meta": {},
            }
        if not self.available():
            return {
                "available": False,
                "reason": "sessions_dir_missing",
                "message": "Session 目录不存在或不可读。",
                "session_id": session_id,
                "items": [],
                "meta": {},
            }
        path = self.find(session_id)
        if path is None:
            return {
                "available": False,
                "reason": "session_file_not_found",
                "message": "未找到对应的 Session JSONL 文件。",
                "session_id": session_id,
                "items": [],
                "meta": {},
            }

        items: deque[dict[str, Any]] = deque(maxlen=limit)
        tools: Counter[str] = Counter()
        models: list[dict[str, Any]] = []
        session_meta: dict[str, Any] = {}
        counts: Counter[str] = Counter()
        malformed = 0
        raw_events = 0
        appended = 0
        first_timestamp: str | None = None
        last_timestamp: str | None = None

        try:
            with path.open(encoding="utf-8") as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    try:
                        raw = json.loads(line)
                    except (json.JSONDecodeError, RecursionError):
                        malformed += 1
                        continue
                    if not isinstance(raw, dict):
                        malformed += 1
                        continue
                    raw_events += 1
                    event = normalize_event(raw, fallback_session_id=session_id)
                    timestamp = event.timestamp
                    if timestamp:
                        first_timestamp = first_timestamp or timestamp
                        last_timestamp = timestamp

                    if event.event_type == "session":
                        session_meta = {
                            "id": event.event_id or session_id,
                            "cwd": raw.get("cwd"),
                            "version": raw.get("version"),
                        }
                        appended += 1
                        counts["session"] += 1
                        items.append(
                            {
                                "seq": appended,
                                "timestamp": timestamp,
                                "type": "session",
                                "title": "会话开始",
                                "text": _join_text(
                                    ("cwd", raw.get("cwd")),
                                    ("版本", raw.get("version")),
                                ),
                            }
                        )
                    elif event.event_type == "model_change":
                        model = {
                            "provider": raw.get("provider"),
                            "model": raw.get("modelId"),
                        }
                        models.append(model)
                        appended += 1
                        counts["model"] += 1
                        items.append(
                            {
                                "seq": appended,
                                "timestamp": timestamp,
                                "type": "model",
                                "title": "模型切换",
                                "text": _join_text(
                                    ("provider", model["provider"]),
                                    ("model", model["model"]),
                                ),
                            }
                        )
                    elif event.event_type == "custom":
                        if event.custom_type == "model-snapshot":
                            model = {
                                "provider": event.data.get("provider"),
                                "model": event.data.get("modelId"),
                            }
                            if model not in models:
                                models.append(model)
                        continue
                    elif event.event_type == "message":
                        role = event.role or "unknown"
                        counts[role] += 1
                        if role == "user":
                            text = redact_text(_visible_text(raw), 600)
                            if text:
                                appended += 1
                                items.append(
                                    {
                                        "seq": appended,
                                        "timestamp": timestamp,
                                        "type": "user",
                                        "title": "用户指令",
                                        "text": text,
                                    }
                                )
                        elif role == "assistant":
                            text = redact_text(_visible_text(raw), 600)
                            if text:
                                appended += 1
                                items.append(
                                    {
                                        "seq": appended,
                                        "timestamp": timestamp,
                                        "type": "assistant",
                                        "title": "模型响应",
                                        "text": text,
                                    }
                                )
                            for call in event.tool_calls:
                                tools[call.tool] += 1
                                appended += 1
                                items.append(
                                    {
                                        "seq": appended,
                                        "timestamp": call.timestamp or timestamp,
                                        "type": "tool",
                                        "title": f"{call.tool} · 调用",
                                        "tool": call.tool,
                                        "command": redact_text(call.command, 400),
                                        "path": redact_text(call.path, 300),
                                        "call_id": call.call_id,
                                    }
                                )
                        elif role == "toolResult":
                            result = event.tool_result
                            if result is None:
                                continue
                            status_parts = []
                            if result.status:
                                status_parts.append(f"status={result.status}")
                            if result.exit_code is not None:
                                status_parts.append(f"exit={result.exit_code}")
                            if result.duration_ms is not None:
                                status_parts.append(f"{result.duration_ms}ms")
                            details = (raw.get("message") or {}).get("details")
                            if isinstance(details, dict):
                                changes = change_summary(details.get("diff"))
                                if changes:
                                    status_parts.append(changes)
                            appended += 1
                            counts["result"] += 1
                            items.append(
                                {
                                    "seq": appended,
                                    "timestamp": timestamp,
                                    "type": "result",
                                    "title": f"{result.tool or '工具'} · 结果",
                                    "tool": result.tool,
                                    "text": " · ".join(status_parts) or None,
                                    "error": result.error,
                                    "is_error": result.is_error,
                                    "call_id": result.call_id,
                                }
                            )
        except (OSError, UnicodeError):
            return {
                "available": False,
                "reason": "session_read_error",
                "message": "暂时无法读取这条会话。",
                "session_id": session_id,
                "items": [],
                "meta": {},
            }

        return {
            "available": True,
            "session_id": session_id,
            "source": str(path),
            "meta": {
                **session_meta,
                "file": path.name,
                "mtime": int(path.stat().st_mtime),
                "start": first_timestamp,
                "end": last_timestamp,
                "raw_events": raw_events,
                "items": appended,
                "malformed": malformed,
                "models": models,
                "tools": dict(tools),
            },
            "counts": dict(counts),
            "truncated": appended > limit,
            "items": list(items),
        }


def _join_text(*pairs: tuple[str, Any]) -> str | None:
    parts = [f"{label}={value}" for label, value in pairs if value]
    return " · ".join(parts) if parts else None


def _visible_text(raw: dict[str, Any]) -> str:
    message = raw.get("message")
    if not isinstance(message, dict):
        return ""
    content = message.get("content")
    if not isinstance(content, list):
        return ""
    parts = [
        item.get("text")
        for item in content
        if isinstance(item, dict)
        and item.get("type") == "text"
        and isinstance(item.get("text"), str)
    ]
    return "\n".join(part for part in parts if part)
